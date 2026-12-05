"""Local FastAPI API for VibeAudit's React interface."""

from __future__ import annotations

import json
import hmac
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from vibeaudit.ai.settings import load_ai_settings
from vibeaudit.masking import install_masking_filter
from vibeaudit.models import ScanRun, ToolStatus, utc_now
from vibeaudit.pipeline import ScanError, scan_target
from vibeaudit.report import render_text_report
from vibeaudit.scope import DEFAULT_SCOPE_PATH, ScopeError, authorize_scan, load_scope, validate_target_url
from vibeaudit.audit_log import DEFAULT_AUDIT_PATH
from vibeaudit.settings import DEFAULT_SETTINGS_PATH
from vibeaudit.storage import DEFAULT_DATABASE_PATH, Storage
from vibeaudit.web.auth import AuthStore, DEMO_EMAIL, DEMO_PASSWORD, SESSION_HOURS


ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
SESSION_COOKIE = "vibeaudit_session"
CSRF_COOKIE = "csrf_token"
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def _valid_local_authority(authority: str) -> bool:
    try:
        parsed = urlsplit(f"http://{authority}")
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.hostname in ALLOWED_HOSTS
        and parsed.username is None
        and parsed.password is None
        and (port is None or 1 <= port <= 65535)
        and parsed.path == ""
    )


def _origin_matches_request(origin: str, request: Request) -> bool:
    try:
        parsed = urlsplit(origin)
        _ = parsed.port
        return (
            parsed.scheme == request.url.scheme
            and parsed.netloc.lower() == request.headers.get("host", "").lower()
            and parsed.hostname in ALLOWED_HOSTS
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


async def _csrf_from_body(request: Request) -> str:
    body = await request.body()
    content_type = request.headers.get("content-type", "").lower()
    try:
        if "application/json" in content_type:
            parsed = json.loads(body)
            token = parsed.get("csrf_token", "") if isinstance(parsed, dict) else ""
        else:
            token = parse_qs(body.decode("utf-8", errors="strict")).get("csrf_token", [""])[0]
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        token = ""

    async def replay_body():
        return {"type": "http.request", "body": body, "more_body": False}

    request._receive = replay_body
    return token if isinstance(token, str) else ""


class SignupInput(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)


class LoginInput(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ScanInput(BaseModel):
    url: str = Field(min_length=8, max_length=300)
    has_permission: bool
    use_ai: bool = True
    research_versions: bool = True


def create_app(
    *,
    database_path: Path = DEFAULT_DATABASE_PATH,
    scope_path: Path = DEFAULT_SCOPE_PATH,
    settings_path: Path | None = None,
    audit_path: Path | None = None,
) -> FastAPI:
    install_masking_filter()
    app = FastAPI(title="VibeAudit local API", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.storage = Storage(database_path)
    app.state.auth = AuthStore(database_path)
    app.state.scope_path = scope_path
    app.state.settings_path = settings_path or DEFAULT_SETTINGS_PATH
    app.state.audit_path = audit_path or DEFAULT_AUDIT_PATH
    app.state.scan_lock = threading.Lock()
    app.state.active_run_id = None
    app.state.active_thread = None
    app.state.stop_event = None
    app.state.login_attempts = {}

    @app.middleware("http")
    async def local_security(request: Request, call_next) -> Response:
        host_header = request.headers.get("host", "")
        if not _valid_local_authority(host_header):
            response: Response = PlainTextResponse("Host is not allowed.", status_code=400)
        elif request.method == "POST":
            origin = request.headers.get("origin", "")
            cookie_token = request.cookies.get(CSRF_COOKIE, "")
            header_token = request.headers.get("x-csrf-token", "")
            if cookie_token and not header_token:
                header_token = await _csrf_from_body(request)
            if not origin or not _origin_matches_request(origin, request):
                response = PlainTextResponse("A matching local Origin is required.", status_code=403)
            elif not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
                response = PlainTextResponse("A valid CSRF token is required.", status_code=403)
            else:
                response = await call_next(request)
        else:
            if request.method == "GET" and CSRF_COOKIE not in request.cookies:
                request.state.csrf_token = secrets.token_urlsafe(24)
            response = await call_next(request)

        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Cache-Control", "no-store")
        csrf_token = getattr(request.state, "csrf_token", None)
        if csrf_token:
            response.set_cookie(CSRF_COOKIE, csrf_token, httponly=True, samesite="strict", secure=False, path="/")
        return response

    def current_user(request: Request) -> dict[str, object] | None:
        return app.state.auth.get_session_user(request.cookies.get(SESSION_COOKIE, ""))

    def require_user(request: Request) -> dict[str, object]:
        user = current_user(request)
        if user is None:
            raise HTTPException(status_code=401, detail="Please sign in to continue.")
        return user

    def start_session(response: Response, user: dict[str, object]) -> None:
        token, _expires = app.state.auth.create_session(str(user["id"]))
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=SESSION_HOURS * 60 * 60,
            httponly=True,
            samesite="strict",
            secure=False,
            path="/",
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "api_contract": "vibeaudit-owned-scope-v3"}

    @app.get("/api/auth/csrf")
    async def csrf_token(request: Request) -> dict[str, str]:
        return {"csrf_token": getattr(request.state, "csrf_token", request.cookies.get(CSRF_COOKIE, ""))}

    @app.get("/api/auth/me")
    async def auth_me(request: Request) -> dict[str, object]:
        return {"user": current_user(request)}

    @app.post("/api/auth/signup")
    async def signup(payload: SignupInput, response: Response) -> dict[str, object]:
        email = payload.email.strip().lower()
        if not EMAIL_PATTERN.fullmatch(email):
            raise HTTPException(status_code=422, detail="Enter a valid email address.")
        if email == DEMO_EMAIL:
            raise HTTPException(status_code=409, detail="That address is reserved for the local demo account.")
        user = app.state.auth.create_user(email, payload.password)
        if user is None:
            raise HTTPException(status_code=409, detail="An account already uses that email.")
        start_session(response, user)
        return {"user": {"id": user["id"], "email": user["email"], "is_demo": False}}

    @app.post("/api/auth/login")
    async def login(payload: LoginInput, request: Request, response: Response) -> dict[str, object]:
        now = datetime.now(timezone.utc).timestamp()
        address = request.client.host if request.client else "local"
        recent = [stamp for stamp in app.state.login_attempts.get(address, []) if now - stamp < 60]
        if len(recent) >= 8:
            raise HTTPException(status_code=429, detail="Too many sign-in attempts. Wait one minute and try again.")
        recent.append(now)
        app.state.login_attempts[address] = recent
        user = app.state.auth.authenticate(payload.email, payload.password)
        if user is None:
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")
        app.state.login_attempts.pop(address, None)
        start_session(response, user)
        return {"user": user}

    @app.post("/api/auth/logout")
    async def logout(request: Request, response: Response) -> dict[str, bool]:
        token = request.cookies.get(SESSION_COOKIE, "")
        app.state.auth.delete_session(token)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/scope")
    async def scope_list(request: Request) -> dict[str, object]:
        require_user(request)
        try:
            targets = load_scope(app.state.scope_path)
        except ScopeError as exc:
            raise HTTPException(status_code=500, detail="The local target allow-list could not be loaded.") from exc
        return {
            "targets": [
                {"name": target.name, "url": target.url, "type": target.target_type, "max_level": target.max_level}
                for target in targets.values()
            ],
            "development_loopback_only": True,
        }

    @app.get("/api/scan/estimate")
    async def scan_estimate(request: Request) -> dict[str, object]:
        require_user(request)
        return {"minimum_minutes": 3, "maximum_minutes": 5, "sequence": ["Nmap", "subfinder (skipped for localhost)", "security checks", "ffuf", "Nikto"]}

    @app.post("/api/scans")
    async def create_scan(payload: ScanInput, request: Request) -> dict[str, object]:
        user = require_user(request)
        if not payload.has_permission:
            raise HTTPException(status_code=400, detail="Confirm that you own this site or have permission to test it.")
        selected_url = payload.url.strip().rstrip("/")
        try:
            targets = load_scope(app.state.scope_path)
            target = next((item for item in targets.values() if item.url.rstrip("/") == selected_url), None)
            if target is None:
                raise ScopeError("This URL is not in the local target allow-list. Add an authorized target to config/scope.yaml first.")
            validate_target_url(selected_url, target.target_type)
            authorize_scan(target, 2, typed_target_confirmation=target.hostname)
        except ScopeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        with app.state.scan_lock:
            thread = app.state.active_thread
            if thread is not None and thread.is_alive():
                raise HTTPException(status_code=409, detail="A scan is already running. Wait for it to finish or stop it first.")
            run_id = str(uuid4())
            initial = ScanRun(
                id=run_id,
                target_name=target.name,
                target_url=target.url,
                level=2,
                status="queued",
                owner_id=str(user["id"]),
                tools=[ToolStatus(name=name, status="waiting") for name in ("nmap", "subfinder", "python-checks", "ffuf", "nikto", "gemini")],
            )
            app.state.storage.save_run(initial)
            stop_event = threading.Event()
            app.state.stop_event = stop_event
            app.state.active_run_id = run_id

            def worker() -> None:
                try:
                    scan_target(
                        target.name,
                        2,
                        typed_target_confirmation=target.hostname,
                        scope_path=app.state.scope_path,
                        settings_path=app.state.settings_path,
                        database_path=database_path,
                        audit_path=app.state.audit_path,
                        owner_id=str(user["id"]),
                        run_id=run_id,
                        cancel_event=stop_event,
                        ai_enabled=payload.use_ai,
                        version_research_enabled=payload.research_versions,
                    )
                except Exception:
                    failed = app.state.storage.get_run(run_id)
                    if failed is not None:
                        failed.status = "failed"
                        failed.error = "The scan could not finish. Check the tool status and local setup, then try again."
                        failed.finished_at = utc_now()
                        for tool in failed.tools:
                            if tool.status in {"waiting", "running"}:
                                tool.status = "failed"
                                tool.reason = "The scan stopped because of an internal error."
                        app.state.storage.save_run(failed)
                finally:
                    app.state.active_run_id = None

            worker_thread = threading.Thread(target=worker, name=f"vibeaudit-{run_id[:8]}", daemon=True)
            app.state.active_thread = worker_thread
            worker_thread.start()
        return {"run_id": run_id, "estimated_minutes": "3–5"}

    @app.get("/api/scans")
    async def list_scans(request: Request) -> dict[str, object]:
        user = require_user(request)
        runs = [run for run in app.state.storage.list_runs() if run.owner_id == user["id"]]
        return {"runs": [run.model_dump(mode="json") for run in runs[:100]]}

    @app.get("/api/scans/{run_id}")
    async def get_scan(run_id: str, request: Request) -> dict[str, object]:
        user = require_user(request)
        run = app.state.storage.get_run(run_id)
        if run is None or run.owner_id != user["id"]:
            raise HTTPException(status_code=404, detail="No scan report was found.")
        return {"run": run.model_dump(mode="json")}

    @app.post("/api/scans/{run_id}/stop")
    async def stop_scan(run_id: str, request: Request) -> dict[str, str]:
        user = require_user(request)
        run = app.state.storage.get_run(run_id)
        if run is None or run.owner_id != user["id"]:
            raise HTTPException(status_code=404, detail="No scan report was found.")
        if run.status in {"completed", "failed", "stopped"}:
            return {"status": run.status}
        if app.state.active_run_id == run_id and app.state.stop_event is not None:
            app.state.stop_event.set()
        return {"status": "stopping"}

    @app.get("/api/scans/{run_id}/download")
    async def download_report(run_id: str, request: Request) -> FileResponse:
        user = require_user(request)
        run = app.state.storage.get_run(run_id)
        if run is None or run.owner_id != user["id"]:
            raise HTTPException(status_code=404, detail="No scan report was found.")
        report_path = database_path.parent / "runs" / run_id / "report.html"
        if not report_path.is_file():
            raise HTTPException(status_code=404, detail="The report is not ready yet.")
        return FileResponse(report_path, media_type="text/html", filename=f"vibeaudit-{run_id[:8]}.html")

    @app.get("/api/scans/{run_id}/download.txt")
    async def download_text_report(run_id: str, request: Request) -> PlainTextResponse:
        user = require_user(request)
        run = app.state.storage.get_run(run_id)
        if run is None or run.owner_id != user["id"]:
            raise HTTPException(status_code=404, detail="No scan report was found.")
        return PlainTextResponse(
            render_text_report(run),
            headers={"Content-Disposition": f'attachment; filename="vibeaudit-{run.id[:8]}.txt"'},
        )

    @app.get("/api/settings")
    async def settings_status(request: Request) -> dict[str, object]:
        require_user(request)
        # Key values are never returned to the browser.
        ai_config = load_ai_settings()
        tools = {name: __import__("shutil").which(name) is not None for name in ("nmap", "subfinder", "ffuf", "nikto")}
        provider = ai_config.get("AI_PROVIDER", "gemini").lower()
        configured = bool(ai_config.get("AI_API_KEY") and ai_config.get("AI_MODEL") and provider in {"", "gemini"})
        return {"ai_configured": configured, "tools": tools}

    return app


app = create_app()
