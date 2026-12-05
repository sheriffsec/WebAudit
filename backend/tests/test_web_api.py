import asyncio
from pathlib import Path

import httpx

from vibeaudit.models import ScanRun
from vibeaudit.web.app import create_app
from vibeaudit.web.auth import DEMO_EMAIL, DEMO_PASSWORD


def run_async(test_coro):
    return asyncio.run(test_coro)


def make_client(tmp_path: Path):
    app = create_app(
        database_path=tmp_path / "data.sqlite3",
        scope_path=Path(__file__).parent.parent / "config" / "scope.yaml",
        audit_path=tmp_path / "audit.jsonl",
    )
    transport = httpx.ASGITransport(app=app)
    return app, httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000")


def test_login_signup_demo_and_csrf_security(tmp_path):
    async def scenario():
        _app, client = make_client(tmp_path)
        try:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["api_contract"] == "vibeaudit-owned-scope-v3"
            assert "default-src 'self'" in health.headers["content-security-policy"]
            assert health.headers["x-frame-options"] == "DENY"
            assert health.headers["referrer-policy"] == "no-referrer"
            assert health.headers["x-content-type-options"] == "nosniff"
            assert "access-control-allow-origin" not in health.headers

            csrf = (await client.get("/api/auth/csrf")).json()["csrf_token"]
            token = client.cookies.get("csrf_token")
            assert token == csrf
            blocked = await client.post("/api/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD})
            assert blocked.status_code == 403

            headers = {"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}
            signup = await client.post(
                "/api/auth/signup",
                json={"email": "student@example.test", "password": "long-demo-password-2026"},
                headers=headers,
            )
            assert signup.status_code == 200
            assert (await client.get("/api/auth/me")).json()["user"]["email"] == "student@example.test"

            await client.post("/api/auth/logout", json={}, headers=headers)
            demo = await client.post(
                "/api/auth/login",
                json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD},
                headers=headers,
            )
            assert demo.status_code == 200
            assert demo.json()["user"]["is_demo"] is True
        finally:
            await client.aclose()

    run_async(scenario())


def test_scope_gate_refuses_unlisted_site_without_scanning(tmp_path):
    async def scenario():
        _app, client = make_client(tmp_path)
        try:
            csrf = (await client.get("/api/auth/csrf")).json()["csrf_token"]
            headers = {"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}
            login = await client.post("/api/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD}, headers=headers)
            assert login.status_code == 200
            denied = await client.post(
                "/api/scans",
                json={"url": "https://example.com", "has_permission": True, "use_ai": False},
                headers=headers,
            )
            assert denied.status_code == 403
            assert "allow-list" in denied.json()["detail"]
        finally:
            await client.aclose()

    run_async(scenario())


def test_nonlocal_host_header_is_rejected(tmp_path):
    async def scenario():
        _app, client = make_client(tmp_path)
        try:
            response = await client.get("/health", headers={"Host": "attacker.example"})
            assert response.status_code == 400
        finally:
            await client.aclose()

    run_async(scenario())


def test_settings_enables_configured_gemini_without_returning_key(tmp_path, monkeypatch):
    async def scenario():
        env_file = tmp_path / "gemini.env"
        env_file.write_text(
            "GEMINI_API_KEY = test-key-that-must-not-be-returned\n"
            "AI_PROVIDER=gemini\n"
            "AI_MODEL=gemini-3.8-flash\n",
            encoding="utf-8",
        )
        for name in ("AI_API_KEY", "GEMINI_API_KEY", "AI_PROVIDER", "AI_MODEL"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("VIBEAUDIT_ENV_FILE", str(env_file))
        _app, client = make_client(tmp_path)
        try:
            csrf = (await client.get("/api/auth/csrf")).json()["csrf_token"]
            headers = {"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}
            login = await client.post(
                "/api/auth/login",
                json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD},
                headers=headers,
            )
            assert login.status_code == 200
            response = await client.get("/api/settings")
            assert response.status_code == 200
            assert response.json()["ai_configured"] is True
            assert "test-key-that-must-not-be-returned" not in response.text
        finally:
            await client.aclose()

    run_async(scenario())


def test_text_report_download_is_authenticated_and_plain_text(tmp_path):
    async def scenario():
        app, client = make_client(tmp_path)
        try:
            csrf = (await client.get("/api/auth/csrf")).json()["csrf_token"]
            headers = {"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}
            login = await client.post(
                "/api/auth/login",
                json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD},
                headers=headers,
            )
            assert login.status_code == 200
            owner_id = login.json()["user"]["id"]
            run = ScanRun(
                target_name="fixture-lab",
                target_url="http://127.0.0.1:3000",
                level=1,
                status="completed",
                owner_id=owner_id,
                summary="One informational finding.",
            )
            app.state.storage.save_run(run)

            download = await client.get(f"/api/scans/{run.id}/download.txt")
            assert download.status_code == 200
            assert download.headers["content-type"].startswith("text/plain")
            assert "attachment" in download.headers["content-disposition"]
            assert "VibeAudit scan report" in download.text
            assert "One informational finding." in download.text

            await client.post("/api/auth/logout", json={}, headers=headers)
            signup = await client.post(
                "/api/auth/signup",
                json={"email": "other@example.test", "password": "other-long-password-2026"},
                headers=headers,
            )
            assert signup.status_code == 200
            denied = await client.get(f"/api/scans/{run.id}/download.txt")
            assert denied.status_code == 404
        finally:
            await client.aclose()

    run_async(scenario())


def test_owned_scan_needs_permission_and_allow_list_but_not_typed_domain(tmp_path, monkeypatch):
    from threading import Event

    finished = Event()
    captured: dict[str, object] = {}

    def fake_scan_target(target_name, level, **kwargs):
        captured["target_name"] = target_name
        captured["typed_target_confirmation"] = kwargs.get("typed_target_confirmation")
        finished.set()

    monkeypatch.setattr("vibeaudit.web.app.scan_target", fake_scan_target)
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text(
        "targets:\n"
        "  - name: authorized-owned-site\n"
        "    url: https://example.com\n"
        "    type: owned\n"
        "    max_level: 2\n"
        "    allow_deep: false\n"
        "    allow_public: true\n",
        encoding="utf-8",
    )
    app = create_app(
        database_path=tmp_path / "data.sqlite3",
        scope_path=scope_path,
        audit_path=tmp_path / "audit.jsonl",
    )

    async def scenario():
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        )
        try:
            csrf = (await client.get("/api/auth/csrf")).json()["csrf_token"]
            headers = {"Origin": "http://127.0.0.1:8000", "X-CSRF-Token": csrf}
            login = await client.post(
                "/api/auth/login",
                json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD},
                headers=headers,
            )
            assert login.status_code == 200
            response = await client.post(
                "/api/scans",
                json={"url": "https://example.com", "has_permission": True, "use_ai": True},
                headers=headers,
            )
            assert response.status_code == 200
            assert await asyncio.to_thread(finished.wait, 2)
            assert captured == {
                "target_name": "authorized-owned-site",
                "typed_target_confirmation": "example.com",
            }
        finally:
            await client.aclose()

    run_async(scenario())
