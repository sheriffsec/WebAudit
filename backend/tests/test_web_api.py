import asyncio
from pathlib import Path

import httpx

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
