from __future__ import annotations

from fastapi.testclient import TestClient

from vibeaudit.web.app import create_app


def test_host_and_security_headers():
    client = TestClient(create_app(), base_url="http://127.0.0.1:8000")
    response = client.get("/health")
    assert response.status_code == 200
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-content-type-options"] == "nosniff"

    bad_host = client.get("/health", headers={"Host": "attacker.example"})
    assert bad_host.status_code == 400


def test_every_post_needs_a_matching_origin_and_csrf_token():
    client = TestClient(create_app(), base_url="http://127.0.0.1:8000")
    missing_both = client.post("/missing", data={})
    assert missing_both.status_code == 403

    client.get("/health")
    token = client.cookies.get("csrf_token")
    assert token
    wrong_origin = client.post(
        "/missing",
        data={"csrf_token": token},
        headers={"Origin": "http://attacker.example"},
    )
    assert wrong_origin.status_code == 403

    no_csrf = client.post("/missing", headers={"Origin": "http://127.0.0.1:8000"})
    assert no_csrf.status_code == 403

    valid = client.post(
        "/missing",
        data={"csrf_token": token},
        headers={"Origin": "http://127.0.0.1:8000"},
    )
    assert valid.status_code == 404


def test_no_cors_headers_are_added():
    client = TestClient(create_app(), base_url="http://127.0.0.1:8000")
    response = client.options("/health", headers={"Origin": "http://attacker.example"})
    assert "access-control-allow-origin" not in response.headers
