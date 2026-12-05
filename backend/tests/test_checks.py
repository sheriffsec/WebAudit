from __future__ import annotations

import base64
import json

import pytest

from vibeaudit.checks.http import HttpContext
from vibeaudit.checks.javascript_secrets import check_javascript_secrets
from vibeaudit.checks.public_files import check_public_files
from vibeaudit.checks.security_headers import check_security_headers
from vibeaudit.checks.tech_disclosure import check_tech_disclosure
from vibeaudit.scope import load_scope


def _context(url: str, transport=None) -> HttpContext:
    from vibeaudit.scope import ScopeTarget

    target = ScopeTarget(name="fixture-lab", url=url, target_type="lab", max_level=3, allow_deep=True)
    return HttpContext(target, timeout_seconds=2, requests_per_second=1000, transport=transport)


def test_level_one_checks_find_missing_headers_cookie_flags_and_tech(weak_server):
    url, _server, transport = weak_server
    context = _context(url, transport)
    try:
        home = context.get_path("/")
        findings = check_security_headers(home, context.target, "run-1")
        findings += check_tech_disclosure(home, context.target, "run-1")
        types = {finding.finding_type for finding in findings}
        assert "missing_csp" in types
        assert "missing_hsts" not in types  # plain HTTP, so HSTS is not applicable
        assert "cookie_missing_secure" in types
        assert "cookie_missing_httponly" in types
        assert "cookie_missing_samesite" in types
        assert "tech_version_disclosure" in types
        assert all(finding.cwe is not None for finding in findings if finding.finding_type != "tech_version_disclosure")
        assert next(finding for finding in findings if finding.finding_type == "cookie_missing_secure").severity == "medium"
    finally:
        context.close()


def test_public_env_and_git_files_are_found_with_masked_env_values(weak_server):
    url, _server, transport = weak_server
    context = _context(url, transport)
    try:
        findings = check_public_files(context, context.target, "run-2")
    finally:
        context.close()
    by_type = {finding.finding_type: finding for finding in findings}
    assert by_type["exposed_env_file"].severity == "high"
    assert by_type["exposed_env_file"].cwe == 538
    assert by_type["exposed_git_folder"].cwe == 527
    assert "FAKE_API_KEY_DO_NOT_USE_123456789" not in by_type["exposed_env_file"].evidence_masked
    assert "API_KEY=" in by_type["exposed_env_file"].evidence_masked
    assert len(by_type["exposed_env_file"].evidence_masked.splitlines()) <= 5


def test_spa_baseline_suppresses_fake_env_and_git_pages():
    from tests.fixtures.weak_server import in_memory

    url, _server, transport = in_memory(spa_fallback=True)
    context = _context(url, transport)
    try:
        assert check_public_files(context, context.target, "run-3") == []
    finally:
        context.close()


def test_javascript_secret_is_masked_and_external_scripts_are_ignored(weak_server):
    url, _server, transport = weak_server
    context = _context(url, transport)
    try:
        home = context.get_path("/")
        findings = check_javascript_secrets(context, home, context.target, "run-4")
    finally:
        context.close()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_type == "hardcoded_secret_in_js"
    assert finding.severity == "high"
    assert finding.cwe == 798
    assert "AKIAFAKEFAKEFAKE0000" not in finding.evidence_masked
    assert finding.attack_techniques == ["T1552.001"]


@pytest.mark.parametrize(
    ("secret", "expected_severity"),
    [
        ("-----BEGIN RSA PRIVATE KEY-----\nFAKE_PRIVATE_KEY_BODY_123456789\n-----END RSA PRIVATE KEY-----", "critical"),
        ("AKIA" + "A" * 16, "high"),
        ("AIza" + "A" * 35, "high"),
        ("sk_live_" + "A" * 20, "critical"),
        ("ghp_" + "a" * 24, "high"),
        ("xoxb-" + "1-" * 12, "high"),
        ("sk-ant-" + "A" * 24, "critical"),
        ("sk-" + "A" * 28, "critical"),
    ],
)
def test_each_requested_javascript_secret_pattern_is_masked(secret: str, expected_severity: str):
    from tests.fixtures.weak_server import in_memory

    url, _responder, transport = in_memory(fake_js=f'const value = "{secret}";')
    context = _context(url, transport)
    try:
        home = context.get_path("/")
        findings = check_javascript_secrets(context, home, context.target, "secret-test")
    finally:
        context.close()
    assert findings
    assert all(finding.severity == expected_severity for finding in findings)
    assert all(secret not in finding.evidence_masked for finding in findings)


def test_service_role_jwt_is_critical_and_masked():
    import base64
    import json

    from tests.fixtures.weak_server import in_memory

    def encode(value: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    token = f"{encode({'alg': 'HS256', 'typ': 'JWT'})}.{encode({'role': 'service_role'})}.signature_part_123456"
    url, _responder, transport = in_memory(fake_js=f'const token = "{token}";')
    context = _context(url, transport)
    try:
        home = context.get_path("/")
        findings = check_javascript_secrets(context, home, context.target, "jwt-test")
    finally:
        context.close()
    assert any(finding.severity == "critical" for finding in findings)
    assert all(token not in finding.evidence_masked for finding in findings)


def test_public_real_looking_env_secret_is_critical():
    from tests.fixtures.weak_server import in_memory

    url, _responder, transport = in_memory(fake_env="API_KEY=long-real-looking-value-1234567890\n")
    context = _context(url, transport)
    try:
        findings = check_public_files(context, context.target, "env-critical")
    finally:
        context.close()
    env_finding = next(finding for finding in findings if finding.finding_type == "exposed_env_file")
    assert env_finding.severity == "critical"
    assert "long-real-looking-value-1234567890" not in env_finding.evidence_masked


def test_script_from_another_host_is_never_requested():
    from tests.fixtures.weak_server import in_memory

    page = b'<html><script src="https://example.com/app.js"></script></html>'
    url, responder, transport = in_memory(home_page=page)
    context = _context(url, transport)
    try:
        home = context.get_path("/")
        findings = check_javascript_secrets(context, home, context.target, "external-script")
    finally:
        context.close()
    assert findings == []
    assert responder.seen_urls == [url + "/"]


def test_external_redirect_is_not_followed():
    import httpx

    from tests.fixtures.weak_server import in_memory

    calls: list[str] = []

    def redirect(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://example.com/"}, request=request)

    url, _server, _unused_transport = in_memory()
    target = _context(url).target
    context = HttpContext(target, timeout_seconds=2, requests_per_second=1000, transport=httpx.MockTransport(redirect))
    try:
        response = context.get_path("/")
        assert response.status_code == 302
        assert response.headers["location"] == "http://example.com/"
        assert calls == [url + "/"]
    finally:
        context.close()
