"""Level 1 response security-header and cookie checks."""

from __future__ import annotations

from vibeaudit.checks.common import make_finding
from vibeaudit.checks.http import HttpSnapshot
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeTarget


SESSION_COOKIE_NAMES = {"session", "sessionid", "sid", "auth", "token", "jwt", "connect.sid", "phpsessid"}


def _is_session_cookie(cookie_name: str) -> bool:
    lowered = cookie_name.lower()
    return lowered in SESSION_COOKIE_NAMES or "session" in lowered


def check_security_headers(snapshot: HttpSnapshot, target: ScopeTarget, run_id: str) -> list[Finding]:
    headers = {name.lower(): value for name, value in snapshot.headers.items()}
    findings: list[Finding] = []

    checks = [
        ("content-security-policy", "missing_csp", "Content Security Policy is missing.", "low"),
        ("x-content-type-options", "missing_x_content_type_options", "Content type protection is missing.", "info"),
        ("referrer-policy", "missing_referrer_policy", "Referrer policy is missing.", "info"),
        ("permissions-policy", "missing_permissions_policy", "Permissions policy is missing.", "info"),
    ]
    for header, finding_type, title, severity in checks:
        if not headers.get(header):
            findings.append(
                make_finding(
                    run_id=run_id,
                    target=target,
                    path="/",
                    finding_type=finding_type,
                    title=title,
                    severity=severity,
                    evidence=f"Missing response header: {header}.",
                )
            )

    if snapshot.url.lower().startswith("https://") and not headers.get("strict-transport-security"):
        findings.append(
            make_finding(
                run_id=run_id,
                target=target,
                path="/",
                finding_type="missing_hsts",
                title="HTTPS site has no HSTS header.",
                severity="low",
                evidence="Missing response header: strict-transport-security.",
            )
        )

    csp = headers.get("content-security-policy", "")
    has_frame_ancestors = any(
        directive.strip().lower().startswith("frame-ancestors")
        for directive in csp.split(";")
    )
    if not headers.get("x-frame-options") and not has_frame_ancestors:
        findings.append(
            make_finding(
                run_id=run_id,
                target=target,
                path="/",
                finding_type="missing_frame_protection",
                title="Page has no frame protection header.",
                severity="info",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors was present.",
            )
        )

    for cookie in snapshot.set_cookies[:50]:
        pieces = [piece.strip() for piece in cookie.split(";")]
        cookie_name = pieces[0].split("=", 1)[0].strip() if pieces else "cookie"
        attributes = {piece.split("=", 1)[0].strip().lower() for piece in pieces[1:] if piece}
        severity = "medium" if _is_session_cookie(cookie_name) else "low"
        for attribute, finding_type, label in (
            ("secure", "cookie_missing_secure", "Secure"),
            ("httponly", "cookie_missing_httponly", "HttpOnly"),
            ("samesite", "cookie_missing_samesite", "SameSite"),
        ):
            if attribute not in attributes:
                findings.append(
                    make_finding(
                        run_id=run_id,
                        target=target,
                        path="/",
                        finding_type=finding_type,
                        title=f"A cookie is missing the {label} setting.",
                        severity=severity,
                        evidence=f"Cookie {cookie_name!r} is missing the {label} attribute.",
                    )
                )
    return findings
