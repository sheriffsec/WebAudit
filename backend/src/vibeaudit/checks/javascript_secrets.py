"""Bounded, same-host JavaScript secret checks. Script bodies stay in memory."""

from __future__ import annotations

import base64
import binascii
import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from vibeaudit.checks.common import make_finding
from vibeaudit.checks.http import HttpContext, HttpSnapshot
from vibeaudit.masking import mask_secret
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeError, ScopeTarget


MAX_SCRIPT_FILES = 30
MAX_SCRIPT_BYTES = 2 * 1024 * 1024

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{20,}?-----END [A-Z ]*PRIVATE KEY-----"), "critical"),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "high"),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{12,}\b"), "critical"),
    ("GitHub token", re.compile(r"\bghp_[0-9A-Za-z]{20,}\b"), "high"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "high"),
    ("Anthropic API key", re.compile(r"\bsk-ant-[0-9A-Za-z_-]{10,}\b"), "critical"),
    ("OpenAI-style API key", re.compile(r"\bsk-(?!ant-|live_)[0-9A-Za-z_-]{20,}\b"), "critical"),
)
JWT_PATTERN = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


class _ScriptSourceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.sources: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        for name, value in attrs:
            if name.lower() == "src" and value:
                self.sources.append(value)
                break


def _is_same_origin(target: ScopeTarget, url: str) -> bool:
    base = urlsplit(target.url)
    candidate = urlsplit(url)
    return (
        candidate.scheme.lower() == base.scheme.lower()
        and (candidate.hostname or "").lower() == (base.hostname or "").lower()
        and (candidate.port or (443 if candidate.scheme == "https" else 80))
        == (base.port or (443 if base.scheme == "https" else 80))
        and not candidate.username
        and not candidate.password
    )


def _decode_service_role(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return isinstance(payload, dict) and payload.get("role") == "service_role"


def _script_urls(homepage: HttpSnapshot, target: ScopeTarget) -> list[str]:
    parser = _ScriptSourceParser()
    parser.feed(homepage.text)
    urls: list[str] = []
    for source in parser.sources:
        candidate = urljoin(homepage.url, source)
        if candidate.lower().split("?", 1)[0].endswith(".js") and _is_same_origin(target, candidate):
            if candidate not in urls:
                urls.append(candidate)
        if len(urls) >= MAX_SCRIPT_FILES:
            break
    return urls


def check_javascript_secrets(
    context: HttpContext,
    homepage: HttpSnapshot,
    target: ScopeTarget,
    run_id: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for script_url in _script_urls(homepage, target):
        try:
            response = context.get_url(script_url, max_bytes=MAX_SCRIPT_BYTES)
        except (httpx.HTTPError, ScopeError):
            # A rejected URL or failed script fetch is not evidence of a secret.
            continue
        if response.status_code != 200:
            continue
        body = response.text
        seen: set[tuple[str, str]] = set()
        for description, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                masked = mask_secret(match.group(0))
                key = (description, masked)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    make_finding(
                        run_id=run_id,
                        target=target,
                        path=urlsplit(script_url).path or "/",
                        finding_type="hardcoded_secret_in_js",
                        title=f"A possible {description} is in JavaScript.",
                        severity=severity,
                        evidence=f"{description}: {masked}",
                    )
                )
        for match in JWT_PATTERN.finditer(body):
            if _decode_service_role(match.group(0)):
                masked = mask_secret(match.group(0))
                findings.append(
                    make_finding(
                        run_id=run_id,
                        target=target,
                        path=urlsplit(script_url).path or "/",
                        finding_type="hardcoded_secret_in_js",
                        title="A service_role token is in JavaScript.",
                        severity="critical",
                        evidence=f"JWT with service_role payload: {masked}",
                    )
                )
    return findings
