"""Baseline-aware checks for the two requested public files."""

from __future__ import annotations

import hashlib
import re
from uuid import uuid4

from vibeaudit.checks.common import make_finding
from vibeaudit.checks.http import HttpContext, HttpSnapshot
from vibeaudit.masking import mask_secret
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeTarget


ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
FAKE_MARKERS = ("fake", "dummy", "example", "placeholder", "changeme", "not-a-secret", "test-value")


def _fingerprint(snapshot: HttpSnapshot, random_path: str) -> tuple[int, str]:
    body = snapshot.body.replace(random_path.encode(), b"<random-path>")
    normalized = b" ".join(body.split())
    return snapshot.status_code, hashlib.sha256(normalized).hexdigest()


def _env_evidence(body: bytes) -> tuple[list[str], bool]:
    lines = body.decode("utf-8", errors="replace").splitlines()
    found: list[str] = []
    real_looking = False
    for line in lines:
        match = ENV_LINE.match(line.strip())
        if not match:
            continue
        key, value = match.groups()
        clean_value = value.strip().strip('"').strip("'")
        found.append(f"{key}={mask_secret(clean_value)}")
        lowered = value.lower()
        if len(value.strip()) >= 16 and not any(marker in lowered for marker in FAKE_MARKERS):
            real_looking = True
        if len(found) == 5:
            break
    return found, real_looking


def check_public_files(context: HttpContext, target: ScopeTarget, run_id: str) -> list[Finding]:
    random_path = f"/.vibeaudit-missing-{uuid4().hex}"
    baseline = context.get_path(random_path)
    baseline_fingerprint = _fingerprint(baseline, random_path)
    findings: list[Finding] = []

    env_response = context.get_path("/.env")
    same_as_baseline = _fingerprint(env_response, random_path) == baseline_fingerprint
    env_lines, real_looking = _env_evidence(env_response.body)
    if env_response.status_code == 200 and env_lines and not same_as_baseline:
        findings.append(
            make_finding(
                run_id=run_id,
                target=target,
                path="/.env",
                finding_type="exposed_env_file",
                title="A public environment file was found.",
                severity="critical" if real_looking else "high",
                evidence="\n".join(env_lines),
            )
        )

    git_response = context.get_path("/.git/HEAD")
    same_as_baseline = _fingerprint(git_response, random_path) == baseline_fingerprint
    git_text = git_response.text[:300].strip()
    if git_response.status_code == 200 and git_text.startswith("ref:") and not same_as_baseline:
        findings.append(
            make_finding(
                run_id=run_id,
                target=target,
                path="/.git/HEAD",
                finding_type="exposed_git_folder",
                title="A Git repository reference is public.",
                severity="high",
                evidence=git_text,
            )
        )
    return findings
