"""Technology and version disclosure checks for selected response headers."""

from __future__ import annotations

from vibeaudit.checks.common import make_finding
from vibeaudit.checks.http import HttpSnapshot
from vibeaudit.masking import mask_text
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeTarget


def check_tech_disclosure(snapshot: HttpSnapshot, target: ScopeTarget, run_id: str) -> list[Finding]:
    findings: list[Finding] = []
    for header_name in ("server", "x-powered-by"):
        value = snapshot.headers.get(header_name)
        if value:
            findings.append(
                make_finding(
                    run_id=run_id,
                    target=target,
                    path="/",
                    finding_type="tech_version_disclosure",
                    title="A response header reveals software details.",
                    severity="info",
                    evidence=f"{header_name}: {mask_text(value)[:200]}",
                )
            )
    return findings
