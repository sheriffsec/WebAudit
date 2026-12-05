"""Detect a public Prometheus-style /metrics response without storing its body."""

from __future__ import annotations

import re

from vibeaudit.checks.common import make_finding
from vibeaudit.checks.http import HttpContext
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeTarget


SAMPLE_LINE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[^\r\n}]{0,300}\})?\s+[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?$")


def check_public_metrics(context: HttpContext, target: ScopeTarget, run_id: str) -> list[Finding]:
    snapshot = context.get_path("/metrics", max_bytes=64 * 1024)
    if snapshot.status_code != 200:
        return []
    lines = snapshot.text.splitlines()
    has_metadata = any(line.startswith(("# HELP ", "# TYPE ")) for line in lines)
    has_sample = any(SAMPLE_LINE.fullmatch(line.strip()) for line in lines)
    if not (has_metadata and has_sample):
        return []
    return [make_finding(
        run_id=run_id,
        target=target,
        path="/metrics",
        finding_type="public_metrics_endpoint",
        title="A metrics endpoint is readable without signing in.",
        severity="info",
        evidence=f"GET /metrics returned HTTP 200 with Prometheus-style metrics ({len(lines)} lines). Response body was not saved.",
    )]
