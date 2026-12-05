"""Append-only, secret-masked scan audit records."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vibeaudit.masking import mask_text


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AUDIT_PATH = PROJECT_ROOT / "data" / "audit.jsonl"


def write_scan_event(
    *,
    target: str,
    level: int,
    tools: list[str],
    confirmation: str,
    status: str,
    path: Path = DEFAULT_AUDIT_PATH,
) -> None:
    """Write scan metadata only; never include response bodies or API keys."""
    path.parent.mkdir(parents=True, exist_ok=True)
    event: dict[str, Any] = {
        "time": datetime.now(timezone.utc).isoformat(),
        "target": mask_text(target),
        "level": level,
        "tools": [mask_text(tool) for tool in tools],
        "confirmation": mask_text(confirmation),
        "status": status,
    }
    with path.open("a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(event, ensure_ascii=True) + "\n")
