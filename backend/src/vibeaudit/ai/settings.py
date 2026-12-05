"""Read AI configuration without logging or returning secrets to web clients."""

from __future__ import annotations

import os
from pathlib import Path


def load_ai_settings() -> dict[str, str]:
    keys = ("AI_PROVIDER", "AI_MODEL", "AI_API_KEY", "REPORT_LANGUAGE")
    values = {key: os.environ.get(key, "") for key in keys}
    candidates: list[Path] = []
    configured_path = os.environ.get("VIBEAUDIT_ENV_FILE", "")
    if configured_path:
        candidates.append(Path(configured_path))
    project_root = Path(__file__).resolve().parents[3]
    candidates.extend((project_root / ".env", project_root.parent / ".env"))
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            for line in candidate.read_text(encoding="utf-8").splitlines():
                key, separator, value = line.partition("=")
                normalized_key = key.strip()
                if separator and normalized_key in values and not values[normalized_key]:
                    values[normalized_key] = value.strip().strip("\"'")
        except OSError:
            continue
    values["REPORT_LANGUAGE"] = values["REPORT_LANGUAGE"] or "en"
    return values
