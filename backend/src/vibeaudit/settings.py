"""Read local scan settings from the project configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from vibeaudit.scope import PROJECT_ROOT


DEFAULT_SETTINGS_PATH = PROJECT_ROOT / "config" / "settings.yaml"


def load_settings(path: Path = DEFAULT_SETTINGS_PATH) -> dict[str, Any]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("defaults"), dict):
        raise ValueError("settings.yaml must contain a defaults mapping.")
    return payload
