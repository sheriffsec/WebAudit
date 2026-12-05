"""Least-aggressive WhatWeb wrapper using the installed CLI's documented flags."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vibeaudit.scope import ScopeTarget, validate_target_url
from vibeaudit.tools.base import ToolWrapper


class WhatWeb(ToolWrapper):
    name = "whatweb"
    executable = "whatweb"
    min_level = 1

    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        validate_target_url(target.url, target.target_type)
        timeout = max(1, int(timeout_seconds))
        return [
            "--aggression=1",
            "--follow-redirect=never",
            "--max-redirects=0",
            "--no-cookies",
            "--max-threads=1",
            "--wait=1",
            f"--open-timeout={timeout}",
            f"--read-timeout={timeout}",
            "--user-agent=VibeAudit/0.1 (local audit)",
            "--quiet",
            f"--log-json={raw_output_path}",
            target.url,
        ]

    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output
        text = text.strip()
        if not text:
            return []
        try:
            payload: Any = json.loads(text)
        except json.JSONDecodeError:
            records: list[dict[str, object]] = []
            for line in text.splitlines():
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                records.extend(self._records(value))
            return records
        return self._records(payload)

    @classmethod
    def _records(cls, payload: Any) -> list[dict[str, object]]:
        if isinstance(payload, dict) and isinstance(payload.get("results"), list):
            items = payload["results"]
        elif isinstance(payload, list):
            items = payload
        else:
            items = [payload]
        records: list[dict[str, object]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            plugins = item.get("plugins", {})
            normalized_plugins: dict[str, object] = {}
            if isinstance(plugins, dict):
                normalized_plugins = {str(name): value for name, value in plugins.items()}
            records.append(
                {
                    "target": str(item.get("target", "")),
                    "http_status": item.get("http_status"),
                    "plugins": normalized_plugins,
                }
            )
        return records
