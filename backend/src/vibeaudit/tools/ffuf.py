"""Small, rate-limited content discovery for configured local lab targets."""

from __future__ import annotations

import json
from pathlib import Path

from vibeaudit.scope import ScopeTarget
from vibeaudit.tools.base import ToolWrapper


class Ffuf(ToolWrapper):
    name = "ffuf"
    executable = "ffuf"
    min_level = 2

    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        del timeout_seconds
        return [
            "-w", str(raw_output_path), "-u", f"{target.url.rstrip('/')}/FUZZ",
            "-rate", "3", "-timeout", "5", "-maxtime", "40", "-json", "-ac",
            "-mc", "200,204,301,302,307,401,403,405",
        ]

    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output
        records: list[dict[str, object]] = []
        for line in text.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            result = record.get("result") if isinstance(record.get("result"), dict) else record
            path = result.get("input", {}).get("FUZZ") if isinstance(result.get("input"), dict) else None
            path = path or result.get("url") or result.get("path")
            if not isinstance(path, str) or not path:
                continue
            if path.startswith("http://") or path.startswith("https://"):
                from urllib.parse import urlsplit

                path = urlsplit(path).path
            if not path.startswith("/"):
                path = f"/{path}"
            records.append({
                "path": path[:300],
                "status": int(result.get("status", 0) or 0),
                "length": int(result.get("length", 0) or 0),
            })
        return records
