"""Nikto low-impact misconfiguration and disclosure checks with JSON output."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from vibeaudit.scope import ScopeTarget
from vibeaudit.tools.base import ToolWrapper


class Nikto(ToolWrapper):
    name = "nikto"
    executable = "nikto"
    min_level = 2

    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        del timeout_seconds
        return [
            "-host", target.url, "-Tuning", "23b", "-Format", "json", "-output", str(raw_output_path),
            "-timeout", "5", "-Pause", "0.2", "-nointeractive", "-nocheck", "-no404", "-ask", "no",
        ]

    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        try:
            payload = json.loads(output)
        except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
            return []
        if isinstance(payload, dict):
            payload = [payload]
        if not isinstance(payload, list):
            return []
        records: list[dict[str, object]] = []
        for host_record in payload:
            if not isinstance(host_record, dict):
                continue
            items = host_record.get("vulnerabilities", [])
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                uri = item.get("url", "")
                if isinstance(uri, str):
                    parsed = urlsplit(uri)
                    uri = parsed.path or "/" if parsed.scheme or parsed.netloc else uri
                records.append({
                    "id": str(item.get("id", ""))[:80],
                    "method": str(item.get("method", ""))[:16],
                    "path": str(uri)[:300],
                    "message": str(item.get("msg", ""))[:500],
                    "references": str(item.get("references", ""))[:300],
                })
        return records
