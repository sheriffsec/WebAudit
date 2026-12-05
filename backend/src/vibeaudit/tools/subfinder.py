"""Passive subdomain discovery; invoked only for authorized public scope."""

from __future__ import annotations

import json
from pathlib import Path

from vibeaudit.scope import ScopeTarget
from vibeaudit.tools.base import ToolWrapper


class Subfinder(ToolWrapper):
    name = "subfinder"
    executable = "subfinder"
    min_level = 2

    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        del raw_output_path, timeout_seconds
        return ["-d", target.hostname, "-json", "-silent", "-rl", "5", "-timeout", "5", "-max-time", "1", "-duc"]

    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output
        records: list[dict[str, object]] = []
        seen: set[str] = set()
        for line in text.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            host = record.get("host") or record.get("subdomain")
            if not isinstance(host, str):
                continue
            hostname = host.strip().rstrip(".").lower()
            if hostname and hostname not in seen:
                seen.add(hostname)
                records.append({"hostname": hostname, "source": str(record.get("source", ""))[:80]})
        return records
