"""Moderate, connect-based Nmap scan and XML parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from vibeaudit.scope import ScopeTarget
from vibeaudit.tools.base import ToolWrapper


class Nmap(ToolWrapper):
    name = "nmap"
    executable = "nmap"
    min_level = 2

    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        del raw_output_path, timeout_seconds
        return [
            "-sT", "-sV", "--version-light", "--top-ports", "1000",
            "-T3", "--max-rate", "100", "--max-retries", "2",
            "--host-timeout", "60s", "-n", "-Pn", "-oX", "-", target.hostname,
        ]

    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        try:
            root = ET.fromstring(output)
        except (ET.ParseError, TypeError, ValueError):
            return []
        records: list[dict[str, object]] = []
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            records.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", ""),
                "state": "open",
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "extra": service.get("extrainfo", "") if service is not None else "",
                "tunnel": service.get("tunnel", "") if service is not None else "",
            })
        return records

    def has_complete_output(self, output: str | bytes) -> bool:
        try:
            root = ET.fromstring(output)
        except (ET.ParseError, TypeError, ValueError):
            return False
        return root.tag == "nmaprun" and root.find("runstats") is not None
