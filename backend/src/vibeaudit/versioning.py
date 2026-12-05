"""Compare detected upstream version strings with dated vendor baselines."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from vibeaudit.scope import PROJECT_ROOT


DEFAULT_VERSION_PATH = PROJECT_ROOT / "config" / "software_versions.yaml"
VERSION_PATTERNS = {
    "openssh": re.compile(r"(?<!\d)(\d+)\.(\d+)(?:p(\d+))?", re.IGNORECASE),
    "nginx": re.compile(r"(?<!\d)(\d+)\.(\d+)\.(\d+)(?!\d)"),
}
NGINX_HEADER_PATTERN = re.compile(r"\bnginx/([0-9]+\.[0-9]+\.[0-9]+)\b", re.IGNORECASE)


@lru_cache(maxsize=1)
def _load_baselines(path: str = str(DEFAULT_VERSION_PATH)) -> dict[str, Any]:
    payload = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("products"), dict):
        raise ValueError("software_versions.yaml must contain a products mapping.")
    return payload


def _family(product: str) -> str | None:
    normalized = product.casefold()
    if "openssh" in normalized:
        return "openssh"
    if normalized == "nginx" or normalized.startswith("nginx "):
        return "nginx"
    return None


def _version_key(family: str, value: str) -> tuple[int, ...] | None:
    pattern = VERSION_PATTERNS[family]
    match = pattern.search(value)
    if match is None:
        return None
    parts = tuple(int(part or 0) for part in match.groups())
    if family == "openssh":
        major, minor, patch = parts
        return (major, minor, patch)
    return parts


def _clean_version(family: str, value: str) -> str | None:
    match = VERSION_PATTERNS[family].search(value)
    return match.group(0) if match else None


def nginx_version_from_header(evidence: str) -> str | None:
    """Extract only a numeric NGINX version; discard all other header text."""
    match = NGINX_HEADER_PATTERN.search(evidence)
    return match.group(1) if match else None


def assess_version(product: str, detected_version: str, *, path: Path = DEFAULT_VERSION_PATH) -> dict[str, object] | None:
    """Return a dated, cautious comparison for known upstream products."""
    family = _family(product)
    if family is None:
        return None
    baseline_file = _load_baselines(str(path))
    config = baseline_file["products"].get(family)
    if not isinstance(config, dict):
        return None
    latest = str(config.get("latest_version", ""))
    detected_key = _version_key(family, detected_version)
    latest_key = _version_key(family, latest)
    clean_detected = _clean_version(family, detected_version)
    if not latest or detected_key is None or latest_key is None or clean_detected is None:
        return None
    older = detected_key < latest_key
    display_name = str(config.get("display_name", product))
    release_track = str(config.get("release_track", "upstream"))
    checked_on = str(baseline_file.get("checked_on", ""))
    return {
        "kind": "software_version",
        "product": display_name,
        "family": family,
        "detected_version": clean_detected,
        "latest_version": latest,
        "release_track": release_track,
        "checked_on": checked_on,
        "source_url": str(config.get("source_url", "")),
        "older_than_upstream": older,
        "version_status": (
            f"Older than {release_track} {latest} (checked {checked_on}); vendor support and backported fixes were not checked."
            if older
            else f"Not older than {release_track} {latest} (checked {checked_on}); vendor support was not checked."
        ),
    }


def version_finding_evidence(version_info: dict[str, object]) -> str:
    """Build short evidence that contains no target response body."""
    return (
        f"Detected {version_info['product']} {version_info['detected_version']}; "
        f"{version_info['release_track']} latest {version_info['latest_version']} "
        f"as checked {version_info['checked_on']}. This comparison does not prove a vulnerability."
    )
