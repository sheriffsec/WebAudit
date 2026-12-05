"""Strict scope loading and scan authorization."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE_PATH = PROJECT_ROOT / "config" / "scope.yaml"
DEVELOPMENT_LOOPBACK_ONLY = True


class ScopeError(ValueError):
    """Raised when a target or scan request is outside the allowed scope."""


@dataclass(frozen=True)
class ScopeTarget:
    name: str
    url: str
    target_type: str
    max_level: int
    allow_deep: bool
    allow_public: bool = False

    @property
    def hostname(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def is_loopback(self) -> bool:
        host = self.hostname.lower()
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    @property
    def is_development_host(self) -> bool:
        return self.hostname.lower() in {"localhost", "127.0.0.1"}


def validate_target_url(url: str, target_type: str) -> None:
    if not isinstance(url, str) or not url or any(char in url for char in "*[]"):
        raise ScopeError("Target URL is empty or contains a wildcard.")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ScopeError("Target must be an absolute HTTP or HTTPS URL.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ScopeError("Target URL cannot contain credentials, a query, or a fragment.")
    if parsed.path not in {"", "/"}:
        raise ScopeError("Target URLs must point to the site origin, without a path.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Target URL has an invalid port.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ScopeError("Target URL port is outside the valid range.")
    if "/" in parsed.hostname or "," in parsed.hostname:
        raise ScopeError("Target host must be a single host, not a range or list.")
    if target_type == "lab":
        host = parsed.hostname.lower()
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if not loopback:
            raise ScopeError("Lab targets must use localhost or a loopback IP address.")


def load_scope(path: Path = DEFAULT_SCOPE_PATH) -> dict[str, ScopeTarget]:
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(f"Scope file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ScopeError(f"Scope file is not valid YAML: {path}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
        raise ScopeError("Scope file must contain a targets list.")

    targets: dict[str, ScopeTarget] = {}
    for row in payload["targets"]:
        if not isinstance(row, dict):
            raise ScopeError("Each scope target must be a mapping.")
        try:
            if not isinstance(row.get("name"), str) or not isinstance(row.get("url"), str):
                raise ScopeError("Target name and URL must be strings.")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", row["name"]):
                raise ScopeError("Target names may contain only letters, numbers, hyphens, and underscores.")
            if not isinstance(row.get("max_level"), int) or isinstance(row.get("max_level"), bool):
                raise ScopeError("Target max_level must be an integer.")
            if not isinstance(row.get("allow_deep", False), bool):
                raise ScopeError("Target allow_deep must be a YAML boolean.")
            if not isinstance(row.get("allow_public", False), bool):
                raise ScopeError("Target allow_public must be a YAML boolean.")
            target = ScopeTarget(
                name=row["name"],
                url=row["url"],
                target_type=str(row["type"]),
                max_level=row["max_level"],
                allow_deep=row.get("allow_deep", False),
                allow_public=row.get("allow_public", False),
            )
        except ScopeError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise ScopeError("Each target needs name, url, type, max_level, and allow_deep.") from exc
        if not target.name or target.name in targets:
            raise ScopeError("Scope target names must be non-empty and unique.")
        if target.target_type not in {"lab", "owned"}:
            raise ScopeError(f"Target {target.name!r} must have type 'lab' or 'owned'.")
        if target.max_level not in {1, 2, 3}:
            raise ScopeError(f"Target {target.name!r} has an invalid max_level.")
        validate_target_url(target.url, target.target_type)
        targets[target.name] = target
    return targets


def authorize_scan(
    target: ScopeTarget,
    level: int,
    *,
    typed_target_confirmation: str = "",
    deep_confirmation: str = "",
    development_loopback_only: bool = DEVELOPMENT_LOOPBACK_ONLY,
) -> None:
    if level not in {1, 2, 3}:
        raise ScopeError("Scan level must be 1, 2, or 3.")
    if level > target.max_level:
        raise ScopeError(f"Level {level} exceeds {target.name}'s configured maximum level.")
    if development_loopback_only and not target.is_development_host and not target.allow_public:
        raise ScopeError("Development scans are restricted to loopback unless this exact owned target has allow_public enabled in scope.yaml.")
    if target.target_type == "owned" and typed_target_confirmation.strip().lower() != target.hostname.lower():
        raise ScopeError("Type the target's domain name to confirm permission for this scan.")
    if level == 3:
        if not target.allow_deep:
            raise ScopeError("Level 3 is disabled for this target in scope.yaml.")
        if target.target_type != "lab" and target.target_type != "owned":
            raise ScopeError("Level 3 is allowed only for lab or explicitly allowed owned targets.")
        if deep_confirmation.strip().lower() != target.hostname.lower():
            raise ScopeError("Level 3 needs a second typed confirmation of the target domain.")


def get_target(name: str, path: Path = DEFAULT_SCOPE_PATH) -> ScopeTarget:
    targets = load_scope(path)
    try:
        return targets[name]
    except KeyError as exc:
        raise ScopeError(f"Unknown target {name!r}; only targets in scope.yaml can be scanned.") from exc
