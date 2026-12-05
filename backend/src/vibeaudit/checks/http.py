"""Small HTTP layer that refuses cross-host requests and redirects."""

from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from vibeaudit.scope import ScopeError, ScopeTarget


USER_AGENT = "VibeAudit/0.1 (local audit)"


@dataclass(frozen=True)
class HttpSnapshot:
    url: str
    status_code: int
    headers: dict[str, str]
    set_cookies: list[str]
    body: bytes
    truncated: bool

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    if not parsed.hostname or parsed.username or parsed.password:
        raise ScopeError("Request URL is not a valid target URL.")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, parsed.hostname.lower(), port


class HttpContext:
    """Own one scan's HTTP client, target boundary, and request pacing."""

    def __init__(
        self,
        target: ScopeTarget,
        *,
        timeout_seconds: float,
        requests_per_second: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.target = target
        self.minimum_interval = 1.0 / max(0.01, requests_per_second)
        self._last_request_at = 0.0
        self.client = httpx.Client(
            timeout=timeout_seconds,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/javascript,*/*;q=0.5"},
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def url_for_path(self, path: str) -> str:
        if not isinstance(path, str) or any(ord(char) < 32 or ord(char) == 127 for char in path):
            raise ScopeError("Invalid request path.")
        url = urljoin(self.target.url.rstrip("/") + "/", path.lstrip("/"))
        self._assert_same_target(url)
        return url

    def get_path(self, path: str, *, max_bytes: int = 2 * 1024 * 1024) -> HttpSnapshot:
        return self.get_url(self.url_for_path(path), max_bytes=max_bytes)

    def get_url(self, url: str, *, max_bytes: int = 2 * 1024 * 1024) -> HttpSnapshot:
        self._assert_same_target(url)
        if max_bytes < 1:
            raise ValueError("Response size limit must be positive.")
        delay = self.minimum_interval - (time.monotonic() - self._last_request_at)
        if delay > 0:
            time.sleep(delay)
        self._last_request_at = time.monotonic()
        body = bytearray()
        truncated = False
        with self.client.stream("GET", url) as response:
            set_cookies = response.headers.get_list("set-cookie")
            for chunk in response.iter_bytes():
                remaining = max_bytes - len(body)
                if remaining > 0:
                    body.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated = True
                    break
            snapshot = HttpSnapshot(
                url=str(response.url),
                status_code=response.status_code,
                headers=dict(response.headers),
                set_cookies=set_cookies,
                body=bytes(body),
                truncated=truncated,
            )
        # Do not carry site cookies into later, unrelated checks in this scan.
        self.client.cookies.clear()
        return snapshot

    def _assert_same_target(self, url: str) -> None:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ScopeError("Request URL is not allowed.")
        if _origin(url) != _origin(self.target.url):
            raise ScopeError("Cross-host requests are blocked, including redirects and script URLs.")
