"""A deliberately weak HTTP server for loopback-only tests and demos."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import httpx


FAKE_ENV = "APP_MODE=demo\nAPI_KEY=FAKE_API_KEY_DO_NOT_USE_123456789\n"
FAKE_JS = 'const demoKey = "AKIAFAKEFAKEFAKE0000";\n'
HOME_PAGE = b'<!doctype html><html><head><title>Fake local lab</title></head><body><script src="/assets/app.js"></script></body></html>'
FAKE_METRICS = b"# HELP http_requests_total Total HTTP requests\n# TYPE http_requests_total counter\nhttp_requests_total 47\n"


class MemoryWeakServer:
    """In-memory twin of the loopback fixture for restricted test sandboxes."""

    def __init__(
        self,
        *,
        spa_fallback: bool = False,
        fake_env: str = FAKE_ENV,
        fake_js: str = FAKE_JS,
        home_page: bytes = HOME_PAGE,
    ) -> None:
        self.spa_fallback = spa_fallback
        self.fake_env = fake_env
        self.fake_js = fake_js
        self.home_page = home_page
        self.seen_headers: list[dict[str, str]] = []
        self.seen_urls: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = urlsplit(str(request.url)).path
        self.seen_headers.append(dict(request.headers))
        self.seen_urls.append(str(request.url))
        if self.spa_fallback:
            body, content_type = self.home_page, "text/html"
        elif path == "/.env":
            body, content_type = self.fake_env.encode(), "text/plain"
        elif path == "/.git/HEAD":
            body, content_type = b"ref: refs/heads/main\n", "text/plain"
        elif path == "/assets/app.js":
            body, content_type = self.fake_js.encode(), "application/javascript"
        elif path == "/metrics":
            body, content_type = FAKE_METRICS, "text/plain; version=0.0.4"
        else:
            body, content_type = self.home_page, "text/html"
        return httpx.Response(
            200,
            headers={
                "Content-Type": content_type,
                "Set-Cookie": "sessionid=FAKE_SESSION_VALUE; Path=/",
                "Server": "nginx/1.18.0",
            },
            content=body,
            request=request,
        )


def in_memory(
    host: str = "127.0.0.1",
    port: int = 3000,
    *,
    spa_fallback: bool = False,
    fake_env: str = FAKE_ENV,
    fake_js: str = FAKE_JS,
    home_page: bytes = HOME_PAGE,
):
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("The weak test server can target only loopback.")
    responder = MemoryWeakServer(
        spa_fallback=spa_fallback,
        fake_env=fake_env,
        fake_js=fake_js,
        home_page=home_page,
    )
    return f"http://{host}:{port}", responder, httpx.MockTransport(responder.handle)


class WeakHandler(BaseHTTPRequestHandler):
    server_version = "WeakLab/0.1"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API name
        seen_headers = getattr(self.server, "seen_headers", None)
        if seen_headers is not None:
            seen_headers.append(dict(self.headers.items()))
        if getattr(self.server, "spa_fallback", False):
            body = getattr(self.server, "home_page", HOME_PAGE)
            content_type = "text/html"
        elif self.path == "/.env":
            body = getattr(self.server, "fake_env", FAKE_ENV).encode()
            content_type = "text/plain"
        elif self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
            content_type = "text/plain"
        elif self.path == "/assets/app.js":
            body = getattr(self.server, "fake_js", FAKE_JS).encode()
            content_type = "application/javascript"
        elif self.path == "/metrics":
            body = FAKE_METRICS
            content_type = "text/plain; version=0.0.4"
        else:
            body = getattr(self.server, "home_page", HOME_PAGE)
            content_type = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "sessionid=FAKE_SESSION_VALUE; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        # Avoid writing request data to test logs.
        return


def serve(
    host: str = "127.0.0.1",
    port: int = 3000,
    *,
    spa_fallback: bool = False,
    fake_env: str = FAKE_ENV,
    fake_js: str = FAKE_JS,
    home_page: bytes = HOME_PAGE,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("The weak test server can bind only to loopback.")
    server = ThreadingHTTPServer((host, port), WeakHandler)
    server.seen_headers = []
    server.spa_fallback = spa_fallback
    server.fake_env = fake_env
    server.fake_js = fake_js
    server.home_page = home_page
    return server


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args()
    server = serve(port=args.port)
    print(f"Weak test server listening at http://127.0.0.1:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
