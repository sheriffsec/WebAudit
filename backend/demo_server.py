"""A deliberately weak, loopback-only demo site for testing the report."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


FAKE_ENV = b"APP_MODE=demo\nAPI_KEY=FAKE_VALUE_DO_NOT_USE_123456\n"
FAKE_JS = b'const demoKey = "AKIAFAKEFAKEFAKE0000";\n'
FAKE_METRICS = b"# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\nhttp_requests_total 47\n"
HOME = b'<!doctype html><html><head><title>Local demo target</title></head><body><p>VibeAudit local test page</p><script src="/assets/app.js"></script></body></html>'


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == "/":
            body, content_type, status = HOME, "text/html; charset=utf-8", 200
        elif self.path == "/metrics":
            body, content_type, status = FAKE_METRICS, "text/plain; version=0.0.4", 200
        elif self.path == "/.env":
            body, content_type, status = FAKE_ENV, "text/plain", 200
        elif self.path == "/.git/HEAD":
            body, content_type, status = b"ref: refs/heads/main\n", "text/plain", 200
        elif self.path == "/assets/app.js":
            body, content_type, status = FAKE_JS, "application/javascript", 200
        else:
            body, content_type, status = b"Not found\n", "text/plain", 404
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-VibeAudit-Demo", "local-nginx-metrics-demo")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def serve() -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", 3000), DemoHandler)


if __name__ == "__main__":
    server = serve()
    print("Simulated nginx demo site listening at http://127.0.0.1:3000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
