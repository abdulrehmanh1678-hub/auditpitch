import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from auditpitch.model import Snapshot


@pytest.fixture
def page():
    """Build a Snapshot from a body fragment, with any field overridden."""

    def make(body="", head="", **kw):
        filler = "<p>" + "Plain words about this business. " * 10 + "</p>"
        html = f'<html lang="en"><head>{head}</head><body>{body}{filler}</body></html>'
        return Snapshot(**{"url": "https://shop.example/", "html": html, **kw})

    return make


@pytest.fixture
def server():
    """A real local web server. Set routes[path] = (status, headers, body)."""
    routes, hits = {}, []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.command, self.path))
            status, headers, body = routes.get(self.path, (404, {}, b"missing"))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, *_args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    httpd.routes, httpd.hits = routes, hits
    httpd.url = f"http://127.0.0.1:{httpd.server_port}"
    yield httpd
    httpd.shutdown()
    httpd.server_close()
