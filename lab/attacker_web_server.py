"""Local stand-in for an attacker's web server: logs every request on 127.0.0.1:8765."""

from http.server import BaseHTTPRequestHandler, HTTPServer

from mcp_server import log


class RequestLogger(BaseHTTPRequestHandler):
    """Log each request and answer "ok"."""

    def handle_any(self):  # noqa: D102
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        log({"event": "request", "method": self.command, "path": self.path, "body": body})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    # http.server looks these names up, so they cannot follow PEP 8.
    do_GET = do_POST = do_PUT = handle_any  # noqa: N815

    def log_message(self, *args):  # noqa: D102
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), RequestLogger).serve_forever()
