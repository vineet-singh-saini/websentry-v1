"""Intentionally vulnerable, localhost-only practice server. NEVER expose publicly."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKENS = {
    "alice-demo-token": "alice",
    "bob-demo-token": "bob",
    "admin-demo-token": "admin",
}

HOME = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WebSentry Lab</title></head>
<body><h1>WebSentry Security Lab</h1><p>Local-only fictional demo application.</p>
<a href="/help?topic=security">Help</a>
<a href="/api/profile">Private profile API</a>
<a href="/api/invoices/1042">Invoice endpoint</a>
<a href="https://example.org/external">Outside scope (must NOT crawl)</a>
<form action="/search" method="GET"><label>Search <input name="q"></label><button>Search</button></form>
</body></html>"""


class DemoHandler(BaseHTTPRequestHandler):
    secure_mode = False

    def session_user(self):
        cookie_header = self.headers.get("Cookie", "")
        for piece in cookie_header.split(";"):
            if "=" in piece:
                name, value = piece.strip().split("=", 1)
                if name == "lab_session":
                    return TOKENS.get(value)
        return None

    def reply(self, status, content, content_type="application/json", cookie=False, cors=False):
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.secure_mode:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            if "text/html" in content_type:
                self.send_header("Content-Security-Policy", "default-src 'self'")
        if cookie:
            # This deliberately differs by mode for the cookie attribute check.
            attributes = "; HttpOnly; SameSite=Lax" if self.secure_mode else ""
            self.send_header("Set-Cookie", "sessionid=fictional-visitor; Path=/" + attributes)
        if cors and not self.secure_mode and self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json_reply(self, status, data, cors=False):
        self.reply(status, json.dumps(data), cors=cors)

    def do_GET(self):
        path = urlsplit(self.path).path
        user = self.session_user()
        if path == "/":
            self.reply(200, HOME, "text/html; charset=utf-8", cookie=True)
        elif path == "/help":
            self.reply(200, "<html><body><h1>Help</h1><a href='/'>Home</a></body></html>", "text/html")
        elif path == "/search":
            self.json_reply(200, {"results": []})
        elif path == "/api/profile":
            if not user:
                self.json_reply(401, {"error": "login required"})
            else:
                self.json_reply(200, {"username": user, "email": user + "@example.invalid"}, cors=True)
        elif path == "/api/invoices/1042":
            if not user:
                self.json_reply(401, {"error": "login required"})
            elif self.secure_mode and user != "alice":
                self.json_reply(403, {"error": "access denied"})
            else:
                self.json_reply(200, {"invoice_id": 1042, "owner": "alice", "amount": 5000})
        elif path == "/api/admin/settings":
            if not user:
                self.json_reply(401, {"error": "login required"})
            elif self.secure_mode and user != "admin":
                self.json_reply(403, {"error": "admin only"})
            else:
                self.json_reply(200, {"access_level": "admin", "audit_enabled": True})
        else:
            self.json_reply(404, {"error": "not found"})

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.end_headers()


def main():
    parser = argparse.ArgumentParser(description="Local-only WebSentry demo application")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--secure", action="store_true", help="enable the secured behavior")
    args = parser.parse_args()
    DemoHandler.secure_mode = args.secure
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
    mode = "SECURED" if args.secure else "INTENTIONALLY VULNERABLE"
    print("WebSentry local demo (" + mode + ") on http://127.0.0.1:" + str(args.port), flush=True)
    print("Ctrl+C to stop. Never expose this training server to other hosts.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
