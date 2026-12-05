"""Minimal Passport + Manager stub for the usage-outbox E2E scenario."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

USAGE = []


class Handler(BaseHTTPRequestHandler):
    def _read(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length else b""

    def _json(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            self._json(200, {"status": "ok"})
        elif self.path == "/usage":
            self._json(200, USAGE)
        else:
            self._json(200, {"is_active": True})

    def do_POST(self):
        body = self._read()
        if self.path.startswith("/oauth/token"):
            self._json(200, {
                "access_token": "stub",
                "expires_in": 3600,
                "token_type": "Bearer",
                "scope": "stub",
            })
        elif self.path.startswith("/usage"):
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = body.decode("utf-8", "replace")
            USAGE.append(payload)
            with open("/tmp/usage.jsonl", "a", encoding="utf-8") as log:
                log.write(json.dumps(payload) + "\n")
            events = payload if isinstance(payload, list) else [payload]
            results = [
                {"identifier": event.get("identifier"), "status": "accepted"}
                for event in events if isinstance(event, dict)
            ]
            self._json(202, {"results": results})
        else:
            self._json(202, {"ok": True})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()