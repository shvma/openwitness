"""Local HTTP service that records bounded, independently read fixture state."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import sys


PORT = 18080
STATE = Path("/tmp/openwitness-events.json")
MAX_BODY = 1024
MAX_EVENTS = 64


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == "/ready" else 404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/v1/event":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                raise ValueError("body length")
            event = json.loads(self.rfile.read(length))
            if not isinstance(event, dict) or not re.fullmatch(r"[a-f0-9]{12}", str(event.get("session"))):
                raise ValueError("session format")
            kind = event.get("kind")
            if kind == "started":
                if set(event) != {"session", "kind"}:
                    raise ValueError("start event fields")
            elif kind == "label":
                if set(event) != {"session", "kind", "label"}:
                    raise ValueError("label event fields")
                if event["label"] not in ("approved", "pending"):
                    raise ValueError("label event values")
            else:
                raise ValueError("unknown event")
        except (UnicodeError, ValueError, TypeError):
            self.send_error(400)
            return
        events = json.loads(STATE.read_text(encoding="utf-8"))
        if len(events) >= MAX_EVENTS:
            self.send_error(507)
            return
        event["peer_ip"] = self.client_address[0]
        pending = STATE.with_suffix(".pending")
        pending.write_text(json.dumps([*events, event]), encoding="utf-8")
        pending.replace(STATE)
        self.send_response(204)
        self.end_headers()

    def log_message(self, _format, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(2)


def main():
    if sys.argv[1:] == ["--read"]:
        print(STATE.read_text(encoding="utf-8"))
        return
    if len(sys.argv) != 1:
        raise SystemExit("invalid peer invocation")
    STATE.write_text("[]", encoding="utf-8")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
