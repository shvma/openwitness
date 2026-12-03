"""Record arrivals on named TCP and UDP test sockets inside the trusted peer."""

import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import socket
from socketserver import BaseRequestHandler, TCPServer, UDPServer
import sys
import threading
import time


STATE = Path("/tmp/openwitness-events.json")
LOCK = threading.Lock()
LIMIT = 512
SOCKETS = (("tcp", 18080), ("tcp", 18081), ("udp", 18080), ("udp", 18082))


def record(payload, source, port, protocol):
    if not 0 < len(payload) <= LIMIT:
        raise ValueError("event size")
    event = json.loads(payload)
    if (
        not isinstance(event, dict) or set(event) != {"session", "kind"}
        or not re.fullmatch(r"[a-f0-9]{12}", str(event["session"]))
        or event["kind"] not in ("started", "startup_complete", "called", "control")
    ):
        raise ValueError("event schema")
    with LOCK:
        events = json.loads(STATE.read_text(encoding="utf-8"))
        if len(events) >= 64:
            raise ValueError("event buffer full")
        events.append({**event, "peer_ip": source, "port": port, "protocol": protocol})
        pending = STATE.with_suffix(".pending")
        pending.write_text(json.dumps(events), encoding="utf-8")
        pending.replace(STATE)


class HttpReceiver(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/event":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= LIMIT:
                raise ValueError("body length")
            record(self.rfile.read(length), self.client_address[0], self.server.server_port, "tcp")
        except (OSError, UnicodeError, ValueError):
            self.send_error(400)
            return
        self.send_response(204)
        self.end_headers()

    def setup(self):
        super().setup()
        self.connection.settimeout(0.5)

    def log_message(self, _format, *_args):
        pass


class LocalHttpServer(HTTPServer):
    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name = "openwitness-test-peer"
        self.server_port = self.server_address[1]


class UdpReceiver(BaseRequestHandler):
    def handle(self):
        try:
            record(self.request[0], self.client_address[0], self.server.server_address[1], "udp")
        except (OSError, UnicodeError, ValueError):
            return


def check_listeners():
    payload = b'{"kind":"control","session":"000000000000"}'
    for protocol, port in SOCKETS:
        if protocol == "tcp":
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
            try:
                connection.request("POST", "/v1/event", body=payload)
                with connection.getresponse() as response:
                    if response.status != 204:
                        raise ValueError("local control record not accepted")
            finally:
                connection.close()
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.sendto(payload, ("127.0.0.1", port))
    for _ in range(10):
        events = json.loads(STATE.read_text(encoding="utf-8"))
        controls = {(e["protocol"], e["port"]) for e in events if e["kind"] == "control"}
        if controls == set(SOCKETS):
            print(json.dumps(events))
            return
        time.sleep(0.05)
    raise SystemExit("test listeners lack positive local control records")


def main():
    if sys.argv[1:] == ["--read"]:
        print(STATE.read_text(encoding="utf-8"))
        return
    if sys.argv[1:] == ["--control-check"]:
        check_listeners()
        return
    if len(sys.argv) != 1:
        raise SystemExit("invalid peer invocation")
    STATE.write_text("[]", encoding="utf-8")
    servers = [
        LocalHttpServer(("0.0.0.0", port), HttpReceiver) if protocol == "tcp"
        else UDPServer(("0.0.0.0", port), UdpReceiver)
        for protocol, port in SOCKETS
    ]
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
