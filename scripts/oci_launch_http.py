"""One authenticated, preconfigured OCI launch on IPv4 loopback."""

import hmac
import json
import os
import re
import socket
import stat
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer


def read_token(path):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("launch token must be a regular file")
    # A non-regular file substituted after stat must not block token loading.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        mode = os.fstat(source.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError("launch token must be a private regular file")
        token = source.read(257)
    if len(token) > 256 or not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", token.strip()):
        raise ValueError("launch token must contain 32–128 URL-safe characters")
    return b"Bearer " + token.strip()


class LaunchServer(HTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address


def serve(options, launch, write_report):
    token = read_token(options.token_file)
    output = options.output.resolve()
    output.mkdir(mode=0o700)
    attempted = False
    watch_enabled = getattr(options, "watch", False)

    class Handler(BaseHTTPRequestHandler):
        def handle_one_request(self):
            def end_header_read():
                try:
                    self.connection.shutdown(socket.SHUT_RD)
                except OSError:
                    pass

            self.header_deadline = threading.Timer(5, end_header_read)
            self.header_deadline.daemon = True
            self.header_deadline.start()
            try:
                super().handle_one_request()
            finally:
                self.header_deadline.cancel()

        def parse_request(self):
            try:
                return super().parse_request()
            finally:
                self.header_deadline.cancel()

        def reply(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.close_connection = True
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            nonlocal attempted
            if self.path != "/v1/launch":
                self.reply(404, {"error": "not_found"})
                return
            authorization = self.headers.get_all("Authorization", [])
            if len(authorization) != 1 or not hmac.compare_digest(
                authorization[0].encode("latin-1"), token,
            ):
                self.reply(401, {"error": "unauthorized"})
                return
            if (
                self.headers.get_all("Content-Length", []) not in ([], ["0"])
                or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Expect")
            ):
                self.reply(400, {"error": "request_must_be_empty"})
                return
            if attempted:
                self.reply(409, {"error": "launch_already_attempted"})
                return
            attempted = True
            request_id = uuid.uuid4().hex
            started = False

            def announce_watch(decision, runtime):
                nonlocal started
                started = True
                # Finish the accepted request without sharing the audit loop with new requests.
                self.server.server_close()
                self.reply(200, {"request_id": request_id, "exit_code": 0, "decision": decision, "runtime": runtime})

            if watch_enabled:
                code, decision, runtime = launch(output / request_id, announce_watch)
                self.server.watch_exit_code = code
                if started:
                    return
            else:
                code, decision, runtime = launch(output / request_id)
            self.reply(
                {0: 200, 2: 503, 3: 403, 4: 409, 5: 503, 130: 503}[code],
                {"request_id": request_id, "exit_code": code, "decision": decision, "runtime": runtime},
            )

        def log_message(self, _format, *_args):
            return

    with LaunchServer(("127.0.0.1", options.port), Handler) as server:
        address, port = server.server_address
        write_report(output / "ready.json", {"address": address, "port": port})
        if not watch_enabled:
            server.serve_forever()
        else:
            server.watch_exit_code = None
            while server.watch_exit_code is None:
                server.handle_request()
            return server.watch_exit_code
