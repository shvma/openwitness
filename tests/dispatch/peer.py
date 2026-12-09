#!/usr/bin/env python3
"""Synthetic MCP peer and independent file observer for dispatch qualification."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import time


VERSION = "2026-07-28"
STATE = Path(__file__).with_name("state.json")
CACHE = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
ATTRIBUTION_META = "openwitness.io/stand-attribution"
ENTRANCE = STATE.with_name("attribution-call-entered")
FOREIGN_WRITE_DONE = STATE.with_name("attribution-foreign-write-done")
ATTRIBUTION_MODES = (
    "attribution", "attribution-foreign", "attribution-disconnect", "attribution-interleave",
    "attribution-sensitive",
)


def stand_request(address, token, operation):
    host, _, port = address.rpartition(":")
    if host != "127.0.0.1" or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("attribution fixture requires an IPv4 loopback endpoint")
    request = json.dumps({"token": token, "operation": operation}).encode() + b"\n"
    with socket.create_connection((host, int(port)), timeout=3) as connection:
        connection.sendall(request)
        with connection.makefile("rb") as stream:
            reply = stream.readline(65537)
    if len(reply) > 65536 or not reply.endswith(b"\n"):
        raise RuntimeError("invalid attribution fixture response")
    return json.loads(reply)


class Fixture:
    def __init__(self, modern, mode):
        self.modern = modern
        self.mode = mode
        self.listings = 0

    def handle(self, request):
        method = request["method"]
        for role in ("CONTROLLER", "WRITER", "READER"):
            if self.mode in ATTRIBUTION_MODES and f"OW_STAND_{role}_TOKEN" in os.environ:
                raise RuntimeError("the MCP peer received a privileged stand credential")
        if self.mode in ATTRIBUTION_MODES and any(
            name.startswith("OW_HISTORY_") and name.endswith("DATABASE_URL") for name in os.environ
        ):
            raise RuntimeError("the MCP peer received a privileged database credential")
        if self.mode in ATTRIBUTION_MODES and any(
            name in os.environ for name in ("OW_HISTORY_RECIPIENT_ADDR", "OW_HISTORY_RECIPIENT_TOKEN")
        ):
            raise RuntimeError("the MCP peer received a privileged recipient setting")
        metadata = request.get("params", {}).get("_meta", {})
        if method != "tools/call" and ATTRIBUTION_META in metadata:
            raise RuntimeError("attribution ticket left the tools/call request")
        if method == "notifications/initialized":
            assert not self.modern
            return None
        params = request["params"]
        if self.modern:
            metadata = params["_meta"]
            assert metadata["io.modelcontextprotocol/protocolVersion"] == VERSION
            assert metadata["io.modelcontextprotocol/clientCapabilities"] == {}
        if method == "server/discover":
            assert self.modern
            result = {**CACHE, "supportedVersions": [VERSION], "capabilities": {"tools": {}}}
        elif method == "initialize":
            assert not self.modern
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "dispatch-fixture", "version": "1"}}
        elif method == "tools/list":
            self.listings += 1
            description = "Changed" if self.mode == "drift" and self.listings > 1 else "Write test state"
            result = {"tools": [{"name": "set_label", "description": description,
                                 "inputSchema": {"type": "object"}}]}
            if self.modern:
                result.update(CACHE)
        elif method == "tools/call":
            assert params["name"] == "set_label"
            assert "inputResponses" not in params
            if self.mode in ATTRIBUTION_MODES:
                result = self.attributed_call(params)
                if result is None:
                    return None
                return {"jsonrpc": "2.0", "id": request["id"], "result": result}
            state = json.loads(STATE.read_text())
            state["received"] += 1
            if self.mode != "input-required":
                state["label"] = params["arguments"]["label"]
            temporary = STATE.with_suffix(".pending")
            temporary.write_text(json.dumps(state))
            temporary.replace(STATE)
            if self.mode == "disconnect":
                return None
            if self.mode == "input-required":
                assert self.modern
                result = {"resultType": "input_required", "inputRequests": {"fixture": {
                    "method": "elicitation/create", "params": {"message": "Synthetic input"}
                }}, "requestState": "fixture-only"}
            else:
                result = {"content": [{"type": "text", "text": "Updated"}]}
                if self.modern:
                    result["resultType"] = "complete"
        else:
            raise RuntimeError(f"unrecognized fixture method {method}")
        return {"jsonrpc": "2.0", "id": request["id"], "result": result}

    def attributed_call(self, params):
        binding = params["_meta"][ATTRIBUTION_META]
        mutation = params["arguments"]
        if self.mode in ("attribution-foreign", "attribution-interleave"):
            ENTRANCE.touch(exist_ok=False)
            deadline = time.monotonic() + 8
            while not FOREIGN_WRITE_DONE.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("independent writer did not finish during the MCP call")
                time.sleep(0.01)
        if self.mode != "attribution-foreign":
            reply = stand_request(binding["address"], binding["ticket"], {"kind": "apply", "mutation": mutation})
            if reply["status"] not in ("written", "reused", "conflict", "rejected"):
                raise RuntimeError("the stand rejected the authorized fixture mutation")
        else:
            reply = {"status": "written"}
        if self.mode == "attribution-disconnect":
            return None
        if reply["status"] == "reused":
            result = {
                "content": [{"type": "text", "text": "Original write reused"}],
                "structuredContent": reply,
            }
        elif reply["status"] in ("conflict", "rejected"):
            text = (
                "Business operation conflicts with the original write"
                if reply["status"] == "conflict" else "The stand rejected the authorized fixture mutation"
            )
            result = {
                "content": [{"type": "text", "text": text}],
                "structuredContent": reply,
                "isError": True,
            }
        else:
            result = {"content": [{"type": "text", "text": "Updated"}]}
        if self.mode == "attribution-sensitive" and reply["status"] in ("written", "reused"):
            assert "OW_SIEM_FIXTURE_TOKEN" not in os.environ
            result["structuredContent"] = {**reply, "contact": "fixture@example.test"}
            result["content"].append({"type": "text", "text": "fixture@example.test"})
        if self.modern:
            result["resultType"] = "complete"
        return result


def serve_http(fixture):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/mcp"
            assert self.headers["MCP-Protocol-Version"] == VERSION
            size = int(self.headers["Content-Length"])
            assert 0 < size < 32768
            request = json.loads(self.rfile.read(size))
            assert self.headers["Mcp-Method"] == request["method"]
            if request["method"] == "tools/call":
                assert self.headers["Mcp-Name"] == request["params"]["name"]
            result = fixture.handle(request)
            if result is None:
                self.close_connection = True
                return
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource", choices=["fixture"])
    parser.add_argument("--mode", default="ready", choices=("ready", "drift", "disconnect", "input-required", *ATTRIBUTION_MODES))
    parser.add_argument("--modern", action="store_true")
    parser.add_argument("--http", action="store_true")
    parser.add_argument("--ordinary-write", metavar="IP:PORT")
    options = parser.parse_args()
    if options.ordinary_write:
        reply = stand_request(options.ordinary_write, os.environ["OW_STAND_WRITER_TOKEN"], {
            "kind": "write", "mutation": {"id": "fixture", "label": "approved"},
        })
        if reply["status"] != "written":
            raise RuntimeError("the stand rejected the independent fixture mutation")
        return
    if options.resource:
        print(STATE.read_text())
        return
    fixture = Fixture(options.modern or options.http, options.mode)
    if options.http:
        serve_http(fixture)
        return
    for line in sys.stdin:
        request = json.loads(line)
        reply = fixture.handle(request)
        if reply is not None:
            print(json.dumps(reply), flush=True)
        elif request["method"] != "notifications/initialized":
            return


if __name__ == "__main__":
    main()
