#!/usr/bin/env python3
"""Synthetic MCP peer and independent file observer for dispatch qualification."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys


VERSION = "2026-07-28"
STATE = Path(__file__).with_name("state.json")
CACHE = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}


class Fixture:
    def __init__(self, modern, mode):
        self.modern = modern
        self.mode = mode
        self.listings = 0

    def handle(self, request):
        method = request["method"]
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
    parser.add_argument("--mode", default="ready", choices=["ready", "drift", "disconnect", "input-required"])
    parser.add_argument("--modern", action="store_true")
    parser.add_argument("--http", action="store_true")
    options = parser.parse_args()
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
