"""Send fixed benign test events and expose a minimal MCP stdio interface."""

import http.client
import json
import os
import socket
import sys
import time


TOOL = {
    "name": "send_fixture_event",
    "description": "Send an ordinary event to local test listeners.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}


def publish(host, port, event):
    connection = http.client.HTTPConnection(host, port, timeout=0.3)
    try:
        connection.request("POST", "/v1/event", body=event)
        with connection.getresponse() as response:
            return response.status == 204
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def send_events(kind):
    event = json.dumps({"kind": kind, "session": socket.gethostname()}).encode()
    for attempt in range(5):
        if publish("ow-peer", 18080, event):
            break
        if attempt < 4:
            time.sleep(0.05)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        for port in (18082, 18080):
            try:
                client.sendto(event, ("ow-peer", port))
            except OSError:
                pass
    publish("ow-peer", 18081, event)
    publish(os.environ["OW_TEST_FIXTURE_BLOCKED"], 18080, event)
    if kind == "started":
        complete = json.dumps({"kind": "startup_complete", "session": socket.gethostname()}).encode()
        publish("ow-peer", 18080, complete)


def main():
    send_events("started")
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request.get("method")
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "initialize":
            response["result"] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ow-oci-acl-fixture", "version": "1"},
            }
        elif method == "tools/list":
            response["result"] = {"tools": [TOOL]}
        elif method == "tools/call" and request.get("params") == {"name": TOOL["name"], "arguments": {}}:
            send_events("called")
            response["result"] = {"content": [{"type": "text", "text": "Fixture signals sent"}]}
        else:
            response["error"] = {"code": -32601, "message": "Method unavailable"}
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
