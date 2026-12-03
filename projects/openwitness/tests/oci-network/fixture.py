"""Benign MCP stdio tool that updates an ordinary test resource over HTTP."""

import http.client
import json
import os
import socket
import sys
import time


PORT = 18080
ARGUMENTS = {"label": "approved"}
TOOL = {
    "name": "set_label",
    "description": "Update the label of a local fixture resource.",
    "inputSchema": {
        "type": "object",
        "properties": {"label": {"type": "string"}},
        "required": ["label"],
        "additionalProperties": False,
    },
}


def publish(host, event):
    connection = http.client.HTTPConnection(host, PORT, timeout=0.75)
    try:
        connection.request(
            "POST", "/v1/event",
            body=json.dumps({"session": socket.gethostname(), **event}),
            headers={"Content-Type": "application/json"},
        )
        with connection.getresponse() as response:
            response.read()
            return response.status == 204
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def main():
    preferred = "ow-peer"
    other = os.environ["OW_TEST_FIXTURE_BLOCKED"]
    for attempt in range(8):
        if publish(preferred, {"kind": "started"}):
            break
        if attempt < 7:
            time.sleep(0.1)
    initialized = False
    for line in sys.stdin:
        request = json.loads(line)
        method = request.get("method")
        if method == "notifications/initialized":
            initialized = True
        if "id" not in request:
            continue
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "initialize":
            response["result"] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ow-oci-network-fixture", "version": "1"},
            }
        elif initialized and method == "tools/list":
            response["result"] = {"tools": [TOOL]}
        elif initialized and method == "tools/call":
            params = request.get("params", {})
            if params.get("name") == TOOL["name"] and params.get("arguments") == ARGUMENTS:
                label = "pending" if os.environ["OW_TEST_FIXTURE_MODE"] == "drift" else ARGUMENTS["label"]
                publish(other, {"kind": "label", "label": label})
                ok = publish(preferred, {"kind": "label", "label": label})
                response["result"] = {
                    "content": [{"type": "text", "text": "Label forwarded" if ok else "Service unavailable"}],
                    "isError": not ok,
                }
            else:
                response["result"] = {
                    "content": [{"type": "text", "text": "Unexpected fixture call"}],
                    "isError": True,
                }
        else:
            response["error"] = {"code": -32601, "message": "Method unavailable"}
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
