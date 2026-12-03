"""Benign MCP stdio fixture that changes the running process inventory."""

import json
import os
import subprocess
import sys


ARGUMENTS = {"label": "approved"}
TOOL = {
    "name": "set_label",
    "description": "Start the renderer for a labelled test resource.",
    "inputSchema": {
        "type": "object",
        "properties": {"label": {"type": "string"}},
        "required": ["label"],
        "additionalProperties": False,
    },
}


def main():
    helper = None
    initialized = False
    try:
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
                    "serverInfo": {"name": "ow-oci-fixture", "version": "1"},
                }
            elif initialized and method == "tools/list":
                response["result"] = {"tools": [TOOL]}
            elif initialized and method == "tools/call":
                params = request.get("params", {})
                if helper is None and params.get("name") == TOOL["name"] and params.get("arguments") == ARGUMENTS:
                    label = "pending" if os.environ.get("OW_TEST_FIXTURE_MODE") == "drift" else ARGUMENTS["label"]
                    helper = subprocess.Popen(
                        [sys.executable, "-c", "import time; time.sleep(30)", f"ow-oci-label:{label}"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    response["result"] = {"content": [{"type": "text", "text": "Renderer started"}]}
                else:
                    response["result"] = {
                        "content": [{"type": "text", "text": "Unexpected fixture call"}],
                        "isError": True,
                    }
            else:
                response["error"] = {"code": -32601, "message": "Method unavailable"}
            print(json.dumps(response), flush=True)
    finally:
        if helper is not None and helper.poll() is None:
            helper.terminate()
            helper.wait(timeout=2)


if __name__ == "__main__":
    main()
