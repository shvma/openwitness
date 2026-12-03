"""Minimal MCP stdio subprocess for the adapter integration check."""

import json
import sys


TOOL = {
    "name": "review",
    "description": "Synthetic issue review",
    "inputSchema": {"type": "object"},
}


def main():
    for line in sys.stdin:
        message = json.loads(line)
        method = message["method"]
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            result = {
                "protocolVersion": "2025-11-25",
                "serverInfo": {"name": "issue-fixture", "version": "1.0"},
                "capabilities": {"tools": {}},
            }
        elif method == "tools/list":
            result = {"tools": [TOOL]}
        elif method == "tools/call" and message["params"] == {"name": "review", "arguments": {}}:
            result = {"content": [{"type": "text", "text": "reviewed"}]}
        else:
            raise ValueError(f"unexpected fixture method {method}")
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)


if __name__ == "__main__":
    main()
