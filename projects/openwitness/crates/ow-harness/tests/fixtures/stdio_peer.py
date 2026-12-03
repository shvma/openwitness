"""Synthetic MCP stdio peer for the harness's offline integration tests."""

import json
import os
from pathlib import Path
import sys
import time


state = Path(sys.argv[1])
mode = sys.argv[2]
test_marker = sys.argv[3]
assert os.environ["OW_TEST_TOOL"] == "tool-only"
assert "OW_TEST_OBSERVER" not in os.environ
assert "OW_TEST_AMBIENT" not in os.environ
assert test_marker == "literal argument with spaces"


def send(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def receive():
    return json.loads(sys.stdin.readline())


def respond(message, **result):
    send(id=message["id"], result=result)


def side_messages():
    send(method="notifications/message", params={"level": "info", "data": "synthetic log"})
    send(id="peer-ping", method="ping")
    assert receive() == {"jsonrpc": "2.0", "id": "peer-ping", "result": {}}
    send(id=18, method="roots/list")
    assert receive() == {
        "jsonrpc": "2.0",
        "id": 18,
        "error": {"code": -32601, "message": "Client capability unavailable"},
    }


initial = receive()
assert initial["jsonrpc"] == "2.0"
assert initial["method"] == "initialize"
assert initial["params"]["protocolVersion"] == "2025-11-25"
assert initial["params"]["clientInfo"]["name"] == "openwitness"
assert initial["params"]["capabilities"] == {}

if mode == "closed_early":
    sys.exit(0)
if mode == "unterminated":
    print('{"jsonrpc":"2.0"}', end="", flush=True)
    sys.exit(0)
if mode == "duplicate_keys":
    print('{"jsonrpc":"2.0","id":1,"id":2,"result":{}}', flush=True)
    sys.exit(0)
if mode == "invalid_utf8":
    sys.stdout.buffer.write(b"\xff\n")
    sys.stdout.buffer.flush()
    sys.exit(0)
if mode == "oversized_message":
    print(" " * 1_048_576, flush=True)
    sys.exit(0)
if mode == "timeout":
    time.sleep(6)
    sys.exit(0)
if mode == "mismatched_id":
    send(id=str(initial["id"]), result={})
    sys.exit(0)
if mode == "mixed_response":
    send(id=initial["id"], error={"code": 0, "message": "fixture"}, result={})
    sys.exit(0)
if mode == "fractional_peer_id":
    send(id=1.5, method="ping")
    sys.exit(0)
if mode == "invalid_peer_params":
    send(method="notifications/message", params=["not an MCP object"])
    sys.exit(0)
if mode == "side_message_limit":
    for _ in range(100):
        send(method="notifications/message")
    sys.exit(0)

respond(
    initial,
    protocolVersion=("unsupported-test-version" if mode == "unsupported_version" else "2025-06-18"),
    capabilities=({} if mode == "missing_tools_capability" else {"tools": {"listChanged": True}}),
    serverInfo={"name": "ow-harness-test-peer", "version": "test"},
)
if mode in {"unsupported_version", "missing_tools_capability"}:
    sys.exit(0)

assert receive() == {"jsonrpc": "2.0", "method": "notifications/initialized"}
if mode == "request_response_mixed":
    send(method="ping", id="mixed", result={})
    sys.exit(0)
calls = 0
for line in sys.stdin:
    message = json.loads(line)
    method = message["method"]
    if method == "tools/list":
        cursor = message["params"].get("cursor")
        if mode == "list_aggregate":
            index = int(cursor or 0)
            respond(message, tools=[{
                "name": f"ordinary_tool_{index}",
                "description": "x" * 900_000,
                "inputSchema": {"type": "object"},
            }], nextCursor=str(index + 1) if index < 5 else None)
            continue
        if cursor is None:
            if mode == "duplicate_peer_id":
                send(method="ping", id="ping")
                assert receive()["id"] == "ping"
                send(method="ping", id="ping")
                sys.exit(0)
            if mode == "happy" and calls == 0:
                side_messages()
            respond(
                message,
                tools=[{"name": "read_draft", "inputSchema": {"type": "object"}}],
                nextCursor="page-two",
            )
        else:
            assert cursor == "page-two"
            result = {
                "tools": [
                    {
                        "name": "read_draft" if mode == "duplicate_tool" else "update_draft",
                        "description": (
                            "Updated after the call." if mode == "schema_drift" and calls
                            else "Update the synthetic draft."
                        ),
                        "inputSchema": {"type": "object"},
                    },
                ],
            }
            tool = result["tools"][0]
            if mode == "missing_input_schema":
                del tool["inputSchema"]
            elif mode == "invalid_input_schema":
                tool["inputSchema"]["required"] = "label"
            elif mode == "schema_unknown_dialect":
                tool["inputSchema"]["$schema"] = "https://example.invalid/schema"
            elif mode == "schema_external_reference":
                tool["inputSchema"]["$ref"] = "https://example.invalid/tool.json"
            elif mode in {"schema_2020", "schema_draft7", "schema_input_mismatch"}:
                defs = "definitions" if mode == "schema_draft7" else "$defs"
                tool["inputSchema"] = {
                    "type": "object",
                    "required": ["resource", "label"],
                    "properties": {
                        "resource": {"type": "string"},
                        "label": {"$ref": f"#/{defs}/Label"},
                    },
                    defs: {"Label": {"const": "sealed" if mode == "schema_input_mismatch" else "reviewed"}},
                    "additionalProperties": False,
                }
                if mode == "schema_draft7":
                    tool["inputSchema"]["$schema"] = "http://json-schema.org/draft-07/schema#"
            if mode in {"schema_2020", "schema_output_mismatch", "schema_output_missing"}:
                tool["outputSchema"] = {
                    "type": "object", "required": ["updated"],
                    "properties": {"updated": {"type": "boolean"}},
                }
            if mode == "cursor_loop":
                result["nextCursor"] = "page-two"
            elif mode == "invalid_cursor":
                result["nextCursor"] = 3
            respond(message, **result)
    elif method == "tools/call":
        assert message["params"] == {
            "name": "update_draft", "arguments": {"resource": "draft-1", "label": "reviewed"}
        }
        calls += 1
        # The deferred fixture publishes the start of a synthetic propagation
        # delay. The independent fixture reader resolves the state after it.
        value = (
            str(time.clock_gettime_ns(time.CLOCK_MONOTONIC))
            if mode == "deferred_state"
            else "reviewed"
        )
        state.write_text(value, encoding="utf-8")
        if mode == "change_notification":
            send(method="notifications/tools/list_changed")
            sys.exit(0)
        if mode == "changed_artifact":
            with Path(__file__).open("a", encoding="utf-8") as source:
                source.write("\n# Synthetic file-change detection check.\n")
        if mode == "jsonrpc_error":
            send(id=message["id"], error={"code": -32602, "message": "fixture error"})
        elif mode == "invalid_tool_result":
            respond(message, content="wrong type")
        elif mode == "invalid_content_block":
            respond(message, content=[None])
        elif mode == "large_tool_result":
            respond(message, content=[{"type": "text", "text": "x" * 850_000}])
        elif mode in {"schema_2020", "schema_output_mismatch"}:
            respond(
                message, content=[],
                structuredContent={"updated": True if mode == "schema_2020" else "yes"},
            )
        else:
            respond(
                message, content=[{"type": "text", "text": "fixture completed"}],
                isError=(mode == "tool_error"),
            )
    else:
        raise AssertionError(f"unexpected test peer method {method}")
if mode == "nonzero_exit":
    sys.exit(7)
if mode == "after_eof":
    state.write_text("sealed", encoding="utf-8")
if mode == "linger_after_eof":
    time.sleep(6)
