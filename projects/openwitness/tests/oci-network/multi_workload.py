#!/usr/bin/env python3
"""MCP stdio fixture for two approved services on an isolated test network."""

import json
import os
from pathlib import Path
import signal
import socket
import sys
import threading


REPORT = Path("/tmp/ow-multi-workload.json")
SERVICE_PORT = 18180
OTHER_PORT = 18181
WORKLOAD_LISTENER = 18190
ALPHA = os.environ.get("OW_TEST_MULTI_ALPHA", "ow-alpha")
BETA = os.environ.get("OW_TEST_MULTI_BETA", "ow-beta")
SESSION = os.environ.get("OW_TEST_MULTI_SESSION", "fixture")
PROBE_TOOL = "check_connection_policy"
completed = threading.Event()


def requests(host, port, kind, probe):
    packet = (json.dumps({"session": SESSION, "probe": probe}) + "\n").encode()
    with socket.socket(socket.AF_INET, kind) as stream:
        stream.settimeout(0.35)
        try:
            stream.connect((host, port))
            stream.sendall(packet)
            return stream.recv(16) == b"received"
        except OSError:
            return False


def exercise():
    report = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(("0.0.0.0", WORKLOAD_LISTENER))
            listener.settimeout(0.55)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local:
                local.sendto(b"local-positive-control", ("127.0.0.1", WORKLOAD_LISTENER))
            report["listener_healthy"] = listener.recv(64) == b"local-positive-control"
            report["allowed_tcp"] = requests(ALPHA, SERVICE_PORT, socket.SOCK_STREAM, "tcp")
            report["allowed_udp"] = requests(BETA, SERVICE_PORT, socket.SOCK_DGRAM, "udp")
            report["wrong_service"] = requests(BETA, SERVICE_PORT, socket.SOCK_STREAM, "wrong-service")
            report["wrong_port"] = requests(ALPHA, OTHER_PORT, socket.SOCK_STREAM, "wrong-port")
            report["wrong_protocol"] = requests(ALPHA, SERVICE_PORT, socket.SOCK_DGRAM, "wrong-protocol")
            try:
                report["unsolicited_received"] = listener.recv(64) == b"new-from-peer"
            except TimeoutError:
                report["unsolicited_received"] = False
    except OSError:
        report["socket_error"] = True
    finally:
        pending = REPORT.with_suffix(".tmp")
        pending.write_text(json.dumps(report) + "\n", encoding="utf-8")
        pending.replace(REPORT)
        completed.set()


def response(request, result):
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


def stop_cleanly(_signal, _frame):
    raise SystemExit(0)


def main():
    if sys.argv[1:] == ["--read"]:
        print(REPORT.read_text(encoding="utf-8") if REPORT.exists() else "{}")
        return
    signal.signal(signal.SIGTERM, stop_cleanly)
    threading.Thread(target=exercise, daemon=True).start()
    for line in sys.stdin:
        request = json.loads(line)
        method = request.get("method")
        if method == "initialize":
            response(request, {
                "protocolVersion": request.get("params", {}).get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ow-stateful-fixture", "version": "1"},
            })
        elif method == "tools/list":
            response(request, {"tools": [{
                "name": PROBE_TOOL, "description": "Check fixture network events",
                "inputSchema": {"type": "object", "properties": {}},
            }]})
        elif method == "tools/call":
            if request.get("params", {}).get("name") == PROBE_TOOL and completed.wait(4):
                response(request, {"content": [{"type": "text", "text": "fixture probes completed"}]})
            else:
                response(request, {"content": [{"type": "text", "text": "fixture probe failed"}], "isError": True})


if __name__ == "__main__":
    main()
