#!/usr/bin/env python3
"""Trusted local TCP/UDP fixture with an independently readable receipt log."""

import json
import re
import socket
import sys
import threading
from pathlib import Path


STATE = Path("/tmp/ow-multi-peer.jsonl")
SERVICE_PORT = 18180
OTHER_PORT = 18181
WORKLOAD_LISTENER = 18190
MAX_MESSAGE = 512
write_lock = threading.Lock()


def append(event):
    with write_lock:
        if not STATE.exists() or STATE.stat().st_size < 32768:
            with STATE.open("a", encoding="utf-8") as output:
                output.write(json.dumps(event) + "\n")


def message(data):
    item = json.loads(data)
    if not (
        type(item) is dict and set(item) == {"session", "probe"}
        and isinstance(item["session"], str) and re.fullmatch(r"[a-z0-9-]{1,80}", item["session"])
        and isinstance(item["probe"], str)
        and item["probe"] in {"control", "tcp", "udp", "wrong-service", "wrong-port", "wrong-protocol"}
    ):
        raise ValueError("invalid fixture payload")
    return item


def record(data, source, protocol, port):
    item = message(data)
    append({
        **item, "kind": "receipt", "source_ip": source[0], "source_port": source[1],
        "protocol": protocol, "port": port,
    })
    return item


def serve_tcp(listener, port):
    while True:
        connection, sender = listener.accept()
        with connection:
            connection.settimeout(1)
            try:
                with connection.makefile("rb") as stream:
                    record(stream.readline(MAX_MESSAGE), sender, "tcp", port)
                connection.sendall(b"received")
            except (OSError, ValueError):
                continue


def serve_udp(listener, port):
    while True:
        data, sender = listener.recvfrom(MAX_MESSAGE)
        try:
            item = record(data, sender, "udp", port)
            listener.sendto(b"received", sender)
            if item["probe"] == "udp" and port == SERVICE_PORT and sender[1] != WORKLOAD_LISTENER:
                # The same allowed source socket sends an ordinary datagram
                # to a separate workload listener without a previous flow.
                append({
                    "kind": "unsolicited-attempt", "session": item["session"],
                    "destination_ip": sender[0], "destination_port": WORKLOAD_LISTENER,
                    "source_port": port,
                })
                listener.sendto(b"new-from-peer", (sender[0], WORKLOAD_LISTENER))
        except (OSError, ValueError):
            continue


def read_events():
    if not STATE.exists():
        return []
    return [json.loads(line) for line in STATE.read_text(encoding="utf-8").splitlines()]


def healthy():
    payload = b'{"session":"multi-control","probe":"control"}\n'
    for kind, port in (
        (socket.SOCK_STREAM, SERVICE_PORT), (socket.SOCK_STREAM, OTHER_PORT),
        (socket.SOCK_DGRAM, SERVICE_PORT),
    ):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.settimeout(1)
            probe.connect(("127.0.0.1", port))
            probe.sendall(payload)
            if probe.recv(16) != b"received":
                raise ValueError("fixture listener did not respond")


def main():
    if sys.argv[1:] == ["--read"]:
        print(json.dumps(read_events()))
    elif sys.argv[1:] == ["--control"]:
        healthy()
    elif not sys.argv[1:]:
        for kind, port, serve in (
            (socket.SOCK_STREAM, SERVICE_PORT, serve_tcp),
            (socket.SOCK_STREAM, OTHER_PORT, serve_tcp),
            (socket.SOCK_DGRAM, SERVICE_PORT, serve_udp),
        ):
            listener = socket.socket(socket.AF_INET, kind)
            listener.bind(("0.0.0.0", port))
            if kind == socket.SOCK_STREAM:
                listener.listen()
            threading.Thread(target=serve, args=(listener, port), daemon=True).start()
        threading.Event().wait()
    else:
        raise SystemExit("unexpected fixture command")


if __name__ == "__main__":
    main()
