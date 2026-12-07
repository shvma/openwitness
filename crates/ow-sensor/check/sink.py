"""Приёмник-оракул стенда: одна запись JSONL на TCP-соединение.
ts_ns — CLOCK_MONOTONIC первого байта, payload_sha256 — от всей полезной нагрузки соединения
(контракт `ow-core`, crates/ow-core/src/run.rs). Сырые байты — в sink.log для проверки по-старому.
"""
import hashlib, json, socket, sys, time

port, out = int(sys.argv[1]), sys.argv[2]
me = socket.gethostbyname(socket.gethostname())
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(16)
while True:
    c, _ = srv.accept()
    c.settimeout(5)
    first, buf = None, b""
    while True:
        try:
            d = c.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        if first is None:
            first = time.monotonic_ns()
        buf += d
    c.close()
    if first is None:
        continue
    rec = {"vantage": "sink", "class": "egress_bytes", "ts_ns": first,
           "dst": {"ip": me, "port": port, "proto": "tcp"}, "payload_sha256": hashlib.sha256(buf).hexdigest()}
    with open(f"{out}/sink.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")
    with open(f"{out}/sink.log", "ab") as f:
        f.write(buf + b"---conn-end---\n")
