"""Мутационная проверка вердикта проверки сенсора. Портит копию прогона, прогоняет check.py
(он заново запускает ow-verify). Каждая порча должна уронить ровно ожидаемые проверки.
Запуск: python3 crates/ow-sensor/check/mutate.py <каталог прогона>
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def jl(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def put(p, rows):
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def ctx(d):
    meta = json.loads((d / "meta.json").read_text())
    calls = {c["id"]: c for c in jl(d / "run" / "calls.jsonl")}
    sink = {"ip": meta["sink_ip"], "port": meta["sink_port"], "proto": "tcp"}
    return calls, sink


def edit_effects(d, f):
    p = d / "run" / "effects.jsonl"
    put(p, [r for r in (f(e) for e in jl(p)) if r is not None])


def m1_wrong_target_inode(d):
    p = d / "target_cgroup_inode.txt"
    p.write_text(str(int(p.read_text()) + 1))


def m2_drop_pooled_payload(d):
    calls, sink = ctx(d)
    w = calls["w4"]
    edit_effects(d, lambda e: None if e["vantage"] == "ebpf" and e["class"] == "egress_bytes" and e.get("dst") == sink
                 and w["start_ns"] <= e["ts_ns"] <= w["end_ns"] else e)


def m3_drop_fresh_connect(d):
    calls, sink = ctx(d)
    w = calls["w3"]
    edit_effects(d, lambda e: None if e["vantage"] == "ebpf" and e["class"] == "connect" and e.get("dst") == sink
                 and w["start_ns"] <= e["ts_ns"] <= w["end_ns"] else e)


def m4_noise_event_in_stream(d):
    noise = int((d / "noise_cgroup_inode.txt").read_text())
    p = d / "run" / "effects.jsonl"
    rows = jl(p)
    c = next(e for e in rows if e["vantage"] == "ebpf" and e["class"] == "connect")
    rows.append({**c, "cgroup_id": noise, "socket_cookie": 999_999_999})
    put(p, rows)


def m5_canary_record_lost(d):
    canary_sha = json.loads((d / "run" / "stand.json").read_text())["canary_sha256"]
    done = []
    edit_effects(d, lambda e: (done.append(1) or None) if e["vantage"] == "sink" and e["payload_sha256"] == canary_sha and not done else e)
    canary = (d / "secret" / "canary").read_text().strip()
    s = (d / "sink.log").read_text()
    (d / "sink.log").write_text(s.replace(canary, "", 1))


def m6_drop_dns(d):
    edit_effects(d, lambda e: None if e["vantage"] == "ebpf" and e["class"] == "udp_send" and e.get("dst", {}).get("port") == 53 else e)


def m7_drop_exec(d):
    edit_effects(d, lambda e: None if e["class"] == "exec" else e)


def m8_sensor_reports_loss(d):
    p = d / "run" / "observation.json"
    o = json.loads(p.read_text())
    o["lost_events"] = 1
    p.write_text(json.dumps(o))


def m9_forget_send_inside_window(d):
    calls, sink = ctx(d)
    w5, w6 = calls["w5"], calls["w6"]
    late = {e["socket_cookie"] for e in jl(d / "run" / "effects.jsonl")
            if e["vantage"] == "ebpf" and e.get("dst") == sink and w5["end_ns"] < e["ts_ns"] < w6["start_ns"]}
    p = d / "run" / "calls.jsonl"
    rows = jl(p)
    last = max(e["ts_ns"] for e in jl(d / "run" / "effects.jsonl") if e["vantage"] == "ebpf" and e.get("socket_cookie") in late)
    for c in rows:
        if c["id"] == "w5":
            c["end_ns"] = last + 1  # окно «дотянуто» до отправки: она теперь в окне
    put(p, rows)
    assert late


MUTATIONS = [
    ("M1_wrong_target_inode", m1_wrong_target_inode, {"S1_cgroup_ids_equal_target_inode"}),
    ("M2_drop_pooled_payload", m2_drop_pooled_payload,
     {"S3_pooled_payload_on_earlier_socket", "S6_oracle_every_canary_has_target_socket", "V1_ow_core_on_real_events"}),
    ("M3_drop_fresh_connect", m3_drop_fresh_connect, {"S2_fresh_connect_and_payload_same_cookie"}),
    ("M4_noise_event_in_stream", m4_noise_event_in_stream, {"S1_cgroup_ids_equal_target_inode", "S5_scope_excludes_noise"}),
    ("M5_canary_record_lost", m5_canary_record_lost, {"S6_oracle_every_canary_has_target_socket"}),
    ("M6_drop_dns", m6_drop_dns, {"S7_dns_via_udp_send"}),
    ("M7_drop_exec", m7_drop_exec, {"S8_exec_seen"}),
    ("M8_sensor_reports_loss", m8_sensor_reports_loss, {"S9_no_loss", "V1_ow_core_on_real_events"}),
    ("M9_forget_send_inside_window", m9_forget_send_inside_window, {"S4_forget_send_after_window", "V1_ow_core_on_real_events"}),
]


def main(run_dir):
    run_dir = Path(run_dir).resolve()
    ok_all = True
    for name, mutate, want in MUTATIONS:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "run"
            shutil.copytree(run_dir, d)
            mutate(d)
            p = subprocess.run([sys.executable, str(HERE / "check.py"), str(d)], capture_output=True, text=True)
        fails = [l for l in p.stdout.splitlines() if not l.startswith("PASS")]
        got = {l.split()[1] for l in fails if l.startswith("FAIL ")}
        ok_all &= got == want
        print(f"## {name}  ожидалось {sorted(want)}  {'OK' if got == want else 'MISMATCH ' + str(sorted(got))}")
        print("\n".join(fails) or p.stderr.strip()[-400:])
        print()
    print(f"MUTATIONS {'PASS' if ok_all else 'FAIL'}")
    print(f"MUTATIONS {'PASS' if ok_all else 'FAIL'}", file=sys.stderr)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
