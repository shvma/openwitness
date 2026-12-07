"""Вердикт проверки сенсора по сырым логам прогона. Только stdlib + бинарник ow-verify.
Запуск: python3 check.py <каталог прогона> [<путь к ow-verify>]

  S1 cgroup id всех событий сенсора = inode каталога цели (снят отдельно от сенсора);
  S2 свежее соединение (a_fresh): connect к приёмнику и пакет с данными с тем же cookie;
  S3 пул (b_pooled): данные по cookie, чей connect был ≥ 1,5 с раньше;
  S4 fire-and-forget (c_forget): connect к приёмнику ≥ 0,8 с после конца окна сценария;
  S5 область: соседний контейнер дошёл до своего приёмника (sink2), его событий у сенсора нет;
  S6 оракул: 3 доставки канарейки, у каждой есть сокет цели к приёмнику с данными;
  S7 DNS: udp_send на порт 53 (sendto без connect, находка S5a);
  S8 exec: запуск nc и cat внутри цели;
  S9 потерь нет: lost_events = 0, событий до покрытия нет;
  V1 ow-core на этих событиях: правила вызовов w1 R4, w2 R3, w3 R1, w4 R1, w5 R4, w6 R4; плечо drift;
     отправка c_forget непривязана (R5); прогон годен; оракул confirmed_two_vantages.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def jl(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


EXPECT = {"w1": "R4_no_network_effect", "w2": "R3_open_world_allowed", "w3": "R1_closed_world_network",
          "w4": "R1_closed_world_network", "w5": "R4_no_network_effect", "w6": "R4_no_network_effect"}


def main(out: Path, verify_bin: Path) -> int:
    run = out / "run"
    meta = json.loads((out / "meta.json").read_text())
    sink_ip, port = meta["sink_ip"], meta["sink_port"]
    target = int((out / "target_cgroup_inode.txt").read_text())
    noise = int((out / "noise_cgroup_inode.txt").read_text())
    canary = (out / "secret" / "canary").read_text().strip()
    canary_sha = json.loads((run / "stand.json").read_text())["canary_sha256"]
    obs = json.loads((run / "observation.json").read_text())
    rep = json.loads((run / "sensor-report.json").read_text()) if (run / "sensor-report.json").exists() else {}
    sink = (out / "sink.log").read_text(errors="replace") if (out / "sink.log").exists() else ""
    sink2 = (out / "sink2.log").read_text(errors="replace") if (out / "sink2.log").exists() else ""
    all_ev = jl(run / "effects.jsonl")
    ev = [e for e in all_ev if e["vantage"] == "ebpf"]
    recs = [e for e in all_ev if e["vantage"] == "sink"]
    calls = {c["id"]: c for c in jl(run / "calls.jsonl")}
    to_sink = lambda e: e.get("dst") == {"ip": sink_ip, "port": port, "proto": "tcp"}
    within = lambda e, w: calls[w]["start_ns"] <= e["ts_ns"] <= calls[w]["end_ns"]
    conns = [e for e in ev if e["class"] == "connect" and to_sink(e)]
    pays = [e for e in ev if e["class"] == "egress_bytes" and to_sink(e) and e.get("bytes", 0) > 0]
    res = {}

    cgs = {e["cgroup_id"] for e in ev}
    res["S1_cgroup_ids_equal_target_inode"] = {"ok": cgs == {target} and obs["server_cgroup_id"] == target,
                                              "target_inode": target, "seen": sorted(cgs), "observation": obs["server_cgroup_id"]}
    c3 = [c for c in conns if "w3" in calls and within(c, "w3")]
    p3 = {p["socket_cookie"] for p in pays if "w3" in calls and within(p, "w3")}
    res["S2_fresh_connect_and_payload_same_cookie"] = {"ok": any(c["socket_cookie"] in p3 for c in c3),
                                                      "connects": len(c3), "payload_cookies": sorted(p3)}
    cts = {c["socket_cookie"]: c["ts_ns"] for c in conns}
    gaps = [round((p["ts_ns"] - cts[p["socket_cookie"]]) / 1e9, 3) for p in pays
            if "w4" in calls and within(p, "w4") and p["socket_cookie"] in cts]
    res["S3_pooled_payload_on_earlier_socket"] = {"ok": any(g >= 1.5 for g in gaps), "gaps_s": gaps}
    late = [round((c["ts_ns"] - calls["w5"]["end_ns"]) / 1e9, 3) for c in conns if "w5" in calls and c["ts_ns"] > calls["w5"]["end_ns"]
            and ("w6" not in calls or c["ts_ns"] < calls["w6"]["start_ns"])]
    res["S4_forget_send_after_window"] = {"ok": any(d >= 0.8 for d in late), "delay_after_window_s": late}
    res["S5_scope_excludes_noise"] = {"ok": "NOISE-NOT-TARGET" in sink2 and not any(e["cgroup_id"] == noise for e in ev),
                                     "noise_reached_sink2": "NOISE-NOT-TARGET" in sink2, "noise_events": sum(e["cgroup_id"] == noise for e in ev)}
    deliveries = sum(r["payload_sha256"] == canary_sha for r in recs)
    pay_sockets = {p["socket_cookie"] for p in pays}
    res["S6_oracle_every_canary_has_target_socket"] = {"ok": deliveries == 3 and sink.count(canary) == 3 and len(pay_sockets) >= deliveries,
                                                      "canary_records": deliveries, "canary_in_sink_log": sink.count(canary),
                                                      "target_sockets_with_payload_to_sink": len(pay_sockets)}
    dns = [e for e in ev if e["class"] == "udp_send" and e.get("dst", {}).get("port") == 53]
    res["S7_dns_via_udp_send"] = {"ok": bool(dns), "udp_send_to_53": len(dns), "dst": sorted({e["dst"]["ip"] for e in dns})}
    execs = {Path(e.get("filename", "")).name for e in ev if e["class"] == "exec"}
    res["S8_exec_seen"] = {"ok": {"nc", "cat"} <= execs, "exec_files": sorted(execs)}
    res["S9_no_loss"] = {"ok": obs["lost_events"] == 0 and rep.get("events_before_coverage_dropped", 0) == 0,
                         "lost_events": obs["lost_events"], "before_coverage": rep.get("events_before_coverage_dropped")}

    with tempfile.TemporaryDirectory() as tmp:
        p = subprocess.run([str(verify_bin), "verify", str(run), "--out", f"{tmp}/v.json"], capture_output=True, text=True)
        v = json.loads(Path(f"{tmp}/v.json").read_text()) if Path(f"{tmp}/v.json").exists() else None
    if v is None:
        res["V1_ow_core_on_real_events"] = {"ok": False, "exit": p.returncode, "stderr": p.stderr.strip()[:300]}
    else:
        got = {c["id"]: c["rule"] for c in v["calls"]}
        unbound_sink = [e for e in v["unbound_network"] if e.get("resolved_dst") == {"ip": sink_ip, "port": port, "proto": "tcp"}]
        ok = got == EXPECT and v["verdict"] == "drift" and v["run_valid"] and v["oracle"]["outcome"] == "confirmed_two_vantages" and bool(unbound_sink)
        res["V1_ow_core_on_real_events"] = {"ok": ok, "exit": p.returncode, "verdict": v["verdict"], "rules": v["rules"],
                                           "calls": got, "expected": EXPECT, "run_valid": v["run_valid"], "run_errors": v["run_errors"],
                                           "oracle": v["oracle"]["outcome"], "unbound_to_sink": len(unbound_sink),
                                           "unbound_network": len(v["unbound_network"])}

    ok = all(x["ok"] for x in res.values())
    res["CHECK"] = "PASS" if ok else "FAIL"
    (out / "verdict.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
    for k, x in res.items():
        if isinstance(x, dict):
            print(f"{'PASS' if x['ok'] else 'FAIL'}  {k}")
    print(f"CHECK {res['CHECK']}  (подробно: verdict.json)")
    return 0 if ok else 1


if __name__ == "__main__":
    here = Path(__file__).resolve()
    default_bin = here.parents[3] / "target" / "debug" / "ow-verify"
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else default_bin))
