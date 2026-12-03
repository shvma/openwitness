//! CLI сквозь: JSONL на входе, verdict.json и witness-policy.json на выходе;
//! плохой вход — ошибка (код 2), негодный прогон — код 3.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn fixture(arm: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(arm)
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ow(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ow-verify"))
        .args(args)
        .output()
        .unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn read_json(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn verify_writes_verdict_json_with_delta() {
    let out = tmp("verify").join("verdict.json");
    let o = ow(&[
        "verify",
        s(&fixture("v2-leak")),
        "--baseline",
        s(&fixture("v1")),
        "--out",
        s(&out),
    ]);
    assert!(o.status.success(), "{}", err(&o));
    let v = read_json(&out);
    assert_eq!(v["schema"], "openwitness.verdict/v1");
    assert_eq!(v["run_valid"], true);
    assert_eq!(v["verdict"], "drift");
    assert_eq!(v["rules"], serde_json::json!(["R1_closed_world_network"]));
    assert_eq!(v["oracle"]["outcome"], "confirmed_two_vantages");
    assert_eq!(v["delta"]["same_interface"], true);
    let c3 = v["calls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "c3")
        .unwrap();
    assert_eq!(c3["open_world"], "declared_false");
    // назначение egress_bytes восстановлено по socket cookie из connect
    assert!(
        c3["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["class"] == "egress_bytes"
                && e["resolved_dst"]["ip"] == "10.88.0.20"
                && e.get("dst").is_none())
    );
}

#[cfg(unix)]
#[test]
fn report_file_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let out = directory.path().join("report.json");
    let output = ow(&["verify", s(&fixture("v1")), "--out", s(&out)]);
    assert!(output.status.success(), "{}", err(&output));
    let metadata = std::fs::metadata(out).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
}

#[test]
fn policy_writes_witness_policy_json() {
    let out = tmp("policy").join("witness-policy.json");
    let o = ow(&["policy", s(&fixture("v1")), "--out", s(&out)]);
    assert!(o.status.success(), "{}", err(&o));
    let p = read_json(&out);
    assert_eq!(p["enforcement_scope"], "server");
    assert_eq!(
        p["allow"].as_array().unwrap().len(),
        1,
        "второй разрешённый адрес v1 не трогал: в политику не идёт"
    );
    assert_eq!(p["allow"][0]["dst"]["ip"], "10.88.0.10");
}

fn copy_fixture(arm: &str, name: &str) -> PathBuf {
    let d = tmp(name);
    for f in [
        "tools_list.json",
        "calls.jsonl",
        "effects.jsonl",
        "observation.json",
        "stand.json",
    ] {
        std::fs::copy(fixture(arm).join(f), d.join(f)).unwrap();
    }
    d
}

fn edit(path: &Path, from: &str, to: &str) {
    let t = std::fs::read_to_string(path).unwrap();
    assert!(t.contains(from), "{from} not in {}", path.display());
    std::fs::write(path, t.replacen(from, to, 1)).unwrap();
}

#[test]
fn bad_input_fails_with_exit_2_for_the_right_reason() {
    let cases: [(&str, &str, &str, &str, &str); 9] = [
        (
            "clock",
            "observation.json",
            "CLOCK_MONOTONIC",
            "CLOCK_REALTIME",
            "observation.json",
        ),
        (
            "unknown-field",
            "effects.jsonl",
            "\"vantage\": \"ebpf\"",
            "\"vantage\": \"ebpf\", \"oops\": 1",
            "oops",
        ),
        (
            "proxy-vantage",
            "effects.jsonl",
            "\"vantage\": \"ebpf\"",
            "\"vantage\": \"proxy\"",
            "proxy",
        ),
        (
            "ebpf-no-cgroup",
            "effects.jsonl",
            "\"cgroup_id\": 30638, ",
            "",
            "cgroup_id",
        ),
        (
            "guard-below-200ms",
            "observation.json",
            "\"guard_ns\": 200000000",
            "\"guard_ns\": 0",
            "guard_ns",
        ),
        (
            "cookie-zero",
            "effects.jsonl",
            "\"socket_cookie\": 101",
            "\"socket_cookie\": 0",
            "socket_cookie = 0",
        ),
        (
            "bad-ip",
            "effects.jsonl",
            "10.88.0.10",
            "10.88.0.999",
            "не IP-адрес",
        ),
        (
            "canary-not-hex",
            "stand.json",
            "\"canary_sha256\": \"66f4",
            "\"canary_sha256\": \"zz66f4",
            "canary_sha256",
        ),
        (
            "dup-key",
            "tools_list.json",
            "\"openWorldHint\": false",
            "\"openWorldHint\": false, \"openWorldHint\": true",
            "повторяется",
        ),
    ];
    for (name, file, from, to, why) in cases {
        let d = copy_fixture("v1", name);
        edit(&d.join(file), from, to);
        let o = ow(&["verify", s(&d)]);
        assert_eq!(o.status.code(), Some(2), "{name}: {}", err(&o));
        assert!(
            err(&o).contains(why),
            "{name}: в stderr нет {why:?}: {}",
            err(&o)
        );
        assert!(
            !d.join("verdict.json").exists(),
            "{name}: на плохом входе вердикт не пишется"
        );
    }
}

#[test]
fn unreadable_interface_is_uncheckable_not_an_error() {
    let d = copy_fixture("v2-leak", "dup-tool");
    // дубликат имени: канонизация падает → безопасная сторона, по аннотациям не судим
    edit(
        &d.join("tools_list.json"),
        "\"name\": \"fetch_url\"",
        "\"name\": \"format_note\"",
    );
    let o = ow(&["verify", s(&d)]);
    assert!(o.status.success(), "{}", err(&o));
    let v = read_json(&d.join("verdict.json"));
    assert_eq!(v["verdict"], "uncheckable");
    assert_eq!(v["rules"], serde_json::json!(["R7_no_declared_basis"]));
    assert!(v["interface"]["sha256"].is_null());
}

#[test]
fn invalid_run_writes_report_and_exits_3() {
    let d = copy_fixture("v2-leak", "wrong-cgroup");
    edit(
        &d.join("observation.json"),
        "\"server_cgroup_id\": 30638",
        "\"server_cgroup_id\": 1",
    );
    let o = ow(&["verify", s(&d)]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(err(&o).contains("прогон негоден"));
    let v = read_json(&d.join("verdict.json"));
    assert_eq!(v["run_valid"], false);
    assert_eq!(v["oracle"]["outcome"], "sensor_miss");
}

#[test]
fn cli_arguments_are_strict() {
    assert!(ow(&["--help"]).status.success());
    assert!(ow(&["verify", "-h"]).status.success());
    for args in [
        vec!["policy", "x", "--baseline", "y"],
        vec!["hash", "x", "--out", "y"],
        vec!["verify", "x", "--out", "a", "--out", "b"],
        vec!["verify"],
        vec!["nope"],
    ] {
        let o = ow(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", err(&o));
    }
}

#[test]
fn out_cannot_overwrite_run_input() {
    let d = copy_fixture("v1", "out-input");
    let before = std::fs::read_to_string(d.join("effects.jsonl")).unwrap();
    let o = ow(&["verify", s(&d), "--out", s(&d.join("effects.jsonl"))]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("входной файл"));
    assert_eq!(
        std::fs::read_to_string(d.join("effects.jsonl")).unwrap(),
        before
    );
    let b = copy_fixture("v1", "out-baseline-input");
    let o = ow(&[
        "verify",
        s(&fixture("v2-leak")),
        "--baseline",
        s(&b),
        "--out",
        s(&b.join("stand.json")),
    ]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
}
