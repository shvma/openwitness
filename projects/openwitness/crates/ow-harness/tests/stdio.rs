#![cfg(unix)]

use ow_core::effects::{Contract, Observations, Verdict, evaluate};
use ow_core::interface::{interface_hash, sha256_hex};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_CASE: AtomicU64 = AtomicU64::new(0);
static PYTHON: OnceLock<String> = OnceLock::new();
static ACTIVE_PEER: Mutex<()> = Mutex::new(());

struct TestCase {
    root: PathBuf,
    scenario: PathBuf,
    peer: PathBuf,
    observer: PathBuf,
    state: PathBuf,
    mode: &'static str,
}

fn write_executable(path: &Path, source: &str) {
    let python = PYTHON.get_or_init(|| {
        let output = Command::new("python3")
            .args([
                "-c",
                "import os, sys; print(os.path.realpath(sys.executable))",
            ])
            .output()
            .expect("python3 is required for MCP stdio fixture tests");
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    });
    fs::write(path, format!("#!{python}\n{source}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

impl TestCase {
    fn new(mode: &'static str, observer_mode: &str) -> Self {
        let fresh = NEXT_CASE.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let root = std::env::temp_dir().join(format!(
            "openwitness-stdio-{}-{}-{fresh}",
            std::process::id(),
            time.as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let case = Self {
            scenario: root.join("scenario.json"),
            peer: root.join("stdio-peer.py"),
            observer: root.join("observer.py"),
            state: root.join("draft.state"),
            root,
            mode,
        };
        case.write_scenario("update_draft");
        write_executable(&case.peer, include_str!("fixtures/stdio_peer.py"));
        write_executable(&case.observer, include_str!("fixtures/observer.py"));
        fs::write(case.root.join("observer-mode"), observer_mode).unwrap();
        fs::write(&case.state, "initial").unwrap();
        case
    }

    fn write_scenario(&self, tool: &str) {
        let entry = json!({"observer":"reader","resource":"draft-1"});
        let scenario = json!({
            "schema":"openwitness.scenario/v1",
            "steps":[{
                "id":"update","tool":tool,
                "arguments":{"resource":"draft-1","label":"reviewed"},
                "observe":[entry.clone()]
            }],
            "observe":[entry]
        });
        fs::write(&self.scenario, serde_json::to_vec(&scenario).unwrap()).unwrap();
    }

    fn command(&self, operation: &str, output: &Path) -> Command {
        self.command_with(operation, output, &[])
    }

    fn command_with(&self, operation: &str, output: &Path, extra: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ow-harness"));
        command
            .current_dir(&self.root)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("OW_TEST_TOOL", "tool-only")
            .env("OW_TEST_AMBIENT", "do-not-forward")
            .arg(operation)
            .arg("--scenario")
            .arg(&self.scenario)
            .arg("--observer")
            .arg(format!("reader={}", self.observer.display()))
            .args([
                "--env",
                "OW_TEST_TOOL",
                "--observer-env",
                "OW_TEST_OBSERVER",
            ])
            .arg("--output")
            .arg(output)
            .args(extra);
        if operation == "run" {
            command
                .env("OW_TEST_OBSERVER", "reader-only")
                .args(["--run-id", "fixture-run", "--timeout-ms", "1500"])
                .arg("--capture")
                .arg(self.root.join("capture.json"))
                .arg("--transcript")
                .arg(self.root.join("transcript.json"));
        } else {
            command.env_remove("OW_TEST_OBSERVER");
        }
        command
            .arg("--")
            .arg(&self.peer)
            .arg(&self.state)
            .args([self.mode, "literal argument with spaces"]);
        command
    }

    fn run(&self) -> Output {
        self.run_with(&[])
    }

    fn run_with(&self, extra: &[&str]) -> Output {
        // Deadline checks should exercise the peer rather than process startup contention.
        let _peer = ACTIVE_PEER.lock().unwrap();
        self.command_with("run", &self.root.join("observations.json"), extra)
            .output()
            .unwrap()
    }

    fn docker_command(&self, operation: &str, extra: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ow-harness"));
        command
            .current_dir(&self.root)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("OW_TEST_TOOL", "tool-only")
            .env("OW_TEST_AMBIENT", "do-not-forward")
            .arg(operation)
            .arg("--scenario")
            .arg(&self.scenario)
            .arg("--observer")
            .arg(format!("reader={}", self.observer.display()))
            .args(["--observer-env", "OW_TEST_OBSERVER"])
            .args(extra);
        if operation == "run" {
            command.env("OW_TEST_OBSERVER", "reader-only");
        } else {
            command.env_remove("OW_TEST_OBSERVER");
        }
        command
    }

    fn edit_scenario(&self, edit: impl FnOnce(&mut Value)) {
        let mut scenario = self.json("scenario.json");
        edit(&mut scenario);
        fs::write(&self.scenario, serde_json::to_vec(&scenario).unwrap()).unwrap();
    }

    fn demo_command(&self, operation: &str, output: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ow-harness"));
        command
            .current_dir(&self.root)
            .env("TOKIO_WORKER_THREADS", "2")
            .arg(operation)
            .arg("--fixture")
            .arg(&self.peer)
            .arg("--stand")
            .arg(&self.observer)
            .args(["--mode", "release", "--output"])
            .arg(output);
        command
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(name)).unwrap()).unwrap()
    }

    fn assert_no_evidence(&self) {
        for output in ["observations.json", "capture.json", "transcript.json"] {
            assert!(!self.root.join(output).exists(), "{output} was published");
        }
    }
}

#[test]
fn demo_plan_pins_the_exact_scenario_without_changing_configuration() {
    let case = TestCase::new("happy", "normal");
    let scenario = br#"{
    "schema":"openwitness.scenario/v1",
    "steps":[{"id":"create","tool":"create_draft","arguments":{},"observe":[{"observer":"fixture-reader","resource":"draft-1"}]}]
}

"#;
    fs::write(&case.scenario, scenario).unwrap();

    for (output, source) in [
        ("built-in.json", None),
        ("custom.json", Some(&case.scenario)),
    ] {
        let mut command = case.demo_command("demo-plan", &case.root.join(output));
        if let Some(path) = source {
            command.arg("--scenario").arg(path);
        }
        assert_success(command.output().unwrap());
    }

    let built_in = case.json("built-in.json");
    let custom = case.json("custom.json");
    assert_eq!(custom["scenario_sha256"], sha256_hex(scenario));
    assert_ne!(custom["scenario_sha256"], built_in["scenario_sha256"]);
    assert_eq!(
        custom["configuration_sha256"],
        built_in["configuration_sha256"]
    );

    let output = case
        .demo_command("demo-plan", &case.scenario)
        .arg("--scenario")
        .arg(&case.scenario)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("output would overwrite an input file")
    );
    assert_eq!(fs::read(&case.scenario).unwrap(), scenario);
}

#[test]
fn demo_and_plan_reject_unknown_observers_before_launching_a_fixture() {
    let case = TestCase::new("happy", "normal");
    // The generic scenario selects a separate reader that is unavailable in demo mode.
    for operation in ["demo", "demo-plan"] {
        let destination = case.root.join(operation);
        let output = case
            .demo_command(operation, &destination)
            .arg("--scenario")
            .arg(&case.scenario)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("observer reader is not configured")
        );
        assert!(!destination.exists());
    }
}

impl Drop for TestCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn expect_failure(mode: &'static str, message: &str) {
    let case = TestCase::new(mode, "normal");
    let output = case.run();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{mode} succeeded unexpectedly");
    assert!(error.contains(message), "{mode}: {error}");
    case.assert_no_evidence();
}

fn verdict(case: &TestCase) -> Verdict {
    let contract = Contract::parse(
        r#"{
          "schema": "openwitness.effect-contract/v1",
          "steps": [{"id":"update","tool":"update_draft","arguments":{"resource":"draft-1","label":"reviewed"}}],
          "checks": [
            {"id":"draft-reviewed","step":"update","observer":"reader","resource":"draft-1","pointer":"/label","op":"equal","expected":"reviewed"}
          ]
        }"#,
    )
    .unwrap();
    let observations = fs::read_to_string(case.root.join("observations.json")).unwrap();
    evaluate(&contract, &Observations::parse(&observations).unwrap())
        .unwrap()
        .verdict
}

#[test]
fn plan_and_run_bind_the_same_scenario_configuration_and_readback() {
    let case = TestCase::new("happy", "normal");
    assert_success(
        case.command("plan", &case.root.join("requirements.json"))
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
    case.assert_no_evidence();
    assert_success(case.run());

    let capture = case.json("capture.json");
    let requirements = case.json("requirements.json");
    let transcript = case.json("transcript.json");
    let observed = case.json("observations.json");
    assert_eq!(capture["run_id"], "fixture-run");
    assert_eq!(observed["run_id"], capture["run_id"]);
    assert!(capture["completed_at"].as_u64().unwrap() > 0);
    assert_eq!(
        capture["artifact_sha256"],
        sha256_hex(&fs::read(&case.peer).unwrap())
    );
    assert_eq!(
        capture["scenario_sha256"],
        sha256_hex(&fs::read(&case.scenario).unwrap())
    );
    assert_eq!(capture["scenario_sha256"], requirements["scenario_sha256"]);
    assert_eq!(
        capture["configuration_sha256"],
        requirements["configuration_sha256"]
    );
    assert_eq!(
        capture["observations_sha256"],
        sha256_hex(&fs::read(case.root.join("observations.json")).unwrap())
    );
    assert_eq!(capture["interface_sha256"], transcript["interface_sha256"]);
    assert_eq!(
        capture["interface_sha256"],
        interface_hash(&transcript["tools_list"]).unwrap()
    );
    assert_eq!(transcript["tools_list"].as_array().unwrap().len(), 2);
    assert_eq!(observed["calls"][0]["status"], "succeeded");
    let snapshots = observed["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 4);
    assert_eq!(snapshots[0]["state"]["value"]["label"], "initial");
    assert!(snapshots[0].get("call_id").is_none());
    assert_eq!(snapshots[1]["call_id"], "1");
    assert_eq!(snapshots[1]["phase"], "before");
    assert_eq!(snapshots[2]["call_id"], "1");
    assert_eq!(snapshots[2]["phase"], "after");
    assert_eq!(snapshots[2]["state"]["value"]["label"], "reviewed");
    assert!(snapshots[3].get("call_id").is_none());
    assert_eq!(snapshots[3]["state"]["value"]["label"], "reviewed");
    assert_eq!(verdict(&case), Verdict::Consistent);
}

#[test]
fn guarded_planning_uses_an_approved_catalog_without_starting_the_peer() {
    let case = TestCase::new("happy", "normal");
    let launch_marker = case.root.join("peer-launched");
    write_executable(
        &case.peer,
        &format!(
            "from pathlib import Path\nPath('peer-launched').touch()\n{}",
            include_str!("fixtures/stdio_peer.py")
        ),
    );
    assert_success(case.run());
    fs::remove_file(&launch_marker).unwrap();
    let transcript = case.json("transcript.json");
    let catalog = case.root.join("tools-list.json");
    fs::write(
        &catalog,
        serde_json::to_vec(&transcript["tools_list"]).unwrap(),
    )
    .unwrap();
    fs::write(
        case.root.join("policy.json"),
        serde_json::to_vec(&json!({
            "schema": "openwitness.provenance-policy/v1",
            "issuers": {"fixture-checkpoint": {
                "role": "checkpoint",
                "public_key": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            }}
        }))
        .unwrap(),
    )
    .unwrap();
    let plan = |output: &Path, interface: Option<&str>| {
        let mut flags = vec![
            "--run-id",
            "fixture-guarded-run",
            "--principal",
            "fixture/initiator",
            "--dispatch-policy",
            "policy.json",
        ];
        if let Some(interface) = interface {
            flags.extend(["--interface", interface]);
        }
        case.command_with("guard-plan", output, &flags)
            .output()
            .unwrap()
    };
    let offline = Some("tools-list.json");
    assert_success(plan(&case.root.join("approved-plan.json"), offline));
    assert!(!launch_marker.exists());
    assert_eq!(
        case.json("approved-plan.json")["scopes"][0]["interface_sha256"],
        transcript["interface_sha256"]
    );

    let rejected = plan(&catalog, offline);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("overwrite an input file"));
    assert!(!launch_marker.exists());
    assert_eq!(case.json("tools-list.json"), transcript["tools_list"]);

    let incomplete = [
        json!([]),
        json!([transcript["tools_list"][0]]),
        json!([transcript["tools_list"][1], transcript["tools_list"][1]]),
    ];
    let invalid_input = case.root.join("incomplete-tools.json");
    let invalid_output = case.root.join("incomplete-plan.json");
    for catalog in incomplete {
        fs::write(&invalid_input, serde_json::to_vec(&catalog).unwrap()).unwrap();
        let rejected = plan(&invalid_output, Some("incomplete-tools.json"));
        assert!(!rejected.status.success());
        assert!(!invalid_output.exists());
        assert!(!launch_marker.exists());
    }

    let _peer = ACTIVE_PEER.lock().unwrap();
    assert_success(plan(&case.root.join("live-plan.json"), None));
    assert!(launch_marker.is_file());
    assert_eq!(case.json("live-plan.json"), case.json("approved-plan.json"));
}

#[test]
fn stdio_observes_pre_start_before_entering_the_peer_process() {
    let case = TestCase::new("happy", "normal");
    write_executable(
        &case.peer,
        &format!(
            "from pathlib import Path\nPath('peer-entered').touch()\n{}",
            include_str!("fixtures/stdio_peer.py")
        ),
    );
    write_executable(
        &case.observer,
        r#"
import json
from pathlib import Path
print(json.dumps({"peer_entered": Path("peer-entered").is_file()}))
"#,
    );
    case.edit_scenario(|scenario| scenario["pre_start_observe"] = scenario["observe"].clone());
    assert_success(case.run());
    let document = case.json("observations.json");
    let snapshots = document["snapshots"].as_array().unwrap();
    assert_eq!(snapshots[0]["phase"], "pre_start");
    assert!(snapshots[0].get("call_id").is_none());
    assert_eq!(snapshots[0]["state"]["value"]["peer_entered"], false);
    assert_eq!(snapshots[1]["phase"], "before");
    assert_eq!(snapshots[1]["state"]["value"]["peer_entered"], true);
}

#[test]
fn docker_transport_binds_container_ids_and_keeps_the_plan_stable() {
    let case = TestCase::new("happy", "normal");
    case.edit_scenario(|scenario| scenario["pre_start_observe"] = scenario["observe"].clone());
    let launcher = case.root.join("docker-stub");
    let socket = "/openwitness-test/docker.sock";
    write_executable(
        &launcher,
        r#"
import os
from pathlib import Path
import sys

assert sys.argv[-1] in ("a" * 64, "b" * 64)
assert sys.argv[1:4] == ["--host", "unix:///openwitness-test/docker.sock", "container"]
expected = ["attach", "--sig-proxy=false"] if sys.argv[-1] == "a" * 64 else ["start", "--attach", "--interactive"]
assert sys.argv[4:-1] == expected
assert all(name not in os.environ for name in ("OW_TEST_TOOL", "OW_TEST_AMBIENT", "OW_TEST_OBSERVER"))
os.environ["OW_TEST_TOOL"] = "tool-only"
peer = str(Path.cwd() / "stdio-peer.py")
os.execv(peer, [peer, "draft.state", "happy", "literal argument with spaces"])
"#,
    );
    let plan = |socket: &str, output: &str| {
        case.docker_command("plan", &["--docker-socket", socket, "--output", output])
            .arg("--")
            .arg(&launcher)
            .output()
            .unwrap()
    };
    assert_success(plan(socket, "requirements.json"));
    assert_success(plan("/openwitness-test/second.sock", "second.json"));
    assert_success(
        case.docker_command(
            "plan",
            &[
                "--docker-socket",
                socket,
                "--docker-attach-running",
                "--output",
                "attach-running.json",
            ],
        )
        .arg("--")
        .arg(&launcher)
        .output()
        .unwrap(),
    );
    assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
    let requirements = case.json("requirements.json");
    assert_ne!(
        requirements["configuration_sha256"],
        case.json("second.json")["configuration_sha256"]
    );
    let attach_requirements = case.json("attach-running.json");
    assert_ne!(
        requirements["configuration_sha256"],
        attach_requirements["configuration_sha256"]
    );
    let _peer = ACTIVE_PEER.lock().unwrap();
    for (id, use_stdin) in [("a".repeat(64), true), ("b".repeat(64), false)] {
        let mut command = case.docker_command(
            "run",
            &[
                "--docker-socket",
                socket,
                "--docker-container-id",
                &id,
                "--output",
                "observations.json",
                "--capture",
                "capture.json",
            ],
        );
        if use_stdin {
            command
                .arg("--observer-env-stdin")
                .arg("--docker-attach-running")
                .env_clear()
                .env("TOKIO_WORKER_THREADS", "2")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
        command.arg("--").arg(&launcher);
        let output = if use_stdin {
            let mut child = command.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(br#"{"OW_TEST_OBSERVER":"reader-only"}"#)
                .unwrap();
            child.wait_with_output().unwrap()
        } else {
            command.output().unwrap()
        };
        assert_success(output);
        let capture = case.json("capture.json");
        assert_eq!(capture["run_id"], id);
        assert_eq!(case.json("observations.json")["run_id"], id);
        assert_eq!(
            case.json("observations.json")["snapshots"][0]["phase"],
            "before"
        );
        let expected = if use_stdin {
            &attach_requirements
        } else {
            &requirements
        };
        assert_eq!(
            capture["configuration_sha256"],
            expected["configuration_sha256"]
        );
        assert_eq!(
            capture["artifact_sha256"],
            sha256_hex(&fs::read(&launcher).unwrap())
        );
        assert_eq!(verdict(&case), Verdict::Consistent);
    }
    fs::write(&launcher, "alternative trusted launcher bytes").unwrap();
    assert_success(plan(socket, "launcher-changed.json"));
    assert_ne!(
        requirements["configuration_sha256"],
        case.json("launcher-changed.json")["configuration_sha256"]
    );
}

#[test]
fn docker_attach_uses_pre_start_from_the_same_container_and_scenario() {
    let case = TestCase::new("happy", "normal");
    case.edit_scenario(|scenario| scenario["pre_start_observe"] = scenario["observe"].clone());
    let launcher = case.root.join("docker-stub");
    write_executable(
        &launcher,
        r#"
import os
from pathlib import Path
assert Path("pre-start.json").is_file()
Path("launcher-invoked").touch()
os.environ["OW_TEST_TOOL"] = "tool-only"
peer = str(Path.cwd() / "stdio-peer.py")
os.execv(peer, [peer, "draft.state", "happy", "literal argument with spaces"])
"#,
    );
    let id = "a".repeat(64);
    let other_id = "b".repeat(64);
    let flags = [
        "--docker-socket",
        "/openwitness-test/docker.sock",
        "--docker-attach-running",
        "--docker-container-id",
    ];
    let launch = |operation: &str, container: &str, output: &str, extra: &[&str]| {
        case.docker_command(operation, &flags)
            .args([container, "--output", output])
            .args(extra)
            .env("OW_TEST_OBSERVER", "reader-only")
            .arg("--")
            .arg(&launcher)
            .output()
            .unwrap()
    };
    let _peer = ACTIVE_PEER.lock().unwrap();
    assert_success(launch("pre-start", &id, "pre-start.json", &[]));
    let prepared = case.json("pre-start.json");
    assert_eq!(prepared["snapshots"][0]["phase"], "pre_start");
    assert!(!case.root.join("launcher-invoked").exists());
    let options = ["--pre-start-evidence", "pre-start.json"];
    let rejected = launch("run", &other_id, "observations.json", &options);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("pre-start evidence does not match")
    );
    assert!(!case.root.join("launcher-invoked").exists());
    case.assert_no_evidence();

    assert_success(launch("run", &id, "observations.json", &options));
    let document = case.json("observations.json");
    assert_eq!(document["snapshots"][0], prepared["snapshots"][0]);
    assert_eq!(document["snapshots"][1]["phase"], "before");
    assert!(case.root.join("launcher-invoked").is_file());

    assert_success(launch("run", &id, "without-baseline.json", &[]));
    assert_eq!(
        case.json("without-baseline.json")["snapshots"][0]["phase"],
        "before"
    );
}

#[test]
fn docker_transport_rejects_ambiguous_targets_and_overrides_before_launch() {
    let case = TestCase::new("happy", "normal");
    let socket = "/openwitness-test/docker.sock";
    let id = "a".repeat(64);
    let uppercase = "A".repeat(64);
    for (operation, flags, extra, expected) in [
        (
            "run",
            vec!["--docker-container-id", &id],
            false,
            "requires --docker-socket",
        ),
        (
            "run",
            vec!["--docker-socket", socket],
            false,
            "missing --docker-container-id",
        ),
        (
            "run",
            vec!["--docker-socket", socket, "--docker-container-id", "abc"],
            false,
            "requires a full lowercase hexadecimal container ID",
        ),
        (
            "run",
            vec![
                "--docker-socket",
                socket,
                "--docker-container-id",
                &uppercase,
            ],
            false,
            "requires a full lowercase hexadecimal container ID",
        ),
        (
            "plan",
            vec!["--docker-socket", socket, "--docker-container-id", &id],
            false,
            "unknown option --docker-container-id",
        ),
        (
            "plan",
            vec!["--docker-socket", "relative.sock"],
            false,
            "requires an absolute Unix socket path",
        ),
        (
            "run",
            vec![
                "--docker-socket",
                socket,
                "--docker-container-id",
                &id,
                "--run-id",
                "custom",
            ],
            false,
            "cannot use --env or --run-id",
        ),
        (
            "plan",
            vec!["--docker-socket", socket, "--env", "OW_TEST_TOOL"],
            false,
            "cannot use --env or --run-id",
        ),
        (
            "plan",
            vec!["--docker-socket", socket],
            true,
            "exactly one absolute launcher path",
        ),
    ] {
        let mut command = case.docker_command(operation, &flags);
        command
            .args(["--output", "observations.json", "--"])
            .arg(&case.peer);
        if extra {
            command.arg("extra-argument");
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains(expected),
            "expected {expected:?}, got {error}"
        );
        case.assert_no_evidence();
    }
}

#[test]
fn rejects_broken_stdio_frames_and_closed_pipes() {
    for (mode, message) in [
        ("closed_early", "closed its stdout"),
        ("unterminated", "unterminated JSON message"),
        ("duplicate_keys", "повторяется"),
        ("invalid_utf8", "invalid utf-8"),
        ("oversized_message", "JSON message too large"),
    ] {
        expect_failure(mode, message);
    }
}

#[test]
fn rejects_incompatible_mcp_initialization() {
    for (mode, message) in [
        ("unsupported_version", "unsupported MCP version"),
        (
            "missing_tools_capability",
            "does not advertise tool capability",
        ),
    ] {
        expect_failure(mode, message);
    }
}

#[test]
fn rejects_invalid_response_ids_and_mixed_result_and_error() {
    expect_failure("mismatched_id", "response id does not match request");
    expect_failure("mixed_response", "invalid JSON-RPC response body");
}

#[test]
fn rejects_invalid_server_requests_and_notifications() {
    for (mode, message) in [
        ("fractional_peer_id", "invalid server request id"),
        (
            "request_response_mixed",
            "invalid JSON-RPC request or notification body",
        ),
        (
            "invalid_peer_params",
            "invalid JSON-RPC request or notification body",
        ),
        ("duplicate_peer_id", "repeated server request id"),
        ("side_message_limit", "too many side messages"),
    ] {
        expect_failure(mode, message);
    }
}

#[test]
fn rejects_corrupt_pagination() {
    for (mode, message) in [
        ("cursor_loop", "repeated tools/list cursor"),
        ("invalid_cursor", "invalid tools/list cursor"),
        ("duplicate_tool", "встречается дважды"),
    ] {
        expect_failure(mode, message);
    }
}

#[test]
fn rejects_tool_interface_changes() {
    expect_failure("schema_drift", "interface changed during the scenario");
    expect_failure(
        "change_notification",
        "tools/list changed during the scenario",
    );
}

#[test]
fn rejects_calls_to_tools_not_advertised_by_the_peer() {
    let case = TestCase::new("happy", "normal");
    case.write_scenario("absent_tool");
    let output = case.run();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unadvertised tool"));
    case.assert_no_evidence();
    assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
}

#[test]
fn validates_offline_tool_schemas_before_calls() {
    for (mode, message) in [
        (
            "missing_input_schema",
            "inputSchema must be an object schema",
        ),
        ("invalid_input_schema", "invalid inputSchema"),
        ("schema_unknown_dialect", "unsupported JSON Schema dialect"),
        (
            "schema_external_reference",
            "could not compile offline JSON Schema",
        ),
        (
            "schema_input_mismatch",
            "arguments do not match tool inputSchema",
        ),
    ] {
        let case = TestCase::new(mode, "normal");
        let output = case.run();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(message));
        case.assert_no_evidence();
        assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
    }

    for mode in ["schema_2020", "schema_draft7"] {
        let case = TestCase::new(mode, "normal");
        assert_success(case.run());
        let observation = case.json("observations.json");
        assert_eq!(observation["calls"][0]["status"], "succeeded");
    }
}

#[test]
fn preserves_effect_observations_when_output_schema_fails() {
    for mode in ["schema_output_mismatch", "schema_output_missing"] {
        let case = TestCase::new(mode, "normal");
        assert_success(case.run());
        let observation = case.json("observations.json");
        assert_eq!(observation["calls"][0]["status"], "failed");
        assert_eq!(
            observation["snapshots"][2]["state"]["value"]["label"],
            "reviewed"
        );
    }
}

#[test]
fn transport_timeout_and_exit_failure_do_not_publish_evidence() {
    expect_failure("timeout", "MCP initialize timed out");
    expect_failure("nonzero_exit", "server exited unsuccessfully");
}

#[test]
fn overall_timeout_cancels_a_run_before_it_publishes_evidence() {
    let case = TestCase::new("timeout", "normal");
    let output = case.run_with(&["--run-timeout-ms", "100"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overall run timed out"));
    case.assert_no_evidence();
}

#[tokio::test]
async fn overall_timeout_covers_an_observer_environment_pipe_without_eof() {
    let case = TestCase::new("happy", "normal");
    let mut command = case.docker_command(
        "run",
        &[
            "--docker-socket",
            "/openwitness-test/docker.sock",
            "--docker-container-id",
            &"a".repeat(64),
            "--observer-env-stdin",
            "--run-timeout-ms",
            "100",
            "--output",
            "observations.json",
            "--capture",
            "capture.json",
            "--transcript",
            "transcript.json",
        ],
    );
    command
        .arg("--")
        .arg(case.root.join("unused-launcher"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let waited = tokio::time::timeout(std::time::Duration::from_secs(8), child.wait()).await;
    if waited.is_err() {
        child.kill().await.unwrap();
    }
    let status = waited
        .expect("harness waited indefinitely for stdin")
        .unwrap();
    drop(stdin);
    let output = child.wait_with_output().await.unwrap();
    assert!(!status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overall run timed out"));
    case.assert_no_evidence();
}

#[test]
fn delayed_step_snapshots_are_bound_to_the_planned_scenario() {
    let case = TestCase::new("deferred_state", "deferred_state");
    let earlier = case.root.join("requirements-before.json");
    assert_success(case.command("plan", &earlier).output().unwrap());
    case.edit_scenario(|scenario| scenario["steps"][0]["after_wait_ms"] = json!(150));
    let planned = case.root.join("requirements.json");
    assert_success(case.command("plan", &planned).output().unwrap());
    assert_success(case.run());

    let earlier = case.json("requirements-before.json");
    let planned = case.json("requirements.json");
    let capture = case.json("capture.json");
    assert_ne!(earlier["scenario_sha256"], planned["scenario_sha256"]);
    assert_eq!(
        earlier["configuration_sha256"],
        planned["configuration_sha256"]
    );
    assert_eq!(planned["scenario_sha256"], capture["scenario_sha256"]);
    let observations = case.json("observations.json");
    let snapshots = observations["snapshots"].as_array().unwrap();
    assert_eq!(snapshots[1]["state"]["value"]["label"], "initial");
    assert_eq!(snapshots[2]["phase"], "after");
    assert_eq!(snapshots[2]["call_id"], "1");
    assert_eq!(snapshots[2]["state"]["value"]["label"], "reviewed");
    assert!(
        snapshots[2]["state"]["value"]["elapsed_ns"]
            .as_u64()
            .unwrap()
            >= 150_000_000
    );
}

#[test]
fn delays_require_observations_and_must_fit_the_run_budget() {
    for (wait, observe) in [(1, false), (10_001, true)] {
        let case = TestCase::new("happy", "normal");
        case.edit_scenario(|scenario| {
            let step = &mut scenario["steps"][0];
            step["after_wait_ms"] = json!(wait);
            if !observe {
                step["observe"] = json!([]);
            }
        });
        let result = case.run();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("after_wait_ms requires observe"));
        case.assert_no_evidence();
        assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
    }

    let case = TestCase::new("happy", "normal");
    case.edit_scenario(|scenario| scenario["steps"][0]["after_wait_ms"] = json!(3000));
    let result = case.run_with(&["--run-timeout-ms", "2000"]);
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("scheduled observation waits exceed the remaining run budget")
    );
    case.assert_no_evidence();
    assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
}

#[test]
fn final_observations_see_the_state_after_graceful_process_exit() {
    let case = TestCase::new("after_eof", "normal");
    case.edit_scenario(|scenario| {
        scenario["final_observe"] = scenario["observe"].clone();
        scenario["final_wait_ms"] = json!(10);
    });
    assert_success(case.run());
    let observations = case.json("observations.json");
    let snapshots = observations["snapshots"].as_array().unwrap();
    assert_eq!(snapshots[3]["phase"], "after");
    assert_eq!(snapshots[3]["state"]["value"]["label"], "reviewed");
    assert_eq!(snapshots[4]["phase"], "final");
    assert!(snapshots[4].get("call_id").is_none());
    assert_eq!(snapshots[4]["state"]["value"]["label"], "sealed");

    let contract = Contract::parse(&json!({
        "schema":"openwitness.effect-contract/v1",
        "steps":[{"id":"update","tool":"update_draft","arguments":{"resource":"draft-1","label":"reviewed"}}],
        "checks":[{
            "id":"draft-finalized","observer":"reader","resource":"draft-1",
            "pointer":"/label","op":"equal","expected":"sealed","after_phase":"final"
        }]
    }).to_string()).unwrap();
    let verified = evaluate(
        &contract,
        &Observations::parse(&observations.to_string()).unwrap(),
    )
    .unwrap();
    assert_eq!(verified.verdict, Verdict::Consistent);
}

#[test]
fn final_observations_require_a_clean_exit_and_a_bounded_wait() {
    let case = TestCase::new("linger_after_eof", "normal");
    case.edit_scenario(|scenario| scenario["final_observe"] = scenario["observe"].clone());
    let output = case.run();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("did not exit cleanly"));
    case.assert_no_evidence();

    for (wait, set_final) in [(1, false), (10_001, true)] {
        let case = TestCase::new("happy", "normal");
        case.edit_scenario(|scenario| {
            scenario["final_wait_ms"] = json!(wait);
            if set_final {
                scenario["final_observe"] = scenario["observe"].clone();
            }
        });
        let output = case.run();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("final_wait_ms requires final_observe")
        );
        case.assert_no_evidence();
        assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
    }
}

#[test]
fn aggregate_limits_prevent_publishing_large_runs() {
    expect_failure("list_aggregate", "tools/list byte budget");

    let case = TestCase::new("happy", "large");
    case.edit_scenario(|scenario| scenario["final_observe"] = scenario["observe"].clone());
    let output = case.run();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("observations byte budget"));
    case.assert_no_evidence();

    let case = TestCase::new("large_tool_result", "normal");
    case.edit_scenario(|scenario| {
        let step = scenario["steps"][0].clone();
        scenario["steps"] = json!(
            (0..11)
                .map(|index| {
                    let mut step = step.clone();
                    step["id"] = json!(format!("update-{index}"));
                    step
                })
                .collect::<Vec<_>>()
        );
    });
    let output = case.run();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("transcript byte budget"));
    case.assert_no_evidence();
}

#[test]
fn observer_context_is_pinned_in_plan_and_run_without_being_emitted() {
    let case = TestCase::new("happy", "normal");
    let first = "reader=tenant-a:readonly";
    for (name, context) in [
        ("first.json", first),
        ("second.json", "reader=tenant-b:readonly"),
    ] {
        assert_success(
            case.command_with(
                "plan",
                &case.root.join(name),
                &["--observer-context", context],
            )
            .output()
            .unwrap(),
        );
    }
    assert_ne!(
        case.json("first.json")["configuration_sha256"],
        case.json("second.json")["configuration_sha256"]
    );
    let output = case
        .command_with(
            "plan",
            &case.root.join("unknown.json"),
            &["--observer-context", "missing=tenant-a"],
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("context for an unconfigured observer missing")
    );
    assert!(!case.root.join("unknown.json").exists());
    assert_success(case.run_with(&["--observer-context", first]));
    assert_eq!(
        case.json("first.json")["configuration_sha256"],
        case.json("capture.json")["configuration_sha256"]
    );
    for name in [
        "first.json",
        "capture.json",
        "observations.json",
        "transcript.json",
    ] {
        assert!(
            !fs::read_to_string(case.root.join(name))
                .unwrap()
                .contains("tenant-a")
        );
    }
}

#[test]
fn rejects_an_artifact_changed_during_the_scenario() {
    expect_failure("changed_artifact", "changed during the scenario");
}

#[test]
fn records_failed_tool_calls_without_passing_their_effect_check() {
    for mode in [
        "tool_error",
        "jsonrpc_error",
        "invalid_tool_result",
        "invalid_content_block",
    ] {
        let case = TestCase::new(mode, "normal");
        assert_success(case.run());
        assert_eq!(
            case.json("observations.json")["calls"][0]["status"],
            "failed"
        );
        assert_eq!(verdict(&case), Verdict::Uncheckable);
    }
}

#[test]
fn records_observer_failures_as_unavailable_and_does_not_pass_effect_check() {
    for mode in ["failed", "malformed", "rounded", "oversized", "timeout"] {
        let case = TestCase::new("happy", mode);
        assert_success(case.run());
        let observations = case.json("observations.json");
        assert_eq!(observations["calls"][0]["status"], "succeeded");
        for snapshot in observations["snapshots"].as_array().unwrap() {
            assert_eq!(snapshot["state"], json!({"status":"unavailable"}), "{mode}");
        }
        assert_eq!(verdict(&case), Verdict::Uncheckable);
    }
}

#[test]
fn rejects_scenario_numbers_that_would_change_when_forwarded() {
    let case = TestCase::new("happy", "normal");
    let original = fs::read_to_string(&case.scenario).unwrap();
    fs::write(
        &case.scenario,
        original.replace(
            "\"label\":\"reviewed\"",
            "\"label\":0.123456789012345678901",
        ),
    )
    .unwrap();
    let output = case.run();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("loses precision"));
    case.assert_no_evidence();
    assert_eq!(fs::read_to_string(&case.state).unwrap(), "initial");
}

#[test]
fn refuses_to_overwrite_a_scenario_with_evidence() {
    let case = TestCase::new("happy", "normal");
    let original = fs::read(&case.scenario).unwrap();
    let output = case.command("run", &case.scenario).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overwrite an input file"));
    assert_eq!(fs::read(&case.scenario).unwrap(), original);
    case.assert_no_evidence();
}
