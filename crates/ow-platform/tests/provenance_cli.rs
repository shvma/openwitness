use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::Result;
use ow_core::interface::sha256_hex;
use serde_json::{Value, json};

const RUN: &str = "run-draft-1";
const ARTIFACT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const INITIATOR: &str = "team/alice";
const APPROVER: &str = "team/bob";
const TOOL: &str = "create_draft";
const VERIFY: &[&str] = &[
    "provenance",
    "verify",
    "--journal",
    "journal.jsonl",
    "--policy",
    "policy.json",
    "--checkpoint",
    "checkpoint.json",
];
const TRACE: &[&str] = &[
    "trace",
    "--contract",
    "contract.json",
    "--observations",
    "observations.json",
    "--bindings",
    "bindings.json",
];

fn run(root: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_openwitness"))
        .current_dir(root)
        .args(args)
        .output()?)
}

fn succeed(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = run(root, args)?;
    assert!(
        output.status.success(),
        "{args:?} exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn reject_without_report(root: &Path, args: &[&str]) -> Result<()> {
    let output = run(root, args)?;
    assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
    assert!(
        output.stdout.is_empty(),
        "{args:?} emitted a report on failure: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}

fn write_json(root: &Path, name: &str, value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    fs::write(root.join(name), &bytes)?;
    Ok(bytes)
}

fn signer_policy(root: &Path) -> Result<()> {
    let mut issuers = serde_json::Map::new();
    for (name, role) in [
        ("gateway", "gateway"),
        ("approvals", "authorizer"),
        ("runner", "executor"),
        ("reader", "observer"),
        ("anchor", "checkpoint"),
    ] {
        let private = format!("{name}.key");
        let public = format!("{name}.pub");
        succeed(
            root,
            &["keygen", "--private-key", &private, "--public-key", &public],
        )?;
        let key = fs::read_to_string(root.join(public))?;
        issuers.insert(name.into(), json!({"role": role, "public_key": key.trim()}));
    }
    write_json(
        root,
        "policy.json",
        &json!({"schema": "openwitness.provenance-policy/v1", "issuers": issuers}),
    )?;
    Ok(())
}

fn write_observed_run(root: &Path) -> Result<([String; 2], Vec<u8>)> {
    let first = json!({"title": "Budget draft", "visibility": "private"});
    let second = json!({"title": "Meeting draft", "visibility": "private"});
    let hashes = [
        sha256_hex(&serde_json::to_vec(&first)?),
        sha256_hex(&serde_json::to_vec(&second)?),
    ];
    write_json(
        root,
        "contract.json",
        &json!({
            "schema": "openwitness.effect-contract/v1",
            "steps": [
                {"id": "first", "tool": TOOL, "arguments": first},
                {"id": "second", "tool": TOOL, "arguments": second}
            ],
            "checks": [{
                "id": "draft.private", "step": "first", "observer": "draft-reader",
                "resource": "draft/first", "pointer": "/private", "op": "equal", "expected": true
            }]
        }),
    )?;
    let observations = write_json(
        root,
        "observations.json",
        &json!({
            "schema": "openwitness.effect-observations/v1",
            "run_id": RUN,
            "calls": [
                {"step": "first", "call_id": "call-1", "tool": TOOL,
                    "arguments": first, "status": "succeeded"},
                {"step": "second", "call_id": "call-2", "tool": TOOL,
                    "arguments": second, "status": "succeeded"}
            ],
            "snapshots": [{
                "call_id": "call-1", "observer": "draft-reader", "resource": "draft/first",
                "phase": "after", "state": {"status": "observed", "value": {"private": true}}
            }]
        }),
    )?;
    write_json(
        root,
        "bindings.json",
        &json!({"schema": "openwitness.trace-bindings/v1", "run_id": RUN, "calls": []}),
    )?;
    Ok((hashes, observations))
}

fn signed_lines(root: &Path, hashes: &[String; 2], observations: &[u8]) -> Result<Vec<String>> {
    let events = [
        (
            "gateway",
            json!({"type": "session_started", "initiator": INITIATOR}),
        ),
        (
            "approvals",
            json!({"type": "approval", "call_id": "call-1", "tool": TOOL,
                "arguments_sha256": hashes[0], "approver": APPROVER, "decision": "approved"}),
        ),
        (
            "runner",
            json!({"type": "tool_call", "call_id": "call-1", "tool": TOOL,
                "arguments_sha256": hashes[0]}),
        ),
        (
            "runner",
            json!({"type": "tool_call", "call_id": "call-2", "tool": TOOL,
                "arguments_sha256": hashes[1]}),
        ),
        (
            "approvals",
            json!({"type": "approval", "call_id": "call-3", "tool": TOOL,
                "arguments_sha256": hashes[1], "approver": APPROVER, "decision": "denied"}),
        ),
        (
            "reader",
            json!({"type": "observation", "observations_sha256": sha256_hex(observations)}),
        ),
    ];
    let mut lines = Vec::new();
    let mut previous_sha256: Option<String> = None;
    for (index, (issuer, event)) in events.into_iter().enumerate() {
        write_json(
            root,
            "event.json",
            &json!({
                "schema": "openwitness.provenance-event/v1",
                "issuer": issuer, "run_id": RUN, "artifact_sha256": ARTIFACT,
                "sequence": index + 1, "previous_sha256": previous_sha256, "event": event
            }),
        )?;
        let output = succeed(
            root,
            &[
                "provenance",
                "sign-event",
                "--event",
                "event.json",
                "--private-key",
                &format!("{issuer}.key"),
            ],
        )?;
        let signed = String::from_utf8(output)?;
        let line = signed
            .strip_suffix('\n')
            .expect("JSONL requires a final newline");
        assert!(!line.is_empty() && !line.contains('\n'));
        previous_sha256 = Some(sha256_hex(line.as_bytes()));
        lines.push(line.to_owned());
    }
    Ok(lines)
}

fn write_journal(root: &Path, lines: &[String]) -> Result<()> {
    fs::write(
        root.join("journal.jsonl"),
        format!("{}\n", lines.join("\n")),
    )?;
    Ok(())
}

fn checkpoint(root: &Path) -> Result<String> {
    let issued_pin = succeed(
        root,
        &[
            "provenance",
            "checkpoint",
            "--journal",
            "journal.jsonl",
            "--policy",
            "policy.json",
            "--issuer",
            "anchor",
            "--private-key",
            "anchor.key",
            "--output",
            "checkpoint.json",
        ],
    )?;
    let pin = sha256_hex(&fs::read(root.join("checkpoint.json"))?);
    assert_eq!(String::from_utf8(issued_pin)?.trim(), pin);

    Ok(pin)
}

fn trace_with_provenance(pin: &str) -> Vec<&str> {
    let mut trace = TRACE.to_vec();
    trace.extend([
        "--provenance-journal",
        "journal.jsonl",
        "--provenance-policy",
        "policy.json",
        "--provenance-checkpoint",
        "checkpoint.json",
        "--provenance-checkpoint-sha256",
        pin,
        "--provenance-artifact-sha256",
        ARTIFACT,
    ]);
    trace
}

#[test]
fn signed_provenance_distinguishes_initiation_from_approval_and_binds_the_trace() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    signer_policy(root)?;
    let (argument_hashes, observations) = write_observed_run(root)?;

    fs::write(
        root.join("arguments.json"),
        r#"{"visibility":"private","title":"Budget draft"}"#,
    )?;
    let argument_digest = succeed(
        root,
        &[
            "provenance",
            "arguments-digest",
            "--arguments",
            "arguments.json",
        ],
    )?;
    assert_eq!(
        String::from_utf8(argument_digest)?.trim(),
        argument_hashes[0]
    );

    let legacy: Value = serde_json::from_slice(&succeed(root, TRACE)?)?;
    assert_eq!(legacy["run_id"], RUN);
    assert_eq!(legacy["effects"]["verdict"], "consistent");
    assert!(legacy.get("provenance").is_none());
    assert!(legacy["calls"][0].get("provenance").is_none());

    let lines = signed_lines(root, &argument_hashes, &observations)?;
    write_journal(root, &lines)?;
    let pin = checkpoint(root)?;

    let mut verify = VERIFY.to_vec();
    verify.extend(["--checkpoint-sha256", &pin]);
    let journal: Value = serde_json::from_slice(&succeed(root, &verify)?)?;
    assert_eq!(journal["run_id"], RUN);
    assert_eq!(journal["artifact_sha256"], ARTIFACT);
    assert_eq!(journal["initiator"], INITIATOR);
    assert_eq!(journal["observations_sha256"], sha256_hex(&observations));
    assert_eq!(journal["calls"][0]["call_id"], "call-1");
    assert_eq!(journal["calls"][0]["approval"], "approved");
    assert_eq!(journal["calls"][0]["approver"], APPROVER);
    assert_eq!(journal["calls"][1]["call_id"], "call-2");
    assert_eq!(journal["calls"][1]["approval"], "unconfirmed");
    assert!(journal["calls"][1]["approver"].is_null());
    assert_eq!(
        journal["unmatched_approvals"],
        json!([{
            "call_id": "call-3", "tool": TOOL, "arguments_sha256": argument_hashes[1],
            "decision": "denied", "approver": APPROVER, "approval_issuer": "approvals"
        }])
    );

    let trace = trace_with_provenance(&pin);
    let report: Value = serde_json::from_slice(&succeed(root, &trace)?)?;
    assert_eq!(report["effects"], legacy["effects"]);
    assert_eq!(report["provenance"]["initiator"], INITIATOR);
    assert_eq!(report["provenance"]["artifact_sha256"], ARTIFACT);
    assert_eq!(report["calls"][0]["provenance"], journal["calls"][0]);
    assert_eq!(report["calls"][1]["provenance"], journal["calls"][1]);
    assert_eq!(
        report["provenance"]["unmatched_approvals"],
        journal["unmatched_approvals"]
    );

    let mut mismatched_artifact = trace.clone();
    *mismatched_artifact.last_mut().unwrap() = OTHER_SHA256;
    reject_without_report(root, &mismatched_artifact)?;
    let mut incomplete = TRACE.to_vec();
    incomplete.extend(["--provenance-journal", "journal.jsonl"]);
    reject_without_report(root, &incomplete)?;
    let mut unpinned = VERIFY.to_vec();
    unpinned.extend(["--checkpoint-sha256", OTHER_SHA256]);
    reject_without_report(root, &unpinned)?;

    let restyled = serde_json::from_slice::<Value>(&observations)?.to_string();
    fs::write(root.join("observations.json"), restyled)?;
    reject_without_report(root, &trace)?;
    fs::write(root.join("observations.json"), observations)?;

    let mut missing_middle = lines.clone();
    missing_middle.remove(1);
    write_journal(root, &missing_middle)?;
    reject_without_report(root, &verify)?;
    let mut different_order = lines.clone();
    different_order.swap(2, 3);
    write_journal(root, &different_order)?;
    reject_without_report(root, &verify)?;
    write_journal(root, &lines[..lines.len() - 1])?;
    reject_without_report(root, &verify)?;
    Ok(())
}

#[test]
fn signed_observations_must_agree_with_the_executors_call_order() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    signer_policy(root)?;
    let (argument_hashes, observations) = write_observed_run(root)?;
    let mut observed: Value = serde_json::from_slice(&observations)?;
    observed["calls"].as_array_mut().unwrap().swap(0, 1);
    let observed = write_json(root, "observations.json", &observed)?;

    let legacy: Value = serde_json::from_slice(&succeed(root, TRACE)?)?;
    assert_eq!(legacy["calls"][0]["call_id"], "call-2");
    let lines = signed_lines(root, &argument_hashes, &observed)?;
    write_journal(root, &lines)?;
    let pin = checkpoint(root)?;
    let mut verify = VERIFY.to_vec();
    verify.extend(["--checkpoint-sha256", &pin]);
    let journal: Value = serde_json::from_slice(&succeed(root, &verify)?)?;
    assert_eq!(journal["observations_sha256"], sha256_hex(&observed));
    assert_eq!(journal["calls"][0]["call_id"], "call-1");
    reject_without_report(root, &trace_with_provenance(&pin))?;
    Ok(())
}

#[test]
fn otlp_context_preserves_signed_provenance_and_effects() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    signer_policy(root)?;
    let (argument_hashes, observations) = write_observed_run(root)?;
    write_journal(root, &signed_lines(root, &argument_hashes, &observations)?)?;
    let pin = checkpoint(root)?;
    let mut trace = trace_with_provenance(&pin);
    let baseline: Value = serde_json::from_slice(&succeed(root, &trace)?)?;
    assert!(baseline.get("imported_context").is_none());
    assert!(baseline["calls"][0].get("otel").is_none());

    let trace_id = "5b8efff798038103d269b633813fc60c";
    let span_id = "09b36ade41d97cad";
    let missing_span_id = "0000000000000002";
    let key = json!({"trace_id": trace_id, "span_id": span_id});
    let mut bindings = json!({
        "schema": "openwitness.trace-bindings/v1", "run_id": RUN,
        "calls": [
            {"call_id": "call-1", "otel_spans": [key]},
            {"call_id": "call-2", "otel_spans": [{"trace_id": trace_id, "span_id": missing_span_id}]}
        ]
    });
    write_json(root, "bindings.json", &bindings)?;
    write_json(
        root,
        "spans.json",
        &json!({"resourceSpans": [{"scopeSpans": [{"spans": [{
            "traceId": trace_id.to_ascii_uppercase(), "spanId": span_id.to_ascii_uppercase(),
            "name": "mcp tools/call", "startTimeUnixNano": "1738790605228309001",
            "endTimeUnixNano": "1738790605228309002",
            "status": {"code": 1, "message": "fixture status message"},
            "attributes": [{"key": "argument", "value": {"stringValue": "fixture secret"}}],
            "events": [{"name": "fixture event payload"}]
        }]}]}]}),
    )?;

    trace.extend(["--otlp", "spans.json"]);
    let stdout = succeed(root, &trace)?;
    let report: Value = serde_json::from_slice(&stdout)?;
    assert_eq!(report["imported_context"], "operator_correlated");
    assert_eq!(report["effects"], baseline["effects"]);
    assert_eq!(report["provenance"], baseline["provenance"]);
    assert_eq!(
        report["calls"][0]["provenance"],
        baseline["calls"][0]["provenance"]
    );
    assert_eq!(
        report["calls"][1]["provenance"],
        baseline["calls"][1]["provenance"]
    );
    assert_eq!(
        report["calls"][0]["otel"],
        json!([{
            "key": key, "name": "mcp tools/call", "start_time_unix_nano": "1738790605228309001",
            "end_time_unix_nano": "1738790605228309002", "status_code": 1
        }])
    );
    assert!(report["calls"][1].get("otel").is_none());
    assert_eq!(
        report["calls"][1]["missing_links"],
        json!([{"source": "otel", "id": format!("{trace_id}/{missing_span_id}")}])
    );
    let output = String::from_utf8(stdout)?;
    for private_value in [
        "fixture secret",
        "fixture status message",
        "fixture event payload",
    ] {
        assert!(!output.contains(private_value));
    }

    bindings["calls"][1]["otel_spans"] = json!([key]);
    write_json(root, "bindings.json", &bindings)?;
    reject_without_report(root, &trace)?;
    Ok(())
}
