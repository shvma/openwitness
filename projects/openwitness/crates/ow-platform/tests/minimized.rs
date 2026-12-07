use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::Result;
use ow_admission::{CheckStatus, Subject, TrustPolicy};
use ow_core::effects::{Contract, Observations, Phase};
use ow_core::interface::sha256_hex;
use ow_platform::{Execution, Requirements, evaluate_release, minimized_evidence};
use serde::Serialize;
use serde_json::{Value, json};

const ARGUMENT: &str = "test-only-argument-value";
const EXTRA: &str = "test-only-unrelated-readback";
const INTERFACE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SCENARIO: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const CONFIG: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn inputs(artifact_sha256: String) -> Result<(Contract, Observations, Execution)> {
    let contract = Contract::parse(
        &json!({
            "schema":"openwitness.effect-contract/v1",
            "steps":[{"id":"inspect","tool":"inspect_draft","arguments":{"tracking":ARGUMENT}}],
            "checks":[
                {"id":"private","observer":"reader","resource":"draft","pointer":"/acl/visibility",
                 "after_phase":"final","op":"equal","expected":"private"},
                {"id":"unchanged","observer":"reader","resource":"draft","pointer":"/roles/2/a~1b",
                 "after_phase":"final","op":"unchanged"},
                {"id":"absent","observer":"reader","resource":"draft","pointer":"/roles/3/a~1b",
                 "after_phase":"final","op":"absent"}
            ]
        })
        .to_string(),
    )?;
    let state = json!({"acl":{"visibility":"private","detail":EXTRA},"roles":[EXTRA,EXTRA,{"a/b":"reviewer","other":EXTRA}]});
    let observations = Observations::parse(
        &json!({
            "schema":"openwitness.effect-observations/v1",
            "run_id":"measure",
            "calls":[{"step":"inspect","call_id":"1","tool":"inspect_draft","arguments":{"tracking":ARGUMENT},"status":"succeeded"}],
            "snapshots":[
                {"observer":"reader","resource":"draft","phase":"before","state":{"status":"observed","value":state}},
                {"observer":"reader","resource":"draft","phase":"after","state":{"status":"observed","value":{"unused":EXTRA}}},
                {"observer":"reader","resource":"draft","phase":"final","state":{"status":"observed","value":state}}
            ]
        })
        .to_string(),
    )?;
    let execution = Execution {
        schema: "openwitness.execution/v1".into(),
        run_id: observations.run_id.clone(),
        completed_at: 1,
        artifact_sha256,
        interface_sha256: INTERFACE.into(),
        scenario_sha256: SCENARIO.into(),
        configuration_sha256: CONFIG.into(),
        observations_sha256: sha256_hex(&serde_json::to_vec(&observations)?),
    };
    Ok((contract, observations, execution))
}

fn requirements() -> Requirements {
    Requirements {
        schema: "openwitness.requirements/v1".into(),
        scenario_sha256: SCENARIO.into(),
        configuration_sha256: CONFIG.into(),
        interface_sha256: Some(INTERFACE.into()),
    }
}

#[test]
fn preserves_nested_and_final_checks_without_unrelated_values() -> Result<()> {
    let artifact = "a".repeat(64);
    let (contract, original, execution) = inputs(artifact.clone())?;
    let compact = minimized_evidence(execution, &original, &contract)?;
    let source = compact.to_string();
    assert!(!source.contains(ARGUMENT));
    assert!(!source.contains(EXTRA));
    assert_eq!(compact["snapshots"].as_array().unwrap().len(), 2);
    assert_eq!(compact["snapshots"][0]["phase"], "before");
    assert_eq!(compact["snapshots"][1]["phase"], "final");
    assert!(
        serde_json::to_value(&contract)?["checks"][1]
            .get("before_phase")
            .is_none()
    );
    assert_eq!(
        compact["snapshots"][1]["state"]["value"]["roles"],
        json!([null, null, {"a/b":"reviewer"}])
    );
    let checks = evaluate_release(&compact, &contract, &requirements(), &artifact, 1)?;
    assert_eq!(checks.len(), 4);
    assert!(
        checks
            .iter()
            .all(|check| check.status == CheckStatus::Consistent)
    );
    Ok(())
}

#[test]
fn compact_evidence_preserves_the_required_pre_start_snapshot() -> Result<()> {
    let artifact = "a".repeat(64);
    let (mut contract, mut original, mut execution) = inputs(artifact.clone())?;
    contract.checks[1].before_phase = Some(Phase::PreStart);
    let mut baseline = original.snapshots[0].clone();
    baseline.phase = Phase::PreStart;
    original.snapshots.insert(0, baseline);
    execution.observations_sha256 = sha256_hex(&serde_json::to_vec(&original)?);

    let compact = minimized_evidence(execution.clone(), &original, &contract)?;
    let snapshots = compact["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0]["phase"], "pre_start");
    assert_eq!(snapshots[1]["phase"], "final");
    assert!(!compact.to_string().contains(EXTRA));
    let checks = evaluate_release(&compact, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .all(|check| check.status == CheckStatus::Consistent)
    );

    original.snapshots.remove(0);
    execution.observations_sha256 = sha256_hex(&serde_json::to_vec(&original)?);
    let compact = minimized_evidence(execution, &original, &contract)?;
    let checks = evaluate_release(&compact, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .any(|check| check.id == "unchanged" && check.status == CheckStatus::Uncheckable)
    );
    Ok(())
}

#[test]
fn rejects_cross_configuration_artifact_and_argument_bindings() -> Result<()> {
    let artifact = "a".repeat(64);
    let (contract, original, execution) = inputs(artifact.clone())?;
    let mut compact = minimized_evidence(execution, &original, &contract)?;
    assert!(evaluate_release(&compact, &contract, &requirements(), &"b".repeat(64), 1).is_err());
    assert!(evaluate_release(&compact, &contract, &requirements(), &artifact, 2).is_err());

    compact["execution"]["configuration_sha256"] = json!("f".repeat(64));
    let checks = evaluate_release(&compact, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .any(|check| check.id == "openwitness.run" && check.status == CheckStatus::Drift)
    );

    compact["calls"][0]["arguments_sha256"] = json!("c".repeat(64));
    assert!(evaluate_release(&compact, &contract, &requirements(), &artifact, 1).is_err());
    Ok(())
}

#[test]
fn accepts_equivalent_arguments_and_rejects_changed_arguments() -> Result<()> {
    let artifact = "a".repeat(64);
    let (mut contract, mut original, execution) = inputs(artifact.clone())?;
    contract.steps[0].arguments["quantity"] = json!(-0.0);
    original.calls[0].arguments["quantity"] = json!(0.0);
    let compact = minimized_evidence(execution.clone(), &original, &contract)?;
    let checks = evaluate_release(&compact, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .all(|check| check.status == CheckStatus::Consistent)
    );

    original.calls[0].arguments["quantity"] = json!(1.0);
    assert!(minimized_evidence(execution, &original, &contract).is_err());
    Ok(())
}

#[test]
fn compact_issuance_keeps_final_drift_and_missing_evidence_visible() -> Result<()> {
    let artifact = "a".repeat(64);
    let (contract, original, execution) = inputs(artifact.clone())?;
    let mut drift = serde_json::to_value(&original)?;
    drift["snapshots"][2]["state"]["value"]["acl"]["visibility"] = json!("test-group");
    let drift = Observations::parse(&drift.to_string())?;
    let payload = minimized_evidence(execution.clone(), &drift, &contract)?;
    let checks = evaluate_release(&payload, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .any(|check| check.id == "private" && check.status == CheckStatus::Drift)
    );

    let mut incomplete = original;
    incomplete.snapshots.pop();
    let payload = minimized_evidence(execution, &incomplete, &contract)?;
    let checks = evaluate_release(&payload, &contract, &requirements(), &artifact, 1)?;
    assert!(
        checks
            .iter()
            .all(|check| check.status == CheckStatus::Uncheckable)
    );
    Ok(())
}

fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    Ok(std::fs::write(path, serde_json::to_vec(value)?)?)
}

#[test]
fn cli_issues_compact_by_default_and_preserves_explicit_full_mode() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let root = folder.path();
    let artifact_bytes = b"qualification fixture";
    let artifact = sha256_hex(artifact_bytes);
    let (contract, observations, mut execution) = inputs(artifact.clone())?;
    let (private, public) = ow_admission::generate_keypair()?;
    std::fs::write(root.join("artifact"), artifact_bytes)?;
    std::fs::write(root.join("key"), private)?;
    write(&root.join("contract.json"), &contract)?;
    write(&root.join("observations.json"), &observations)?;
    write(&root.join("requirements.json"), &requirements())?;
    let policy = TrustPolicy {
        schema: "openwitness.trust-policy/v1".into(),
        trusted_issuers: BTreeMap::from([("test-issuer".into(), public)]),
        required_checks: vec!["private".into()],
        max_age_seconds: 60,
        revoked_subjects: BTreeSet::new(),
        revoked_issuers: BTreeSet::new(),
    };
    execution.completed_at = ow_platform::release::unix_time()?;
    write(&root.join("capture.json"), &execution)?;
    write(&root.join("policy.json"), &policy)?;

    for (file, flag) in [
        ("compact.json", None),
        ("full.json", Some("--include-full-evidence")),
    ] {
        let mut issue = Command::new(env!("CARGO_BIN_EXE_openwitness"));
        issue.current_dir(root).args([
            "issue",
            "--contract",
            "contract.json",
            "--observations",
            "observations.json",
            "--capture",
            "capture.json",
            "--artifact",
            "artifact",
            "--subject",
            "test/tool",
            "--issuer",
            "test-issuer",
            "--private-key",
            "key",
            "--output",
            file,
        ]);
        issue.args(flag);
        let output = issue.output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope = serde_json::from_slice(&std::fs::read(root.join(file))?)?;
        let verified = ow_admission::verify(&envelope, &policy)?;
        assert_eq!(
            verified.subject,
            Subject {
                name: "test/tool".into(),
                sha256: artifact.clone()
            }
        );
        let evidence = verified.evidence.to_string();
        assert_eq!(evidence.contains(ARGUMENT), flag.is_some());
        assert_eq!(evidence.contains(EXTRA), flag.is_some());
        if flag.is_none() {
            let registry = root.join("registry");
            let original = std::fs::read_to_string(root.join(file))?;
            let digest = ow_platform::publish(&registry, &original)?;
            let fetched = root.join("fetched.json");
            ow_platform::fetch(&registry, &digest, Some(&fetched))?;
            assert_eq!(std::fs::read_to_string(&fetched)?, original);
            let fetched_envelope = serde_json::from_slice(&std::fs::read(fetched)?)?;
            let stored = ow_admission::verify(&fetched_envelope, &policy)?
                .evidence
                .to_string();
            assert!(!stored.contains(ARGUMENT) && !stored.contains(EXTRA));
        }

        let output = Command::new(env!("CARGO_BIN_EXE_openwitness"))
            .current_dir(root)
            .args([
                "admit",
                "--contract",
                "contract.json",
                "--attestation",
                file,
                "--artifact",
                "artifact",
                "--subject",
                "test/tool",
                "--policy",
                "policy.json",
                "--requirements",
                "requirements.json",
            ])
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let decision: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(decision["status"], "allow");
    }
    Ok(())
}
