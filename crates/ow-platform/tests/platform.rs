use ow_admission::{DecisionStatus, ReasonCode, Subject};
use ow_core::effects::{Contract, Observations};
use ow_core::interface::sha256_hex;
use ow_platform::{Evidence, Execution, Requirements, gate::ReleasePolicy, runtime};
use serde_json::json;
use std::fs;

const ARTIFACT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CONFIG: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SCENARIO: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const INTERFACE: &str = "4444444444444444444444444444444444444444444444444444444444444444";

const CONTRACT: &str = r#"{
    "schema":"openwitness.effect-contract/v1",
    "steps":[{"id":"write","tool":"create_draft","arguments":{}}],
    "checks":[{
        "id":"draft.private","step":"write","observer":"reader","resource":"draft",
        "pointer":"/private","op":"equal","expected":true
    }]
}"#;

const OBSERVATIONS: &str = r#"{
    "schema":"openwitness.effect-observations/v1",
    "run_id":"run-1",
    "calls":[{
        "step":"write","call_id":"call-1","tool":"create_draft","arguments":{},"status":"succeeded"
    }],
    "snapshots":[{
        "call_id":"call-1","observer":"reader","resource":"draft","phase":"after",
        "state":{"status":"observed","value":{"private":true}}
    }]
}"#;

#[test]
fn new_signature_cannot_reset_the_age_of_a_capture() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let subject = Subject {
        name: "example/draft".into(),
        sha256: ARTIFACT.into(),
    };
    let contract = directory.path().join("contract.json");
    fs::write(&contract, CONTRACT)?;
    let (private, public) = ow_admission::generate_keypair()?;
    let policy = directory.path().join("policy.json");
    fs::write(
        &policy,
        json!({
            "schema":"openwitness.trust-policy/v1",
            "trusted_issuers":{"release-ci":public},
            "required_checks":["draft.private", "openwitness.run"],
            "max_age_seconds":20,
        })
        .to_string(),
    )?;
    let requirements = directory.path().join("requirements.json");
    fs::write(
        &requirements,
        serde_json::to_string(&Requirements {
            schema: "openwitness.requirements/v1".into(),
            scenario_sha256: SCENARIO.into(),
            configuration_sha256: CONFIG.into(),
            interface_sha256: Some(INTERFACE.into()),
        })?,
    )?;
    let guard = ReleasePolicy::load(&contract, &policy, &requirements)?;

    let evidence = Evidence {
        execution: Execution {
            schema: "openwitness.execution/v1".into(),
            run_id: "run-1".into(),
            completed_at: 100,
            artifact_sha256: ARTIFACT.into(),
            interface_sha256: INTERFACE.into(),
            scenario_sha256: SCENARIO.into(),
            configuration_sha256: CONFIG.into(),
            observations_sha256: sha256_hex(OBSERVATIONS.as_bytes()),
        },
        observations: OBSERVATIONS.into(),
    };
    let sign_at = |issued_at| {
        ow_admission::issue(
            "release-ci",
            &private,
            subject.clone(),
            &sha256_hex(CONTRACT.as_bytes()),
            issued_at,
            300,
            serde_json::to_value(&evidence)?,
        )
    };
    let original = sign_at(100)?;
    assert_eq!(
        guard.decide(subject.clone(), Some(&original), 100)?.status,
        DecisionStatus::Allow
    );
    let stale = guard.decide(subject.clone(), Some(&original), 250)?;
    assert_eq!(stale.status, DecisionStatus::Review);
    assert_eq!(stale.reasons[0].code, ReasonCode::StaleAttestation);

    let relabeled = sign_at(250)?;
    let denied = guard.decide(subject, Some(&relabeled), 250)?;
    assert_eq!(denied.status, DecisionStatus::Deny);
    assert_eq!(denied.reasons[0].code, ReasonCode::InvalidEvidence);
    Ok(())
}

#[test]
fn release_policy_rejects_inconsistent_checks_at_load() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let contract = directory.path().join("contract.json");
    let policy = directory.path().join("policy.json");
    let requirements = directory.path().join("requirements.json");
    fs::write(&contract, CONTRACT)?;
    fs::write(
        &requirements,
        json!({
            "schema":"openwitness.requirements/v1",
            "scenario_sha256":SCENARIO,
            "configuration_sha256":CONFIG,
            "interface_sha256":INTERFACE,
        })
        .to_string(),
    )?;
    let write_policy = |required| {
        fs::write(
            &policy,
            json!({
                "schema":"openwitness.trust-policy/v1",
                "trusted_issuers":{},
                "required_checks":[required],
                "max_age_seconds":20,
            })
            .to_string(),
        )
    };

    write_policy("draft.unknown")?;
    let error = ReleasePolicy::load(&contract, &policy, &requirements)
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("required check \"draft.unknown\"")
    );

    write_policy("openwitness.run")?;
    assert!(ReleasePolicy::load(&contract, &policy, &requirements).is_ok());
    fs::write(
        &contract,
        CONTRACT.replace("draft.private", "openwitness.run"),
    )?;
    let error = ReleasePolicy::load(&contract, &policy, &requirements)
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("reserved check ID openwitness.run")
    );
    Ok(())
}

#[test]
fn trace_reports_missing_sources_and_rejects_a_different_replay_tool() -> anyhow::Result<()> {
    let contract = Contract::parse(CONTRACT)?;
    let observations = Observations::parse(OBSERVATIONS)?;
    let bindings = |tool| {
        serde_json::from_value(json!({
            "schema":"openwitness.trace-bindings/v1",
            "run_id":"run-1",
            "calls":[{
                "call_id":"call-1",
                "appa_replay":{"file":"draft.appa","line":1,"tool":tool},
                "openshell_request_ids":["absent"]
            }]
        }))
    };
    let report = runtime::correlate(
        &contract,
        &observations,
        &bindings("mcp/draft/create_draft")?,
        None,
        None,
        None,
    )?;
    let missing = &report.calls[0].missing_links;
    assert_eq!(missing.len(), 2);
    assert_eq!(missing[0].source, "appa_replay");
    assert_eq!(missing[1].source, "openshell");
    assert!(
        runtime::correlate(
            &contract,
            &observations,
            &bindings("mcp/draft/close_draft")?,
            None,
            None,
            None,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn registry_detects_an_object_changed_in_storage() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let evidence = "{\"example\":true}\n";
    let digest = ow_platform::publish(directory.path(), evidence)?;
    assert_eq!(ow_platform::publish(directory.path(), evidence)?, digest);
    let copy = directory.path().join("copy.json");
    ow_platform::fetch(directory.path(), &digest, Some(&copy))?;
    assert_eq!(fs::read_to_string(&copy)?, evidence);

    let object = directory
        .path()
        .join("sha256")
        .join(format!("{digest}.json"));
    fs::write(object, "{}")?;
    assert!(ow_platform::fetch(directory.path(), &digest, Some(&copy)).is_err());
    assert!(ow_platform::publish(directory.path(), evidence).is_err());
    Ok(())
}

#[test]
fn registry_fetch_preserves_all_stored_objects() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let source = "{\"example\":true}\n";
    let other = "{\"example\":false}\n";
    let from = ow_platform::publish(root, source)?;
    let to = ow_platform::publish(root, other)?;
    let store = root.join("sha256");
    let source_entry = store.join(format!("{from}.json"));
    let other_entry = store.join(format!("{to}.json"));
    let new_entry = store.join("copy.json");

    for output in [&source_entry, &other_entry, &new_entry] {
        assert!(ow_platform::fetch(root, &from, Some(output)).is_err());
    }
    assert_eq!(fs::read_to_string(&source_entry)?, source);
    assert_eq!(fs::read_to_string(&other_entry)?, other);
    assert!(!new_entry.exists());

    let copy = root.join("copy.json");
    fs::write(&copy, "previous contents")?;
    ow_platform::fetch(root, &from, Some(&copy))?;
    assert_eq!(fs::read_to_string(&copy)?, source);
    Ok(())
}

#[cfg(unix)]
#[test]
fn registry_fetch_rejects_output_aliases_inside_the_store() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let source = "{\"example\":true}\n";
    let other = "{\"example\":false}\n";
    let from = ow_platform::publish(root, source)?;
    let to = ow_platform::publish(root, other)?;
    let store = root.join("sha256");
    let other_entry = store.join(format!("{to}.json"));
    let directory_alias = root.join("store-alias");
    let file_alias = root.join("entry-alias");
    std::os::unix::fs::symlink(&store, &directory_alias)?;
    std::os::unix::fs::symlink(&other_entry, &file_alias)?;

    for output in [directory_alias.join("copy.json"), file_alias.clone()] {
        assert!(ow_platform::fetch(root, &from, Some(&output)).is_err());
    }
    assert_eq!(fs::read_to_string(&other_entry)?, other);
    assert!(!store.join("copy.json").exists());
    assert!(fs::symlink_metadata(&file_alias)?.file_type().is_symlink());
    let uppercase = root.join("SHA256");
    if uppercase.is_dir() {
        assert!(ow_platform::fetch(root, &from, Some(&uppercase.join("copy.json"))).is_err());
    }
    Ok(())
}

#[test]
fn trace_preserves_run_attribution_and_hashes_only_linked_sources() -> anyhow::Result<()> {
    let contract = Contract::parse(CONTRACT)?;
    let observations = Observations::parse(OBSERVATIONS)?;
    let binding = json!({
        "call_id":"call-1",
        "appa_decision_id":"decision-1",
        "openshell_request_ids":["request-1"]
    });
    let make_bindings = |run_id: &str, calls| {
        serde_json::from_value(json!({
            "schema":"openwitness.trace-bindings/v1",
            "run_id":run_id,
            "calls":calls
        }))
    };
    let openshell = "{\"class_uid\":4002,\"metadata\":{\"correlation_uid\":\"request-1\"}}";
    let other = "{\"class_uid\":4002,\"metadata\":{\"correlation_uid\":\"request-other\"}}";
    let ocsf = format!("{other}\n{openshell}\n");
    let appa = |run_id| {
        json!({
            "schema":"openwitness.appa-decision/v1",
            "decision_id":"decision-1",
            "run_id":run_id,
            "call_id":"call-1",
            "tool":"create_draft",
            "decision":"allow",
            "policy_sha256":CONFIG
        })
        .to_string()
    };

    let report = runtime::correlate(
        &contract,
        &observations,
        &make_bindings("run-1", vec![binding.clone()])?,
        Some(&ocsf),
        Some(&appa("run-1")),
        None,
    )?;
    let call = &report.calls[0];
    assert!(call.missing_links.is_empty());
    assert_eq!(call.openshell.len(), 1);
    assert_eq!(
        call.openshell[0].record_sha256,
        sha256_hex(openshell.as_bytes())
    );
    assert_eq!(
        call.appa.as_ref().unwrap().record_sha256,
        sha256_hex(appa("run-1").as_bytes()),
    );

    for (bindings, source, expected) in [
        (
            make_bindings("another-run", vec![binding.clone()])?,
            appa("run-1"),
            "trace bindings belong to a different run",
        ),
        (
            make_bindings("run-1", vec![binding.clone()])?,
            appa("another-run"),
            "belongs to a different call",
        ),
        (
            make_bindings("run-1", vec![binding.clone(), binding])?,
            appa("run-1"),
            "duplicate binding for call",
        ),
    ] {
        let error = runtime::correlate(
            &contract,
            &observations,
            &bindings,
            Some(&ocsf),
            Some(&source),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");
    }
    Ok(())
}
