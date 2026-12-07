use anyhow::Result;
use ow_admission::{INCIDENT_BUNDLE_PAYLOAD_TYPE, public_key_hex, sign_record};
use ow_core::interface::sha256_hex;
use ow_platform::incident_bundle::{self, Executed, ObservationCoverage, Projection, Unmatched};
use ow_platform::provenance::{
    ApprovalDecision, Event, EventKind, Issuer, POLICY_SCHEMA, Policy, Role, seal, sign_event,
};
use serde_json::{Value, json};
use std::{fs, process::Command};

fn key(number: u8) -> String {
    format!("{number:02x}").repeat(32)
}

struct Source {
    journal: String,
    checkpoint: String,
    policy: Policy,
}

impl Source {
    fn new(observation: bool) -> Result<Self> {
        let roles = [
            ("private-gateway", Role::Gateway),
            ("private-authorizer", Role::Authorizer),
            ("private-executor", Role::Executor),
            ("private-observer", Role::Observer),
            ("private-checkpoint", Role::Checkpoint),
        ];
        let policy = Policy {
            schema: POLICY_SCHEMA.into(),
            issuers: roles
                .into_iter()
                .enumerate()
                .map(|(index, (name, role))| {
                    Ok((
                        name.into(),
                        Issuer {
                            role,
                            public_key: public_key_hex(&key(index as u8 + 1))?,
                        },
                    ))
                })
                .collect::<Result<_>>()?,
        };
        let call = |id: &str| EventKind::ToolCall {
            call_id: id.into(),
            tool: "private-tool".into(),
            arguments_sha256: "c".repeat(64),
        };
        let approve = |id: &str, decision| EventKind::Approval {
            call_id: id.into(),
            tool: "private-tool".into(),
            arguments_sha256: "c".repeat(64),
            approver: "private-approver".into(),
            decision,
        };
        let mut events = vec![
            (
                0,
                EventKind::SessionStarted {
                    initiator: "private-actor".into(),
                },
            ),
            (
                1,
                approve("private-approved-call", ApprovalDecision::Approved),
            ),
            (2, call("private-approved-call")),
            (1, approve("private-denied-call", ApprovalDecision::Denied)),
            (2, call("private-denied-call")),
            (2, call("private-unconfirmed-call")),
            (
                1,
                approve("private-unexecuted-call", ApprovalDecision::Denied),
            ),
        ];
        if observation {
            events.push((
                3,
                EventKind::Observation {
                    observations_sha256: "d".repeat(64),
                },
            ));
        }
        let mut lines = Vec::<String>::new();
        for (index, kind) in events {
            let record = Event {
                schema: "openwitness.provenance-event/v1".into(),
                issuer: roles[index].0.into(),
                run_id: "private-session".into(),
                artifact_sha256: "a".repeat(64),
                sequence: lines.len() as u64 + 1,
                previous_sha256: lines.last().map(|line| sha256_hex(line.as_bytes())),
                event: kind,
            };
            lines.push(serde_json::to_string(&sign_event(
                &record,
                &key(index as u8 + 1),
            )?)?);
        }
        let journal = lines.join("\n");
        let checkpoint =
            serde_json::to_string(&seal(&journal, &policy, "private-checkpoint", &key(5))?)?;
        Ok(Self {
            journal,
            checkpoint,
            policy,
        })
    }

    fn export(&self, seed: u8, require_observation: bool) -> Result<String> {
        incident_bundle::export(
            &self.journal,
            &self.checkpoint,
            &sha256_hex(self.checkpoint.as_bytes()),
            &self.policy,
            &key(seed),
            require_observation,
        )
    }
}

fn verify_fixture(bundle: &str, require_observation: bool) -> Result<Projection> {
    incident_bundle::verify(
        bundle,
        &sha256_hex(bundle.as_bytes()),
        &public_key_hex(&key(9))?,
        require_observation,
    )
}

#[test]
fn export_is_deterministic_minimized_and_portable() -> Result<()> {
    let source = Source::new(true)?;
    let bundle = source.export(9, true)?;
    assert_eq!(bundle, source.export(9, true)?);
    for restricted in [
        "private-",
        "arguments_sha256",
        "observations_sha256",
        "run_id",
        "call_id",
        "initiator",
        "approver",
        "otlp",
        &"c".repeat(64),
        &"d".repeat(64),
    ] {
        assert!(!bundle.contains(restricted));
    }
    let projected = verify_fixture(&bundle, true)?;
    assert_eq!(projected.entry_count, 8);
    assert_eq!(
        projected.executed,
        Executed {
            approved: 1,
            denied: 1,
            unconfirmed: 1
        }
    );
    assert_eq!(
        projected.unmatched,
        Unmatched {
            approved: 0,
            denied: 1
        }
    );
    assert_eq!(
        projected.observation_coverage,
        ObservationCoverage::SignedRecordPresent
    );
    assert!(source.export(5, true).is_err());
    Ok(())
}

#[test]
fn missing_observation_is_explicit_and_can_be_rejected_at_each_end() -> Result<()> {
    let source = Source::new(false)?;
    assert!(source.export(9, true).is_err());
    let bundle = source.export(9, false)?;
    let projected = verify_fixture(&bundle, false)?;
    assert_eq!(
        projected.observation_coverage,
        ObservationCoverage::SignedRecordMissing
    );
    assert!(verify_fixture(&bundle, true).is_err());
    Ok(())
}

#[test]
fn checks_both_pins_the_exporter_signature_and_strict_schema() -> Result<()> {
    let source = Source::new(true)?;
    assert!(
        incident_bundle::export(
            &source.journal,
            &source.checkpoint,
            &"0".repeat(64),
            &source.policy,
            &key(9),
            true,
        )
        .is_err()
    );
    let text = source.export(9, true)?;
    let public_key = public_key_hex(&key(9))?;
    assert!(incident_bundle::verify(&text, &"0".repeat(64), &public_key, true).is_err());
    assert!(
        incident_bundle::verify(
            &text,
            &sha256_hex(text.as_bytes()),
            &public_key_hex(&key(8))?,
            true,
        )
        .is_err()
    );
    assert!(verify_fixture(&" ".repeat(8193), false).is_err());

    let mut bundle: Value = serde_json::from_str(&text)?;
    bundle["projection"]["executed"]["unconfirmed"] = 0.into();
    assert!(verify_fixture(&serde_json::to_string(&bundle)?, true).is_err());
    let mut bundle: Value = serde_json::from_str(&text)?;
    bundle["manifest"]["extra_field"] = true.into();
    assert!(verify_fixture(&serde_json::to_string(&bundle)?, true).is_err());
    Ok(())
}

#[test]
fn even_a_signed_projection_must_account_for_every_source_entry() -> Result<()> {
    let mut bundle: Value = serde_json::from_str(&Source::new(true)?.export(9, true)?)?;
    bundle["projection"]["entry_count"] = 7.into();
    let projection: Projection = serde_json::from_value(bundle["projection"].clone())?;
    let manifest = json!({
        "schema": "openwitness.incident-manifest/v1",
        "issuer": "incident-export",
        "projection_sha256": sha256_hex(&serde_json::to_vec(&projection)?),
    });
    bundle["manifest"] = serde_json::to_value(sign_record(
        INCIDENT_BUNDLE_PAYLOAD_TYPE,
        &serde_json::to_vec(&manifest)?,
        "incident-export",
        &key(9),
    )?)?;
    assert!(
        verify_fixture(&serde_json::to_string(&bundle)?, true)
            .unwrap_err()
            .to_string()
            .contains("source entry count")
    );
    Ok(())
}

#[test]
fn cli_pins_exact_file_bytes_and_never_clobbers_a_bundle() -> Result<()> {
    let source = Source::new(true)?;
    let root = tempfile::tempdir()?;
    let issuers = source
        .policy
        .issuers
        .iter()
        .map(|(name, issuer)| {
            (
                name.clone(),
                json!({"role": issuer.role, "public_key": issuer.public_key}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    for (name, contents) in [
        ("journal.jsonl", source.journal.as_str()),
        ("checkpoint.json", source.checkpoint.as_str()),
        (
            "policy.json",
            &serde_json::to_string(&json!({"schema": POLICY_SCHEMA, "issuers": issuers}))?,
        ),
        ("exporter.key", &key(9)),
        ("exporter.pub", &public_key_hex(&key(9))?),
    ] {
        fs::write(root.path().join(name), contents)?;
    }
    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_openwitness"));
        command.current_dir(root.path()).arg("incident-bundle");
        command
    };
    let export = || {
        cli()
            .args([
                "export",
                "--journal",
                "journal.jsonl",
                "--checkpoint",
                "checkpoint.json",
                "--checkpoint-sha256",
                &sha256_hex(source.checkpoint.as_bytes()),
                "--policy",
                "policy.json",
                "--export-private-key",
                "exporter.key",
                "--output",
                "bundle.json",
                "--require-observation",
            ])
            .output()
    };
    let result = export()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bundle = fs::read(root.path().join("bundle.json"))?;
    let pin = sha256_hex(&bundle);
    assert_eq!(String::from_utf8(result.stdout)?, format!("{pin}\n"));
    let verification = cli()
        .args([
            "verify",
            "--bundle",
            "bundle.json",
            "--bundle-sha256",
            &pin,
            "--export-public-key",
            "exporter.pub",
            "--require-observation",
        ])
        .output()?;
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let projection: Projection = serde_json::from_slice(&verification.stdout)?;
    assert_eq!(
        projection.observation_coverage,
        ObservationCoverage::SignedRecordPresent
    );
    assert!(!export()?.status.success());
    assert_eq!(fs::read(root.path().join("bundle.json"))?, bundle);
    Ok(())
}
