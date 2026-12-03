//! Recompute a single-scenario release decision from archived evidence.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, ensure};
use ow_admission::{CheckStatus, Decision, DecisionStatus, Envelope, Reason, Subject};
use ow_core::interface::sha256_hex;
use serde::Serialize;

use crate::{parse_json, release::ReleasePolicy, validate_sha256};

const SCHEMA: &str = "openwitness.release-policy-replay/v1";

pub struct Inputs<'a> {
    pub subject: Subject,
    pub attestation_text: &'a str,
    pub attestation_sha256: &'a str,
    pub historical_policy_sha256: &'a str,
    pub evaluated_at: u64,
    pub recorded_decision: Option<&'a Decision>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub evaluated_at: u64,
    pub attestation_sha256: String,
    pub historical: Evaluation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_decision_matched: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub what_if: Option<WhatIf>,
}

#[derive(Debug, Serialize)]
pub struct Evaluation {
    pub policy_sha256: String,
    pub decision: Decision,
}

#[derive(Debug, Serialize)]
pub struct WhatIf {
    #[serde(flatten)]
    pub evaluation: Evaluation,
    pub differences: Differences,
}

#[derive(Debug, Serialize)]
pub struct Differences {
    pub historical_status: DecisionStatus,
    pub what_if_status: DecisionStatus,
    pub reasons_added: Vec<Reason>,
    pub reasons_removed: Vec<Reason>,
    pub checks_changed: Vec<CheckChange>,
}

#[derive(Debug, Serialize)]
pub struct CheckChange {
    pub id: String,
    pub historical: Option<CheckStatus>,
    pub what_if: Option<CheckStatus>,
}

/// Hash of the exact effect contract, trust policy, and execution requirements.
pub fn fingerprint(policy: &ReleasePolicy) -> &str {
    policy.revision_sha256()
}

/// Independently evaluate both policies at the caller's historical time.
/// A report records the recomputation for the supplied envelope and subject.
pub fn evaluate(
    historical: &ReleasePolicy,
    candidate: Option<&ReleasePolicy>,
    inputs: Inputs<'_>,
) -> Result<Report> {
    validate_sha256(inputs.historical_policy_sha256)
        .context("invalid historical policy SHA-256")?;
    ensure!(
        fingerprint(historical) == inputs.historical_policy_sha256,
        "historical policy does not match the expected fingerprint"
    );
    ensure!(
        inputs.evaluated_at > 0,
        "invalid historical evaluation time"
    );
    Subject::validate_name(&inputs.subject.name)?;
    validate_sha256(&inputs.subject.sha256).context("invalid archived artifact SHA-256")?;
    validate_sha256(inputs.attestation_sha256).context("invalid archived attestation SHA-256")?;
    let attestation_sha256 = sha256_hex(inputs.attestation_text.as_bytes());
    ensure!(
        attestation_sha256 == inputs.attestation_sha256,
        "archived attestation does not match the expected fingerprint"
    );
    let envelope: Envelope =
        parse_json(inputs.attestation_text).context("invalid archived attestation")?;
    let decision =
        historical.decide(inputs.subject.clone(), Some(&envelope), inputs.evaluated_at)?;
    if let Some(recorded) = inputs.recorded_decision {
        ensure!(
            recorded == &decision,
            "recorded decision does not match the historical recomputation"
        );
    }
    let what_if = candidate
        .map(|policy| -> Result<_> {
            let candidate_decision =
                policy.decide(inputs.subject, Some(&envelope), inputs.evaluated_at)?;
            Ok(WhatIf {
                differences: differences(&decision, &candidate_decision),
                evaluation: Evaluation {
                    policy_sha256: fingerprint(policy).to_owned(),
                    decision: candidate_decision,
                },
            })
        })
        .transpose()?;
    Ok(Report {
        schema: SCHEMA,
        evaluated_at: inputs.evaluated_at,
        attestation_sha256,
        historical: Evaluation {
            policy_sha256: inputs.historical_policy_sha256.to_owned(),
            decision,
        },
        recorded_decision_matched: inputs.recorded_decision.map(|_| true),
        what_if,
    })
}

fn differences(historical: &Decision, what_if: &Decision) -> Differences {
    let mut statuses = BTreeMap::new();
    for check in &historical.checks {
        statuses.entry(check.id.as_str()).or_insert([None; 2])[0] = Some(check.status);
    }
    for check in &what_if.checks {
        statuses.entry(check.id.as_str()).or_insert([None; 2])[1] = Some(check.status);
    }
    let checks_changed = statuses
        .into_iter()
        .filter(|(_, [before, after])| before != after)
        .map(|(id, [historical, what_if])| CheckChange {
            id: id.to_owned(),
            historical,
            what_if,
        })
        .collect();
    let historical_reasons: HashSet<_> = historical.reasons.iter().collect();
    let candidate_reasons: HashSet<_> = what_if.reasons.iter().collect();
    Differences {
        historical_status: historical.status,
        what_if_status: what_if.status,
        reasons_added: what_if
            .reasons
            .iter()
            .filter(|reason| !historical_reasons.contains(reason))
            .cloned()
            .collect(),
        reasons_removed: historical
            .reasons
            .iter()
            .filter(|reason| !candidate_reasons.contains(reason))
            .cloned()
            .collect(),
        checks_changed,
    }
}

#[cfg(test)]
mod tests {
    use ow_admission::{ReasonCode, issue, public_key_hex};
    use serde_json::json;

    use super::*;

    const ISSUED_AT: u64 = 100;
    const EVALUATED_AT: u64 = 110;
    const EXPIRES_AT: u64 = 120;
    const CONTRACT: &str = r#"{
        "schema":"openwitness.effect-contract/v1",
        "steps":[{"id":"draft","tool":"write_draft","arguments":{"private":true}}],
        "checks":[{"id":"draft.private","step":"draft","observer":"fixture-reader",
            "resource":"draft-1","pointer":"/private","op":"equal","expected":true}]
    }"#;

    struct Fixture {
        subject: Subject,
        historical: ReleasePolicy,
        candidate: ReleasePolicy,
        envelope: Envelope,
    }

    fn fixture() -> Result<Fixture> {
        let subject = Subject {
            name: "draft/fixture".to_owned(),
            sha256: "a".repeat(64),
        };
        let seed = "01".repeat(32);
        let policy = json!({
            "schema": "openwitness.trust-policy/v1", "trusted_issuers": {"fixture-ci": public_key_hex(&seed)?},
            "required_checks": ["draft.private", "openwitness.run"], "max_age_seconds": 3600,
        })
        .to_string();
        let scenario_sha256 = "b".repeat(64);
        let configuration_sha256 = "c".repeat(64);
        let requirements = |configuration| {
            json!({
                "schema": "openwitness.requirements/v1", "scenario_sha256": scenario_sha256,
                "configuration_sha256": configuration,
            })
            .to_string()
        };
        let historical =
            ReleasePolicy::from_contents(CONTRACT, &policy, &requirements(&configuration_sha256))?;
        let candidate =
            ReleasePolicy::from_contents(CONTRACT, &policy, &requirements(&"d".repeat(64)))?;
        let observations = json!({
            "schema": "openwitness.effect-observations/v1", "run_id": "fixture-run",
            "calls": [{"step":"draft", "call_id":"call-1", "tool":"write_draft",
                "arguments":{"private":true}, "status":"succeeded"}],
            "snapshots": [{"call_id":"call-1", "observer":"fixture-reader", "resource":"draft-1",
                "phase":"after", "state":{"status":"observed", "value":{"private":true}}}],
        })
        .to_string();
        let evidence = json!({
            "execution": {"schema":"openwitness.execution/v1", "run_id":"fixture-run", "completed_at": ISSUED_AT,
                "artifact_sha256": subject.sha256, "interface_sha256": "e".repeat(64),
                "scenario_sha256": scenario_sha256, "configuration_sha256": configuration_sha256,
                "observations_sha256": sha256_hex(observations.as_bytes())},
            "observations": observations,
        });
        let envelope = issue(
            "fixture-ci",
            &seed,
            subject.clone(),
            &sha256_hex(CONTRACT.as_bytes()),
            ISSUED_AT,
            EXPIRES_AT,
            evidence,
        )?;
        Ok(Fixture {
            subject,
            historical,
            candidate,
            envelope,
        })
    }

    #[test]
    fn replays_signed_evidence_and_explains_the_candidate_difference() -> Result<()> {
        let fixture = fixture()?;
        let attestation = format!("{}\n", serde_json::to_string(&fixture.envelope)?);
        let attestation_sha256 = sha256_hex(attestation.as_bytes());
        let recorded = fixture.historical.decide(
            fixture.subject.clone(),
            Some(&fixture.envelope),
            EVALUATED_AT,
        )?;
        let replay = || {
            evaluate(
                &fixture.historical,
                Some(&fixture.candidate),
                Inputs {
                    subject: fixture.subject.clone(),
                    attestation_text: &attestation,
                    attestation_sha256: &attestation_sha256,
                    historical_policy_sha256: fingerprint(&fixture.historical),
                    evaluated_at: EVALUATED_AT,
                    recorded_decision: Some(&recorded),
                },
            )
        };
        let report = replay()?;
        assert_eq!(
            report.attestation_sha256,
            sha256_hex(attestation.as_bytes())
        );
        assert_eq!(report.evaluated_at, EVALUATED_AT);
        assert_eq!(report.historical.decision.status, DecisionStatus::Allow);
        assert_eq!(report.recorded_decision_matched, Some(true));
        let what_if = report.what_if.as_ref().unwrap();
        assert_eq!(
            what_if.evaluation.policy_sha256,
            fingerprint(&fixture.candidate)
        );
        assert_eq!(what_if.evaluation.decision.status, DecisionStatus::Deny);
        assert_eq!(what_if.differences.historical_status, DecisionStatus::Allow);
        assert_eq!(what_if.differences.what_if_status, DecisionStatus::Deny);
        assert_eq!(
            what_if.differences.reasons_added,
            [Reason {
                code: ReasonCode::Drift,
                check_id: Some("openwitness.run".to_owned()),
            }]
        );
        assert!(what_if.differences.reasons_removed.is_empty());
        assert_eq!(
            serde_json::to_value(&what_if.differences.checks_changed)?,
            json!([{
                "id": "openwitness.run", "historical": "consistent", "what_if": "drift",
            }])
        );
        assert_eq!(
            serde_json::to_vec(&report)?,
            serde_json::to_vec(&replay()?)?
        );
        Ok(())
    }

    #[test]
    fn requires_a_matching_policy_pin_and_recorded_decision() -> Result<()> {
        let fixture = fixture()?;
        let attestation = serde_json::to_string(&fixture.envelope)?;
        let attestation_sha256 = sha256_hex(attestation.as_bytes());
        let inputs = || Inputs {
            subject: fixture.subject.clone(),
            attestation_text: &attestation,
            attestation_sha256: &attestation_sha256,
            historical_policy_sha256: fingerprint(&fixture.historical),
            evaluated_at: EVALUATED_AT,
            recorded_decision: None,
        };
        let wrong_policy = Inputs {
            historical_policy_sha256: fingerprint(&fixture.candidate),
            ..inputs()
        };
        assert!(
            evaluate(&fixture.historical, None, wrong_policy)
                .unwrap_err()
                .to_string()
                .contains("fingerprint")
        );
        let wrong_attestation = Inputs {
            attestation_text: &format!("{attestation}\n"),
            ..inputs()
        };
        assert!(
            evaluate(&fixture.historical, None, wrong_attestation)
                .unwrap_err()
                .to_string()
                .contains("archived attestation does not match")
        );
        let expired = evaluate(
            &fixture.historical,
            None,
            Inputs {
                evaluated_at: EXPIRES_AT + 1,
                ..inputs()
            },
        )?;
        assert_eq!(expired.historical.decision.status, DecisionStatus::Review);
        assert_eq!(
            expired.historical.decision.reasons[0].code,
            ReasonCode::ExpiredAttestation
        );
        let wrong_record = Inputs {
            recorded_decision: Some(&expired.historical.decision),
            ..inputs()
        };
        assert!(
            evaluate(&fixture.historical, None, wrong_record)
                .unwrap_err()
                .to_string()
                .contains("recorded decision")
        );

        let historical = serde_json::to_value(evaluate(&fixture.historical, None, inputs())?)?;
        assert!(historical.get("what_if").is_none());
        assert!(historical.get("recorded_decision_matched").is_none());
        Ok(())
    }

    #[test]
    fn keeps_unverified_evidence_out_of_allowed_replay_results() -> Result<()> {
        let fixture = fixture()?;
        let mut envelope = fixture.envelope;
        envelope.signatures[0].sig = "invalid-signature".to_owned();
        let tampered = serde_json::to_string(&envelope)?;
        let report = evaluate(
            &fixture.historical,
            Some(&fixture.candidate),
            Inputs {
                subject: fixture.subject,
                attestation_text: &tampered,
                attestation_sha256: &sha256_hex(tampered.as_bytes()),
                historical_policy_sha256: fingerprint(&fixture.historical),
                evaluated_at: EVALUATED_AT,
                recorded_decision: None,
            },
        )?;
        assert_eq!(report.historical.decision.status, DecisionStatus::Deny);
        assert_eq!(
            report.historical.decision.reasons[0].code,
            ReasonCode::InvalidSignature
        );
        let what_if = report.what_if.unwrap();
        assert_eq!(what_if.evaluation.decision.status, DecisionStatus::Deny);
        assert!(what_if.differences.reasons_added.is_empty());
        assert!(what_if.differences.reasons_removed.is_empty());
        assert!(what_if.differences.checks_changed.is_empty());
        Ok(())
    }
}
