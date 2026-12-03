//! Verify the bounded history of a single test resource.

use anyhow::{Context, Result, ensure};
use ow_admission::{Check, CheckStatus, Subject, VerifiedEvidence};
use ow_platform::{
    arguments_sha256,
    dispatch::{Intent, Receipt},
    parse_json, validate_sha256,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const CONTRACT_SCHEMA: &str = "openwitness.history-contract/v1";
const HISTORY_SCHEMA: &str = "openwitness.change-history/v1";
const RESOURCE: &str = "fixture";
const MAX_EVENTS: usize = 256;
const MAX_WINDOW_SECONDS: u64 = 3600;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Contract {
    schema: String,
    source_id: String,
    window_id: String,
    pub(crate) run_id: String,
    expected_label: String,
    max_window_seconds: u64,
}

impl Contract {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let contract: Self = parse_json(text)?;
        ensure!(
            contract.schema == CONTRACT_SCHEMA,
            "invalid history contract schema"
        );
        Subject::validate_name(&contract.source_id).context("invalid history source ID")?;
        Subject::validate_name(&contract.window_id).context("invalid history window ID")?;
        Subject::validate_name(&contract.run_id).context("invalid history run ID")?;
        validate_label(&contract.expected_label)?;
        ensure!(
            (1..=MAX_WINDOW_SECONDS).contains(&contract.max_window_seconds),
            "history window limit must be within 1..={MAX_WINDOW_SECONDS} seconds"
        );
        Ok(contract)
    }

    fn intent_digest(&self, intent: &Intent, artifact_sha256: &str) -> Result<String> {
        ensure!(
            intent.scope.run_id == self.run_id
                && intent.scope.artifact_sha256 == artifact_sha256
                && intent.scope.tool == "set_label"
                && intent.scope.arguments_sha256
                    == arguments_sha256(&json!({"id": RESOURCE, "label": self.expected_label}))?
                && intent
                    .scope
                    .business_operation
                    .as_ref()
                    .is_none_or(|operation| operation.source_id == self.source_id)
                && intent.attribution_stand.is_some(),
            "dispatch intent does not match history contract and artifact"
        );
        intent.digest()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Visibility {
    Private,
    Team,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    revision: u64,
    label: String,
    visibility: Visibility,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    revision: u64,
    label: String,
    visibility: Visibility,
    intent_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangeHistory {
    schema: String,
    source_id: String,
    window_id: String,
    run_id: String,
    artifact_sha256: String,
    resource: String,
    start: Snapshot,
    end: Snapshot,
    opened_at: u64,
    closed_at: u64,
    events: Vec<Event>,
    truncated: bool,
}

fn validate_label(label: &str) -> Result<()> {
    ensure!(
        !label.is_empty() && label.len() <= 200 && !label.contains('\0'),
        "history label must contain 1 to 200 non-NUL bytes"
    );
    Ok(())
}

impl ChangeHistory {
    pub(crate) fn validate(&self, contract: &Contract, artifact_sha256: &str) -> Result<()> {
        ensure!(
            self.schema == HISTORY_SCHEMA,
            "invalid change history schema"
        );
        ensure!(
            self.source_id == contract.source_id
                && self.window_id == contract.window_id
                && self.run_id == contract.run_id
                && self.artifact_sha256 == artifact_sha256
                && self.resource == RESOURCE,
            "history does not match the pinned source, window, execution, artifact and resource"
        );
        ensure!(self.events.len() <= MAX_EVENTS, "too many history events");
        validate_label(&self.start.label)?;
        validate_label(&self.end.label)?;
        for event in &self.events {
            validate_label(&event.label)?;
            if let Some(digest) = &event.intent_sha256 {
                validate_sha256(digest)?;
            }
        }
        Ok(())
    }

    pub(crate) fn evaluate(
        &self,
        contract: &Contract,
        evidence: &VerifiedEvidence,
        receipt: &Receipt,
        now: u64,
        max_age_seconds: u64,
    ) -> Result<Vec<Check>> {
        self.validate(contract, &evidence.subject.sha256)?;
        let intent = &receipt.intent;
        let intent_digest = contract.intent_digest(intent, &evidence.subject.sha256)?;
        let bounded = self.start.revision <= self.end.revision
            && self.opened_at > 0
            && self.opened_at <= self.closed_at
            && self.closed_at <= evidence.issued_at;
        if !bounded {
            return Ok(checks([CheckStatus::Uncheckable; 3]));
        }

        let in_window = |event: &&Event| {
            event.revision > self.start.revision && event.revision <= self.end.revision
        };
        let mut next = self.start.revision;
        let mut sequential = true;
        let mut violation =
            self.start.visibility == Visibility::Team || self.end.visibility == Visibility::Team;
        let mut matches = 0;
        for event in self.events.iter().filter(in_window) {
            sequential &= next.checked_add(1) == Some(event.revision);
            next = event.revision;
            violation |= event.visibility == Visibility::Team;
            if event.revision == self.end.revision {
                ensure!(
                    event.label == self.end.label && event.visibility == self.end.visibility,
                    "history event disagrees with the closing snapshot"
                );
            }
            if event.intent_sha256.as_deref() == Some(intent_digest.as_str()) {
                ensure!(
                    event.label == contract.expected_label,
                    "history mutation disagrees with the dispatch intent"
                );
                matches += 1;
            }
        }
        ensure!(
            matches <= 1,
            "multiple effects for the same dispatch intent"
        );
        ensure!(
            self.start.revision != self.end.revision || self.start == self.end,
            "history snapshots disagree at the same revision"
        );
        let intent_in_window = (self.opened_at..=self.closed_at).contains(&intent.intent_at);
        let known_reply_in_window = receipt
            .recorded_at
            .is_none_or(|recorded_at| recorded_at <= self.closed_at);
        let complete = !self.truncated
            && sequential
            && next == self.end.revision
            && self.end.revision - self.start.revision == self.events.len() as u64
            && self.closed_at - self.opened_at <= contract.max_window_seconds
            && now.saturating_sub(self.closed_at) <= max_age_seconds
            && intent_in_window
            && known_reply_in_window;
        let attributed = matches == 1 && intent_in_window;
        let acl = if violation {
            CheckStatus::Drift
        } else {
            status(complete)
        };
        let effect = if attributed && self.end.label != contract.expected_label {
            CheckStatus::Drift
        } else {
            status(attributed)
        };
        Ok(checks([acl, status(complete), effect]))
    }
}

fn status(consistent: bool) -> CheckStatus {
    if consistent {
        CheckStatus::Consistent
    } else {
        CheckStatus::Uncheckable
    }
}

fn checks(statuses: [CheckStatus; 3]) -> Vec<Check> {
    ["history-acl", "history-coverage", "history-attribution"]
        .into_iter()
        .zip(statuses)
        .map(|(id, status)| Check {
            id: id.into(),
            status,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ow_platform::dispatch::{BusinessOperation, Outcome, Scope, StandTarget};

    fn example() -> Result<(ChangeHistory, Contract, VerifiedEvidence, Receipt)> {
        let hash = "a".repeat(64);
        let contract = Contract::parse(
            r#"{
                "schema":"openwitness.history-contract/v1",
                "source_id":"local",
                "window_id":"window",
                "run_id":"run",
                "expected_label":"approved",
                "max_window_seconds":30
            }"#,
        )?;
        let intent = Intent {
            schema: "openwitness.dispatch-intent/v1".to_owned(),
            scope: Scope {
                principal: "principal".to_owned(),
                run_id: contract.run_id.clone(),
                artifact_sha256: hash.clone(),
                scenario_sha256: hash.clone(),
                configuration_sha256: hash.clone(),
                interface_sha256: hash.clone(),
                call_id: "1".to_owned(),
                tool: "set_label".to_owned(),
                arguments_sha256: arguments_sha256(&json!({"id":RESOURCE,"label":"approved"}))?,
                policy_sha256: hash.clone(),
                business_operation: None,
            },
            issuer: "authorizer".to_owned(),
            permit_sha256: hash.clone(),
            intent_at: 20,
            attribution_stand: Some(StandTarget {
                address: "127.0.0.1:12345".parse()?,
                epoch: hash.clone(),
            }),
        };
        let history = ChangeHistory {
            schema: HISTORY_SCHEMA.to_owned(),
            source_id: contract.source_id.clone(),
            window_id: contract.window_id.clone(),
            run_id: contract.run_id.clone(),
            artifact_sha256: hash.clone(),
            resource: RESOURCE.to_owned(),
            start: Snapshot {
                revision: 3,
                label: "initial".to_owned(),
                visibility: Visibility::Private,
            },
            end: Snapshot {
                revision: 4,
                label: "approved".to_owned(),
                visibility: Visibility::Private,
            },
            opened_at: 15,
            closed_at: 25,
            events: vec![Event {
                revision: 4,
                label: "approved".to_owned(),
                visibility: Visibility::Private,
                intent_sha256: Some(intent.digest()?),
            }],
            truncated: false,
        };
        let evidence = VerifiedEvidence {
            issuer: "observer".to_owned(),
            subject: Subject {
                name: "fixture".to_owned(),
                sha256: hash.clone(),
            },
            contract_sha256: hash,
            issued_at: 25,
            expires_at: 120,
            evidence: serde_json::Value::Null,
        };
        let receipt = Receipt {
            schema: "openwitness.dispatch-receipt/v1",
            intent,
            outcome: Outcome::Succeeded,
            recorded_at: Some(24),
        };
        Ok((history, contract, evidence, receipt))
    }

    #[test]
    fn allow_requires_a_complete_fresh_history_with_the_exact_dispatch_effect() -> Result<()> {
        let (mut history, contract, evidence, receipt) = example()?;
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 25, 30)?,
            checks([CheckStatus::Consistent; 3])
        );
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 56, 30)?,
            checks([
                CheckStatus::Uncheckable,
                CheckStatus::Uncheckable,
                CheckStatus::Consistent
            ])
        );
        history.events[0].intent_sha256 = None;
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 25, 30)?,
            checks([
                CheckStatus::Consistent,
                CheckStatus::Consistent,
                CheckStatus::Uncheckable
            ])
        );
        Ok(())
    }

    #[test]
    fn trusted_in_window_drift_survives_a_gap_and_restored_visibility() -> Result<()> {
        let (mut history, contract, evidence, receipt) = example()?;
        history.end.revision = 8;
        history.truncated = true;
        let mut event = history.events[0].clone();
        event.revision = 7;
        event.visibility = Visibility::Team;
        event.intent_sha256 = None;
        history.events.push(event);
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 25, 30)?,
            checks([
                CheckStatus::Drift,
                CheckStatus::Uncheckable,
                CheckStatus::Consistent
            ])
        );
        history.events[1].revision = 9;
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 25, 30)?,
            checks([
                CheckStatus::Uncheckable,
                CheckStatus::Uncheckable,
                CheckStatus::Consistent
            ])
        );
        Ok(())
    }

    #[test]
    fn binds_run_source_window_and_snapshot_and_rejects_repeated_mutations() -> Result<()> {
        let (history, contract, evidence, receipt) = example()?;
        for field in [
            |h: &mut ChangeHistory| h.run_id = "other".to_owned(),
            |h: &mut ChangeHistory| h.source_id = "other".to_owned(),
            |h: &mut ChangeHistory| h.window_id = "other".to_owned(),
            |h: &mut ChangeHistory| h.end.label = "other".to_owned(),
            |h: &mut ChangeHistory| h.events.push(h.events[0].clone()),
        ] {
            let mut other = history.clone();
            field(&mut other);
            assert!(
                other
                    .evaluate(&contract, &evidence, &receipt, 25, 30)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn a_window_closed_before_a_known_reply_needs_review() -> Result<()> {
        let (history, contract, evidence, mut receipt) = example()?;
        receipt.recorded_at = Some(26);
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 26, 30)?,
            checks([
                CheckStatus::Uncheckable,
                CheckStatus::Uncheckable,
                CheckStatus::Consistent,
            ])
        );
        receipt.recorded_at = None;
        receipt.outcome = Outcome::Unknown;
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 26, 30)?,
            checks([CheckStatus::Consistent; 3])
        );
        Ok(())
    }

    #[test]
    fn business_intent_pins_the_history_source_independently_of_the_signer() -> Result<()> {
        let (mut history, mut contract, evidence, mut receipt) = example()?;
        contract.source_id = "1".repeat(64);
        history.source_id = contract.source_id.clone();
        receipt.intent.scope.business_operation = Some(BusinessOperation {
            tenant: "tenant".to_owned(),
            id: "operation".to_owned(),
            source_id: "2".repeat(64),
        });
        history.events[0].intent_sha256 = Some(receipt.intent.digest()?);
        assert!(
            history
                .evaluate(&contract, &evidence, &receipt, 25, 30)
                .is_err()
        );
        receipt
            .intent
            .scope
            .business_operation
            .as_mut()
            .unwrap()
            .source_id = contract.source_id.clone();
        history.events[0].intent_sha256 = Some(receipt.intent.digest()?);
        assert_eq!(
            history.evaluate(&contract, &evidence, &receipt, 25, 30)?,
            checks([CheckStatus::Consistent; 3])
        );
        Ok(())
    }
}
