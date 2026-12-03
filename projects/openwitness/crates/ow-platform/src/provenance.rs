//! Verify role-scoped, checkpointed action records supplied by an operator.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use ow_admission::{
    Envelope, EnvelopeSignature, PROVENANCE_CHECKPOINT_PAYLOAD_TYPE, PROVENANCE_EVENT_PAYLOAD_TYPE,
    Subject, public_key_hex, record_payload, record_verifying_key_hex, sign_record, verify_record,
};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};

use crate::{parse_json, validate_sha256};

pub const EVENT_SCHEMA: &str = "openwitness.provenance-event/v1";
pub const POLICY_SCHEMA: &str = "openwitness.provenance-policy/v1";
const CHECKPOINT_SCHEMA: &str = "openwitness.provenance-checkpoint/v1";
const REPORT_SCHEMA: &str = "openwitness.provenance-report/v1";
const MAX_ISSUERS: usize = 256;
const MAX_ENTRIES: usize = 4_096;
const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENVELOPE_BYTES: usize = 24 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Gateway,
    Authorizer,
    Executor,
    Observer,
    Checkpoint,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub role: Role,
    pub public_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub issuers: BTreeMap<String, Issuer>,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        self.fingerprint().map(|_| ())
    }

    pub(crate) fn fingerprint(&self) -> Result<String> {
        ensure!(
            self.schema == POLICY_SCHEMA,
            "invalid provenance policy schema"
        );
        ensure!(
            !self.issuers.is_empty() && self.issuers.len() <= MAX_ISSUERS,
            "invalid number of provenance issuers"
        );
        let mut keys = BTreeSet::new();
        let mut normalized = BTreeMap::new();
        let mut checkpoint = false;
        for (name, issuer) in &self.issuers {
            Subject::validate_name(name).context("invalid provenance issuer name")?;
            let key = record_verifying_key_hex(&issuer.public_key)
                .context("invalid provenance issuer public key")?;
            ensure!(
                keys.insert(key.clone()),
                "provenance issuers must use distinct keys"
            );
            checkpoint |= issuer.role == Role::Checkpoint;
            normalized.insert(name, (issuer.role, key));
        }
        ensure!(checkpoint, "provenance policy requires a checkpoint issuer");
        Ok(sha256_hex(&serde_json::to_vec(&(
            POLICY_SCHEMA,
            normalized,
        ))?))
    }

    pub(crate) fn key(&self, issuer: &str, role: Role) -> Result<&str> {
        let trusted = self
            .issuers
            .get(issuer)
            .context("untrusted provenance issuer")?;
        ensure!(
            trusted.role == role,
            "provenance issuer has an incompatible role"
        );
        Ok(&trusted.public_key)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema: String,
    pub issuer: String,
    pub run_id: String,
    pub artifact_sha256: String,
    pub sequence: u64,
    #[serde(deserialize_with = "nullable_digest")]
    pub previous_sha256: Option<String>,
    pub event: EventKind,
}

fn nullable_digest<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Denied,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventKind {
    SessionStarted {
        initiator: String,
    },
    Approval {
        call_id: String,
        tool: String,
        arguments_sha256: String,
        approver: String,
        decision: ApprovalDecision,
    },
    ToolCall {
        call_id: String,
        tool: String,
        arguments_sha256: String,
    },
    Observation {
        observations_sha256: String,
    },
}

impl EventKind {
    fn role(&self) -> Role {
        match self {
            Self::SessionStarted { .. } => Role::Gateway,
            Self::Approval { .. } => Role::Authorizer,
            Self::ToolCall { .. } => Role::Executor,
            Self::Observation { .. } => Role::Observer,
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::SessionStarted { initiator } => {
                Subject::validate_name(initiator).context("invalid session initiator")
            }
            Self::Approval {
                call_id,
                tool,
                arguments_sha256,
                approver,
                ..
            } => {
                Subject::validate_name(approver).context("invalid approval principal")?;
                validate_call(call_id, tool, arguments_sha256)
            }
            Self::ToolCall {
                call_id,
                tool,
                arguments_sha256,
            } => validate_call(call_id, tool, arguments_sha256),
            Self::Observation {
                observations_sha256,
            } => validate_sha256(observations_sha256).context("invalid observations digest"),
        }
    }
}

fn validate_call(call_id: &str, tool: &str, arguments_sha256: &str) -> Result<()> {
    Subject::validate_name(call_id).context("invalid call ID")?;
    Subject::validate_name(tool).context("invalid tool name")?;
    validate_sha256(arguments_sha256).context("invalid call arguments digest")
}

impl Event {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EVENT_SCHEMA,
            "invalid provenance event schema"
        );
        Subject::validate_name(&self.issuer).context("invalid event issuer")?;
        Subject::validate_name(&self.run_id).context("invalid provenance run ID")?;
        validate_sha256(&self.artifact_sha256).context("invalid provenance artifact digest")?;
        ensure!(
            (1..=MAX_ENTRIES as u64).contains(&self.sequence),
            "invalid provenance sequence"
        );
        if let Some(previous) = &self.previous_sha256 {
            validate_sha256(previous).context("invalid previous event digest")?;
        }
        ensure!(
            self.previous_sha256.is_none() == (self.sequence == 1),
            "only the first provenance event can omit its predecessor digest"
        );
        ensure!(
            (self.sequence == 1) == matches!(self.event, EventKind::SessionStarted { .. }),
            "only the first provenance event may start the session"
        );
        self.event.validate()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    schema: String,
    issuer: String,
    run_id: String,
    artifact_sha256: String,
    entry_count: u64,
    head_sha256: String,
    policy_sha256: String,
}

impl Checkpoint {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == CHECKPOINT_SCHEMA,
            "invalid provenance checkpoint schema"
        );
        Subject::validate_name(&self.issuer).context("invalid checkpoint issuer")?;
        Subject::validate_name(&self.run_id).context("invalid checkpoint run ID")?;
        validate_sha256(&self.artifact_sha256).context("invalid checkpoint artifact digest")?;
        validate_sha256(&self.head_sha256).context("invalid checkpoint head digest")?;
        validate_sha256(&self.policy_sha256).context("invalid checkpoint policy digest")?;
        ensure!(
            (1..=MAX_ENTRIES as u64).contains(&self.entry_count),
            "invalid checkpoint entry count"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordEnvelope {
    payload_type: String,
    payload: String,
    signatures: [RecordSignature; 1],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSignature {
    keyid: String,
    sig: String,
}

pub(crate) fn read_record<T: DeserializeOwned>(
    text: &str,
    payload_type: &str,
) -> Result<(Envelope, T)> {
    ensure!(
        text.len() <= MAX_ENVELOPE_BYTES,
        "provenance envelope exceeds byte limit"
    );
    let RecordEnvelope {
        payload_type: declared_type,
        payload,
        signatures: [signature],
    } = parse_json(text).context("invalid provenance envelope")?;
    let envelope = Envelope {
        payload_type: declared_type,
        payload,
        signatures: vec![EnvelopeSignature {
            keyid: signature.keyid,
            sig: signature.sig,
        }],
    };
    let bytes = record_payload(&envelope, payload_type)?;
    let body = parse_json(std::str::from_utf8(&bytes)?)?;
    Ok((envelope, body))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Approved,
    Denied,
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize)]
pub struct CallProvenance {
    pub call_id: String,
    pub tool: String,
    pub arguments_sha256: String,
    pub approval: ApprovalStatus,
    pub approver: Option<String>,
    pub approval_issuer: Option<String>,
    pub executor_issuer: String,
}

/// A verified authorizer decision with no matching execution event in the journal.
#[derive(Clone, Debug, Serialize)]
pub struct UnmatchedApproval {
    pub call_id: String,
    pub tool: String,
    pub arguments_sha256: String,
    pub decision: ApprovalDecision,
    pub approver: String,
    pub approval_issuer: String,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct VerifiedJournal {
    pub(crate) schema: &'static str,
    pub(crate) run_id: String,
    pub(crate) artifact_sha256: String,
    pub(crate) initiator: String,
    pub(crate) gateway_issuer: String,
    pub(crate) observations_sha256: Option<String>,
    pub(crate) observer_issuer: Option<String>,
    pub(crate) calls: Vec<CallProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unmatched_approvals: Vec<UnmatchedApproval>,
    pub(crate) checkpoint_sha256: String,
    pub(crate) checkpoint_issuer: String,
    pub(crate) entry_count: u64,
    pub(crate) head_sha256: String,
    pub(crate) policy_sha256: String,
}

impl VerifiedJournal {
    /// Return the artifact digest authenticated by the journal and its checkpoint.
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    /// Return authorizer decisions without a matching execution event, ordered by call ID.
    pub fn unmatched_approvals(&self) -> &[UnmatchedApproval] {
        &self.unmatched_approvals
    }
}

struct Ledger {
    run_id: String,
    artifact_sha256: String,
    initiator: String,
    gateway_issuer: String,
    observations_sha256: Option<String>,
    observer_issuer: Option<String>,
    calls: Vec<CallProvenance>,
    call_ids: BTreeSet<String>,
    approvals: BTreeMap<String, Approval>,
    entry_count: u64,
    head_sha256: String,
}

struct Approval {
    tool: String,
    arguments_sha256: String,
    approver: String,
    issuer: String,
    decision: ApprovalDecision,
}

impl Ledger {
    fn apply(&mut self, issuer: String, kind: EventKind) -> Result<()> {
        ensure!(
            self.observations_sha256.is_none(),
            "provenance observations must end the journal"
        );
        match kind {
            EventKind::SessionStarted { .. } => anyhow::bail!("duplicate session start"),
            EventKind::Approval {
                call_id,
                tool,
                arguments_sha256,
                approver,
                decision,
            } => {
                ensure!(
                    !self.call_ids.contains(&call_id),
                    "approval arrived after tool execution"
                );
                let previous = self.approvals.insert(
                    call_id,
                    Approval {
                        tool,
                        arguments_sha256,
                        approver,
                        issuer,
                        decision,
                    },
                );
                ensure!(previous.is_none(), "duplicate provenance approval");
            }
            EventKind::ToolCall {
                call_id,
                tool,
                arguments_sha256,
            } => {
                ensure!(
                    self.call_ids.insert(call_id.clone()),
                    "duplicate provenance tool call"
                );
                let (approval, approver, approval_issuer) = match self.approvals.remove(&call_id) {
                    Some(record) => {
                        ensure!(
                            record.tool == tool && record.arguments_sha256 == arguments_sha256,
                            "approval belongs to different tool or arguments"
                        );
                        let status = match record.decision {
                            ApprovalDecision::Approved => ApprovalStatus::Approved,
                            ApprovalDecision::Denied => ApprovalStatus::Denied,
                        };
                        (status, Some(record.approver), Some(record.issuer))
                    }
                    None => (ApprovalStatus::Unconfirmed, None, None),
                };
                self.calls.push(CallProvenance {
                    call_id,
                    tool,
                    arguments_sha256,
                    approval,
                    approver,
                    approval_issuer,
                    executor_issuer: issuer,
                });
            }
            EventKind::Observation {
                observations_sha256,
            } => {
                self.observations_sha256 = Some(observations_sha256);
                self.observer_issuer = Some(issuer);
            }
        }
        Ok(())
    }
}

fn checked_event(line: &str, policy: &Policy, expected_sequence: u64) -> Result<Event> {
    let (envelope, event): (_, Event) = read_record(line, PROVENANCE_EVENT_PAYLOAD_TYPE)?;
    event.validate()?;
    ensure!(
        event.sequence == expected_sequence,
        "provenance sequence is out of order"
    );
    let key = policy.key(&event.issuer, event.event.role())?;
    verify_record(&envelope, PROVENANCE_EVENT_PAYLOAD_TYPE, &event.issuer, key)?;
    Ok(event)
}

fn checked_ledger(journal: &str, policy: &Policy) -> Result<Ledger> {
    ensure!(
        journal.len() <= MAX_JOURNAL_BYTES,
        "provenance journal exceeds byte limit"
    );
    let mut lines = journal.lines();
    let first = lines.next().context("empty provenance journal")?;
    let event = checked_event(first, policy, 1).context("provenance journal line 1")?;
    let EventKind::SessionStarted { initiator } = event.event else {
        anyhow::bail!("provenance journal must start with a session event");
    };
    let mut ledger = Ledger {
        run_id: event.run_id,
        artifact_sha256: event.artifact_sha256,
        initiator,
        gateway_issuer: event.issuer,
        observations_sha256: None,
        observer_issuer: None,
        calls: Vec::new(),
        call_ids: BTreeSet::new(),
        approvals: BTreeMap::new(),
        entry_count: 1,
        head_sha256: sha256_hex(first.as_bytes()),
    };
    for (index, line) in lines.enumerate() {
        let sequence = (index + 2) as u64;
        ensure!(
            sequence <= MAX_ENTRIES as u64,
            "provenance journal exceeds event limit"
        );
        let event = checked_event(line, policy, sequence)
            .with_context(|| format!("provenance journal line {sequence}"))?;
        ensure!(
            event.run_id == ledger.run_id && event.artifact_sha256 == ledger.artifact_sha256,
            "provenance event belongs to a different run or artifact"
        );
        ensure!(
            event.previous_sha256.as_ref() == Some(&ledger.head_sha256),
            "provenance event has a different predecessor digest"
        );
        ledger.apply(event.issuer, event.event)?;
        ledger.entry_count = sequence;
        ledger.head_sha256 = sha256_hex(line.as_bytes());
    }
    Ok(ledger)
}

/// Produce one role-signed event. Verification authenticates the signer against the relying party's policy.
pub fn sign_event(event: &Event, private_key_hex: &str) -> Result<Envelope> {
    event.validate()?;
    sign_record(
        PROVENANCE_EVENT_PAYLOAD_TYPE,
        &serde_json::to_vec(event)?,
        &event.issuer,
        private_key_hex,
    )
}

/// Replay and authenticate the journal, then sign its exact head with the configured checkpoint key.
pub fn seal(
    journal: &str,
    policy: &Policy,
    issuer: &str,
    private_key_hex: &str,
) -> Result<Envelope> {
    let policy_sha256 = policy.fingerprint()?;
    let key = policy.key(issuer, Role::Checkpoint)?;
    ensure!(
        public_key_hex(private_key_hex)? == record_verifying_key_hex(key)?,
        "private key does not match the checkpoint issuer"
    );
    let ledger = checked_ledger(journal, policy)?;
    let checkpoint = Checkpoint {
        schema: CHECKPOINT_SCHEMA.to_owned(),
        issuer: issuer.to_owned(),
        run_id: ledger.run_id,
        artifact_sha256: ledger.artifact_sha256,
        entry_count: ledger.entry_count,
        head_sha256: ledger.head_sha256,
        policy_sha256,
    };
    sign_record(
        PROVENANCE_CHECKPOINT_PAYLOAD_TYPE,
        &serde_json::to_vec(&checkpoint)?,
        issuer,
        private_key_hex,
    )
}

/// Verify the journal against the SHA-256 of exact checkpoint file bytes obtained independently.
/// JSONL predecessor hashes cover the exact line content with its LF or CRLF terminator omitted.
pub fn verify(
    journal: &str,
    checkpoint_text: &str,
    expected_checkpoint_sha256: &str,
    policy: &Policy,
) -> Result<VerifiedJournal> {
    validate_sha256(expected_checkpoint_sha256).context("invalid expected checkpoint digest")?;
    ensure!(
        checkpoint_text.len() <= MAX_ENVELOPE_BYTES,
        "provenance checkpoint exceeds byte limit"
    );
    ensure!(
        sha256_hex(checkpoint_text.as_bytes()) == expected_checkpoint_sha256,
        "provenance checkpoint does not match the expected digest"
    );
    let policy_sha256 = policy.fingerprint()?;
    let (envelope, checkpoint): (_, Checkpoint) =
        read_record(checkpoint_text, PROVENANCE_CHECKPOINT_PAYLOAD_TYPE)?;
    checkpoint.validate()?;
    let key = policy.key(&checkpoint.issuer, Role::Checkpoint)?;
    verify_record(
        &envelope,
        PROVENANCE_CHECKPOINT_PAYLOAD_TYPE,
        &checkpoint.issuer,
        key,
    )?;
    ensure!(
        checkpoint.policy_sha256 == policy_sha256,
        "provenance checkpoint belongs to a different trust policy"
    );
    let ledger = checked_ledger(journal, policy)?;
    ensure!(
        ledger.run_id == checkpoint.run_id && ledger.artifact_sha256 == checkpoint.artifact_sha256,
        "provenance checkpoint belongs to a different run or artifact"
    );
    ensure!(
        ledger.entry_count == checkpoint.entry_count
            && ledger.head_sha256 == checkpoint.head_sha256,
        "provenance journal does not match the checkpoint head and entry count"
    );
    Ok(VerifiedJournal {
        schema: REPORT_SCHEMA,
        run_id: ledger.run_id,
        artifact_sha256: ledger.artifact_sha256,
        initiator: ledger.initiator,
        gateway_issuer: ledger.gateway_issuer,
        observations_sha256: ledger.observations_sha256,
        observer_issuer: ledger.observer_issuer,
        calls: ledger.calls,
        unmatched_approvals: ledger
            .approvals
            .into_iter()
            .map(|(call_id, approval)| UnmatchedApproval {
                call_id,
                tool: approval.tool,
                arguments_sha256: approval.arguments_sha256,
                decision: approval.decision,
                approver: approval.approver,
                approval_issuer: approval.issuer,
            })
            .collect(),
        checkpoint_issuer: checkpoint.issuer,
        checkpoint_sha256: expected_checkpoint_sha256.to_owned(),
        entry_count: checkpoint.entry_count,
        head_sha256: checkpoint.head_sha256,
        policy_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUERS: [(&str, Role); 5] = [
        ("gateway", Role::Gateway),
        ("authorizer", Role::Authorizer),
        ("executor", Role::Executor),
        ("observer", Role::Observer),
        ("checkpoint", Role::Checkpoint),
    ];

    fn seed(issuer: &str) -> String {
        let index = ISSUERS
            .iter()
            .position(|(name, _)| *name == issuer)
            .unwrap();
        format!("{:02x}", index + 1).repeat(32)
    }

    fn policy() -> Result<Policy> {
        let issuers = ISSUERS
            .into_iter()
            .map(|(name, role)| {
                Ok((
                    name.to_owned(),
                    Issuer {
                        role,
                        public_key: public_key_hex(&seed(name))?,
                    },
                ))
            })
            .collect::<Result<_>>()?;
        Ok(Policy {
            schema: POLICY_SCHEMA.to_owned(),
            issuers,
        })
    }

    fn draft(lines: &[String], issuer: &str, event: EventKind) -> Event {
        Event {
            schema: EVENT_SCHEMA.to_owned(),
            issuer: issuer.to_owned(),
            run_id: "run-1".to_owned(),
            artifact_sha256: "a".repeat(64),
            sequence: lines.len() as u64 + 1,
            previous_sha256: lines.last().map(|line| sha256_hex(line.as_bytes())),
            event,
        }
    }

    fn append(lines: &mut Vec<String>, issuer: &str, kind: EventKind) -> Result<()> {
        let event = draft(lines, issuer, kind);
        lines.push(serde_json::to_string(&sign_event(&event, &seed(issuer))?)?);
        Ok(())
    }

    fn new_log() -> Result<Vec<String>> {
        let mut lines = Vec::new();
        append(
            &mut lines,
            "gateway",
            EventKind::SessionStarted {
                initiator: "alice".to_owned(),
            },
        )?;
        Ok(lines)
    }

    fn approval(call_id: &str, decision: ApprovalDecision) -> EventKind {
        EventKind::Approval {
            call_id: call_id.to_owned(),
            tool: "write_draft".to_owned(),
            arguments_sha256: "b".repeat(64),
            approver: "bob".to_owned(),
            decision,
        }
    }

    fn call(call_id: &str, digest_digit: &str) -> EventKind {
        EventKind::ToolCall {
            call_id: call_id.to_owned(),
            tool: "write_draft".to_owned(),
            arguments_sha256: digest_digit.repeat(64),
        }
    }

    fn checkpoint(journal: &str, policy: &Policy) -> Result<(String, String)> {
        let text =
            serde_json::to_string(&seal(journal, policy, "checkpoint", &seed("checkpoint"))?)?;
        let text = format!("{text}\n");
        let digest = sha256_hex(text.as_bytes());
        Ok((text, digest))
    }

    #[test]
    fn authenticates_sources_and_distinguishes_approval_from_session_identity() -> Result<()> {
        let mut lines = new_log()?;
        append(
            &mut lines,
            "authorizer",
            approval("approved", ApprovalDecision::Approved),
        )?;
        append(&mut lines, "executor", call("approved", "b"))?;
        append(&mut lines, "executor", call("unconfirmed", "b"))?;
        append(
            &mut lines,
            "authorizer",
            approval("denied", ApprovalDecision::Denied),
        )?;
        append(&mut lines, "executor", call("denied", "b"))?;
        append(
            &mut lines,
            "observer",
            EventKind::Observation {
                observations_sha256: "c".repeat(64),
            },
        )?;
        let journal = lines.join("\n");
        let policy = policy()?;
        let (checkpoint, digest) = checkpoint(&journal, &policy)?;
        let report = verify(&journal, &checkpoint, &digest, &policy)?;
        assert_eq!(report.initiator, "alice");
        assert_eq!(report.observer_issuer.as_deref(), Some("observer"));
        assert_eq!(report.checkpoint_issuer, "checkpoint");
        let expected = [
            ("approved", ApprovalStatus::Approved, Some("bob")),
            ("unconfirmed", ApprovalStatus::Unconfirmed, None),
            ("denied", ApprovalStatus::Denied, Some("bob")),
        ];
        let actual: Vec<_> = report
            .calls
            .iter()
            .map(|call| {
                (
                    call.call_id.as_str(),
                    call.approval,
                    call.approver.as_deref(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(report.entry_count, 7);
        assert!(report.unmatched_approvals().is_empty());
        assert!(
            serde_json::to_value(&report)?
                .get("unmatched_approvals")
                .is_none()
        );
        assert!(verify(&lines.join("\r\n"), &checkpoint, &digest, &policy).is_ok());
        Ok(())
    }

    #[test]
    fn reports_signed_approvals_and_denials_without_execution_events() -> Result<()> {
        let mut lines = new_log()?;
        append(
            &mut lines,
            "authorizer",
            approval("z-approved", ApprovalDecision::Approved),
        )?;
        append(
            &mut lines,
            "authorizer",
            approval("a-denied", ApprovalDecision::Denied),
        )?;
        let journal = lines.join("\n");
        let policy = policy()?;
        let (checkpoint, digest) = checkpoint(&journal, &policy)?;
        let report = verify(&journal, &checkpoint, &digest, &policy)?;

        assert!(report.calls.is_empty());
        assert_eq!(report.unmatched_approvals().len(), 2);
        assert_eq!(
            serde_json::to_value(&report)?["unmatched_approvals"],
            serde_json::json!([
                {
                    "call_id": "a-denied",
                    "tool": "write_draft",
                    "arguments_sha256": "b".repeat(64),
                    "decision": "denied",
                    "approver": "bob",
                    "approval_issuer": "authorizer",
                },
                {
                    "call_id": "z-approved",
                    "tool": "write_draft",
                    "arguments_sha256": "b".repeat(64),
                    "decision": "approved",
                    "approver": "bob",
                    "approval_issuer": "authorizer",
                },
            ])
        );
        Ok(())
    }

    #[test]
    fn verifies_the_pinned_checkpoint_to_detect_missing_or_reordered_events() -> Result<()> {
        let mut lines = new_log()?;
        append(&mut lines, "executor", call("one", "b"))?;
        append(&mut lines, "executor", call("two", "b"))?;
        let journal = lines.join("\n");
        let policy = policy()?;
        let (checkpoint_text, pin) = checkpoint(&journal, &policy)?;
        let prefix = lines[..2].join("\n");
        let (old_checkpoint, _) = checkpoint(&prefix, &policy)?;
        assert!(verify(&prefix, &old_checkpoint, &pin, &policy).is_err());
        assert!(verify(&prefix, &checkpoint_text, &pin, &policy).is_err());
        assert!(
            verify(
                &format!("{}\n{}", lines[0], lines[2]),
                &checkpoint_text,
                &pin,
                &policy
            )
            .is_err()
        );
        assert!(
            verify(
                &format!("{}\n{}\n{}", lines[0], lines[2], lines[1]),
                &checkpoint_text,
                &pin,
                &policy
            )
            .is_err()
        );
        assert!(verify(&format!(" {journal}"), &checkpoint_text, &pin, &policy).is_err());
        assert!(verify(&format!("{journal}\n\n"), &checkpoint_text, &pin, &policy).is_err());
        Ok(())
    }

    #[test]
    fn binds_the_checkpoint_to_the_normalized_trust_policy() -> Result<()> {
        let lines = new_log()?;
        let journal = lines.join("\n");
        let mut trust = policy()?;
        let (checkpoint, pin) = checkpoint(&journal, &trust)?;
        let initial = trust.fingerprint()?;
        trust
            .issuers
            .get_mut("gateway")
            .unwrap()
            .public_key
            .make_ascii_uppercase();
        assert_eq!(
            verify(&journal, &checkpoint, &pin, &trust)?.policy_sha256,
            initial
        );
        trust.issuers.insert(
            "another-authorizer".to_owned(),
            Issuer {
                role: Role::Authorizer,
                public_key: public_key_hex(&"06".repeat(32))?,
            },
        );
        trust.validate()?;
        assert!(
            verify(&journal, &checkpoint, &pin, &trust)
                .unwrap_err()
                .to_string()
                .contains("different trust policy")
        );
        Ok(())
    }

    #[test]
    fn rejects_wrong_roles_wrong_signatures_and_reused_keys() -> Result<()> {
        let mut lines = new_log()?;
        let mut trust = policy()?;
        let wrong_role = draft(&lines, "gateway", call("one", "b"));
        lines.push(serde_json::to_string(&sign_event(
            &wrong_role,
            &seed("gateway"),
        )?)?);
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        lines.pop();
        let wrong_signer = draft(&lines, "executor", call("one", "b"));
        lines.push(serde_json::to_string(&sign_event(
            &wrong_signer,
            &seed("gateway"),
        )?)?);
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        lines.pop();
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("gateway")).is_err());
        trust.issuers.get_mut("checkpoint").unwrap().public_key =
            trust.issuers["gateway"].public_key.to_uppercase();
        assert!(trust.validate().is_err());
        Ok(())
    }

    #[test]
    fn rejects_inconsistent_approval_and_observation_order() -> Result<()> {
        let trust = policy()?;
        let mut lines = new_log()?;
        append(
            &mut lines,
            "authorizer",
            approval("one", ApprovalDecision::Approved),
        )?;
        append(&mut lines, "executor", call("one", "c"))?;
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        lines.truncate(1);
        append(&mut lines, "executor", call("one", "b"))?;
        append(
            &mut lines,
            "authorizer",
            approval("one", ApprovalDecision::Approved),
        )?;
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        lines.truncate(1);
        append(
            &mut lines,
            "observer",
            EventKind::Observation {
                observations_sha256: "c".repeat(64),
            },
        )?;
        append(&mut lines, "executor", call("one", "b"))?;
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        Ok(())
    }

    #[test]
    fn requires_explicit_predecessor_and_rejects_ambiguous_envelopes() -> Result<()> {
        let mut lines = new_log()?;
        let trust = policy()?;
        let event = draft(
            &[],
            "gateway",
            EventKind::SessionStarted {
                initiator: "alice".to_owned(),
            },
        );
        let text = serde_json::to_string(&event)?;
        assert!(parse_json::<Event>(&text.replace(",\"previous_sha256\":null", "")).is_err());
        lines[0].insert_str(1, "\"extra\":true,");
        assert!(seal(&lines.join("\n"), &trust, "checkpoint", &seed("checkpoint")).is_err());
        Ok(())
    }
}
