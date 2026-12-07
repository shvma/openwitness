//! Verifies signed evidence and applies the relying party's local admission policy.

mod dsse;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
pub use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use dsse::{
    DISPATCH_PERMIT_PAYLOAD_TYPE, Envelope, EnvelopeSignature, INCIDENT_BUNDLE_PAYLOAD_TYPE,
    MAX_SIGNATURES, PREDICATE_TYPE, PROVENANCE_CHECKPOINT_PAYLOAD_TYPE,
    PROVENANCE_EVENT_PAYLOAD_TYPE, VerificationBudget, VerifiedEvidence, generate_keypair, issue,
    public_key_hex, record_payload, record_verifying_key_hex, sign_record, verify, verify_record,
};

pub const TRUST_POLICY_SCHEMA: &str = "openwitness.trust-policy/v1";
pub const DECISION_SCHEMA: &str = "openwitness.admission-decision/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub name: String,
    pub sha256: String,
}

impl Subject {
    pub fn validate_name(name: &str) -> Result<()> {
        ensure!(valid_identifier(name), "invalid artifact name");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    pub schema: String,
    pub trusted_issuers: BTreeMap<String, String>,
    pub required_checks: Vec<String>,
    pub max_age_seconds: u64,
    #[serde(default)]
    pub revoked_subjects: BTreeSet<String>,
    #[serde(default)]
    pub revoked_issuers: BTreeSet<String>,
}

impl TrustPolicy {
    /// Validate relying-party configuration before evaluating evidence.
    pub fn validate(&self) -> Result<()> {
        trusted_keys(self).map(|_| ())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionRequest {
    pub subject: Subject,
    pub contract_sha256: String,
    pub now: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Consistent,
    Drift,
    Uncheckable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub id: String,
    pub status: CheckStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    Allow,
    Deny,
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    MissingAttestation,
    RevokedSubject,
    RevokedIssuer,
    InvalidEnvelope,
    UnsupportedPayloadType,
    UntrustedIssuer,
    InvalidSignature,
    VerificationBudgetExceeded,
    IssuerMismatch,
    InvalidStatement,
    SubjectMismatch,
    ContractMismatch,
    FutureIssuance,
    ExpiredAttestation,
    StaleAttestation,
    InvalidEvidence,
    MissingCheck,
    Uncheckable,
    Drift,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    pub code: ReasonCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub schema: String,
    pub status: DecisionStatus,
    pub subject: Subject,
    pub contract_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub reasons: Vec<Reason>,
    pub checks: Vec<Check>,
}

/// Apply admission policy to evidence that has been verified and evaluated locally.
/// The evaluator is invoked only after authenticating and binding the statement.
pub fn admit(
    envelope: &Envelope,
    policy: &TrustPolicy,
    request: &AdmissionRequest,
    evaluate: impl FnOnce(&Value) -> Result<Vec<Check>>,
) -> Result<Decision> {
    admit_with_evidence(envelope, policy, request, |evidence| {
        evaluate(&evidence.evidence)
    })
}

/// Apply admission policy with access to the authenticated statement metadata.
/// This lets an evaluator check bindings between its payload and the issuer's statement.
pub fn admit_with_evidence(
    envelope: &Envelope,
    policy: &TrustPolicy,
    request: &AdmissionRequest,
    evaluate: impl FnOnce(&VerifiedEvidence) -> Result<Vec<Check>>,
) -> Result<Decision> {
    admit_with_budget(
        envelope,
        policy,
        request,
        &mut VerificationBudget::default(),
        evaluate,
    )
}

/// Apply admission policy using the remaining signature verification budget.
pub fn admit_with_budget(
    envelope: &Envelope,
    policy: &TrustPolicy,
    request: &AdmissionRequest,
    budget: &mut VerificationBudget,
    evaluate: impl FnOnce(&VerifiedEvidence) -> Result<Vec<Check>>,
) -> Result<Decision> {
    let keys = trusted_keys(policy)?;
    validate_binding(&request.subject, &request.contract_sha256)?;
    let mut decision = Decision::new(request);
    if policy.revoked_subjects.contains(&request.subject.sha256) {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::RevokedSubject));
    }
    let evidence = match dsse::authenticate(envelope, policy, &keys, budget) {
        Ok(evidence) => evidence,
        Err(code) => return Ok(decision.with_reason(DecisionStatus::Deny, code)),
    };
    decision.issuer = Some(evidence.issuer.clone());
    if evidence.subject != request.subject {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::SubjectMismatch));
    }
    if evidence.contract_sha256 != request.contract_sha256 {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::ContractMismatch));
    }
    if evidence.issued_at > request.now {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::FutureIssuance));
    }
    if request.now >= evidence.expires_at {
        return Ok(decision.with_reason(DecisionStatus::Review, ReasonCode::ExpiredAttestation));
    }
    if request.now - evidence.issued_at > policy.max_age_seconds {
        return Ok(decision.with_reason(DecisionStatus::Review, ReasonCode::StaleAttestation));
    }

    let mut checks = match evaluate(&evidence) {
        Ok(checks) => checks,
        Err(_) => {
            return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::InvalidEvidence));
        }
    };
    checks.sort_by(|left, right| left.id.cmp(&right.id));
    if checks.iter().any(|check| !valid_identifier(&check.id))
        || checks.windows(2).any(|pair| pair[0].id == pair[1].id)
    {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::InvalidEvidence));
    }

    let mut missing: BTreeSet<&str> = policy.required_checks.iter().map(String::as_str).collect();
    for check in &checks {
        missing.remove(check.id.as_str());
        match check.status {
            CheckStatus::Consistent => {}
            CheckStatus::Drift => {
                decision.add_reason(
                    DecisionStatus::Deny,
                    ReasonCode::Drift,
                    Some(check.id.clone()),
                );
            }
            CheckStatus::Uncheckable => decision.add_reason(
                DecisionStatus::Review,
                ReasonCode::Uncheckable,
                Some(check.id.clone()),
            ),
        }
    }
    for id in missing {
        decision.add_reason(
            DecisionStatus::Review,
            ReasonCode::MissingCheck,
            Some(id.to_owned()),
        );
    }
    decision.checks = checks;
    Ok(decision)
}

/// An absent statement is reviewable unless the relying party has revoked the subject.
pub fn admit_missing(policy: &TrustPolicy, request: &AdmissionRequest) -> Result<Decision> {
    trusted_keys(policy)?;
    validate_binding(&request.subject, &request.contract_sha256)?;
    let decision = Decision::new(request);
    if policy.revoked_subjects.contains(&request.subject.sha256) {
        return Ok(decision.with_reason(DecisionStatus::Deny, ReasonCode::RevokedSubject));
    }
    Ok(decision.with_reason(DecisionStatus::Review, ReasonCode::MissingAttestation))
}

impl Decision {
    fn new(request: &AdmissionRequest) -> Self {
        Self {
            schema: DECISION_SCHEMA.into(),
            status: DecisionStatus::Allow,
            subject: request.subject.clone(),
            contract_sha256: request.contract_sha256.clone(),
            issuer: None,
            reasons: Vec::new(),
            checks: Vec::new(),
        }
    }

    fn with_reason(mut self, status: DecisionStatus, code: ReasonCode) -> Self {
        self.add_reason(status, code, None);
        self
    }

    fn add_reason(&mut self, status: DecisionStatus, code: ReasonCode, check_id: Option<String>) {
        if self.status != DecisionStatus::Deny {
            self.status = status;
        }
        self.reasons.push(Reason { code, check_id });
    }
}

fn trusted_keys(policy: &TrustPolicy) -> Result<BTreeMap<&str, VerifyingKey>> {
    ensure!(
        policy.schema == TRUST_POLICY_SCHEMA,
        "unsupported trust policy schema"
    );
    ensure!(
        policy.max_age_seconds > 0,
        "policy max_age_seconds must be positive"
    );
    ensure!(
        !policy.required_checks.is_empty(),
        "policy must require at least one check"
    );
    ensure!(
        policy.trusted_issuers.len() <= 256,
        "policy may trust at most 256 issuers"
    );
    let mut required = BTreeSet::new();
    for check in &policy.required_checks {
        ensure!(valid_identifier(check), "invalid required check identifier");
        ensure!(required.insert(check), "duplicate required check: {check}");
    }
    for digest in &policy.revoked_subjects {
        ensure!(valid_digest(digest), "invalid revoked subject digest");
    }
    for issuer in &policy.revoked_issuers {
        ensure!(
            valid_identifier(issuer),
            "invalid revoked issuer identifier"
        );
    }

    let mut keys = BTreeMap::new();
    for (issuer, public_key) in &policy.trusted_issuers {
        ensure!(
            valid_identifier(issuer),
            "invalid trusted issuer identifier"
        );
        let mut bytes = [0; 32];
        hex::decode_to_slice(public_key, &mut bytes)
            .with_context(|| format!("invalid public key encoding for {issuer}"))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .with_context(|| format!("invalid Ed25519 public key for {issuer}"))?;
        ensure!(!key.is_weak(), "weak Ed25519 public key for {issuer}");
        keys.insert(issuer.as_str(), key);
    }
    Ok(keys)
}

fn validate_binding(subject: &Subject, contract_sha256: &str) -> Result<()> {
    Subject::validate_name(&subject.name)?;
    ensure!(
        valid_digest(&subject.sha256),
        "artifact SHA-256 must be 64 lowercase hex digits"
    );
    ensure!(
        valid_digest(contract_sha256),
        "contract SHA-256 must be 64 lowercase hex digits"
    );
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
