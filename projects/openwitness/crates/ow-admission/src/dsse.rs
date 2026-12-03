use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ow_core::effects::parse_exact_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{ReasonCode, Subject, TrustPolicy, trusted_keys, valid_identifier, validate_binding};

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "urn:openwitness:attestation:effects:v1";
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SIGNATURES: usize = 16;
const MAX_VERIFICATION_ATTEMPTS: usize = 256;
const MAX_VERIFICATION_BYTES: usize = 64 * 1024 * 1024;

/// Limits Ed25519 work for an admission decision. Reuse one budget across a suite.
#[derive(Debug)]
pub struct VerificationBudget {
    remaining_attempts: usize,
    remaining_bytes: usize,
}

impl Default for VerificationBudget {
    fn default() -> Self {
        Self {
            remaining_attempts: MAX_VERIFICATION_ATTEMPTS,
            remaining_bytes: MAX_VERIFICATION_BYTES,
        }
    }
}

impl VerificationBudget {
    fn reserve(&mut self, attempts: usize, message_bytes: usize) -> Result<(), ReasonCode> {
        let bytes = attempts
            .checked_mul(message_bytes)
            .ok_or(ReasonCode::VerificationBudgetExceeded)?;
        if attempts > self.remaining_attempts || bytes > self.remaining_bytes {
            return Err(ReasonCode::VerificationBudgetExceeded);
        }
        self.remaining_attempts -= attempts;
        self.remaining_bytes -= bytes;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeSignature {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keyid: String,
    pub sig: String,
}

/// Parsed bytes authenticated against the relying party's trust policy.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifiedEvidence {
    pub issuer: String,
    pub subject: Subject,
    pub contract_sha256: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub evidence: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    subject: [ResourceDescriptor; 1],
    predicate_type: String,
    predicate: Predicate,
}

#[derive(Serialize, Deserialize)]
struct ResourceDescriptor {
    name: String,
    digest: ArtifactDigest,
}

#[derive(Serialize, Deserialize)]
struct ArtifactDigest {
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    issuer: String,
    contract_sha256: String,
    issued_at: u64,
    expires_at: u64,
    evidence: Value,
}

/// Generate a random Ed25519 signing seed and its verifying key, in that order.
pub fn generate_keypair() -> Result<(String, String)> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|error| anyhow::anyhow!("generate Ed25519 signing seed: {error}"))?;
    let key = SigningKey::from_bytes(&seed);
    Ok((
        hex::encode(seed.as_ref()),
        hex::encode(key.verifying_key().as_bytes()),
    ))
}

pub fn public_key_hex(private_key_hex: &str) -> Result<String> {
    Ok(hex::encode(
        signing_key(private_key_hex)?.verifying_key().as_bytes(),
    ))
}

/// Issue a single-subject in-toto Statement with an Ed25519 DSSE signature.
pub fn issue(
    issuer: &str,
    private_key_hex: &str,
    subject: Subject,
    contract_sha256: &str,
    issued_at: u64,
    expires_at: u64,
    evidence: Value,
) -> Result<Envelope> {
    ensure!(valid_identifier(issuer), "invalid issuer identifier");
    validate_binding(&subject, contract_sha256)?;
    ensure!(expires_at > issued_at, "expiration must follow issuance");
    let key = signing_key(private_key_hex)?;
    let statement = Statement {
        kind: STATEMENT_TYPE.into(),
        subject: [ResourceDescriptor {
            name: subject.name,
            digest: ArtifactDigest {
                sha256: subject.sha256,
            },
        }],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: Predicate {
            issuer: issuer.into(),
            contract_sha256: contract_sha256.into(),
            issued_at,
            expires_at,
            evidence,
        },
    };
    let body = serde_json::to_vec(&statement).context("serialize OpenWitness statement")?;
    ensure!(body.len() <= MAX_BODY_BYTES, "statement exceeds size limit");
    let signature = key.sign(&pae(PAYLOAD_TYPE, &body));
    Ok(Envelope {
        payload_type: PAYLOAD_TYPE.into(),
        payload: STANDARD.encode(body),
        signatures: vec![EnvelopeSignature {
            keyid: issuer.into(),
            sig: STANDARD.encode(signature.to_bytes()),
        }],
    })
}

/// Authenticate a portable statement for inspection. Admission also checks freshness, exact
/// subject and contract bindings, and the results of local evaluation.
pub fn verify(envelope: &Envelope, policy: &TrustPolicy) -> Result<VerifiedEvidence> {
    let keys = trusted_keys(policy)?;
    let evidence = authenticate(envelope, policy, &keys, &mut VerificationBudget::default())
        .map_err(|code| anyhow::anyhow!("statement verification failed: {code:?}"))?;
    ensure!(
        !policy.revoked_subjects.contains(&evidence.subject.sha256),
        "subject revoked"
    );
    Ok(evidence)
}

pub(crate) fn authenticate(
    envelope: &Envelope,
    policy: &TrustPolicy,
    keys: &BTreeMap<&str, VerifyingKey>,
    budget: &mut VerificationBudget,
) -> Result<VerifiedEvidence, ReasonCode> {
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(ReasonCode::UnsupportedPayloadType);
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > MAX_SIGNATURES {
        return Err(ReasonCode::InvalidEnvelope);
    }
    let bytes =
        decode_base64(&envelope.payload, MAX_BODY_BYTES).ok_or(ReasonCode::InvalidEnvelope)?;

    let mut selected_key = false;
    let mut attempts = 0;
    let mut signatures = Vec::with_capacity(envelope.signatures.len());
    for entry in &envelope.signatures {
        // The envelope key ID only selects candidates. The signed predicate binds the issuer.
        let hint = if entry.keyid.is_empty() {
            None
        } else if let Some((issuer, key)) = keys.get_key_value(entry.keyid.as_str()) {
            Some((*issuer, key))
        } else {
            continue;
        };
        let candidates = if hint.is_some() { 1 } else { keys.len() };
        selected_key |= candidates > 0;
        if candidates > 0
            && let Some(signature) = decode_signature(&entry.sig)
        {
            attempts += candidates;
            signatures.push((signature, hint));
        }
    }
    if attempts == 0 {
        return Err(if selected_key {
            ReasonCode::InvalidSignature
        } else {
            ReasonCode::UntrustedIssuer
        });
    }

    let mut message = pae_prefix(&envelope.payload_type, bytes.len());
    budget.reserve(attempts, message.len() + bytes.len())?;
    message.extend_from_slice(&bytes);

    let mut authenticated = BTreeSet::new();
    for (signature, hint) in signatures {
        if let Some((issuer, key)) = hint {
            if key.verify_strict(&message, &signature).is_ok() {
                authenticated.insert(issuer);
            }
        } else {
            authenticated.extend(keys.iter().filter_map(|(issuer, key)| {
                key.verify_strict(&message, &signature)
                    .is_ok()
                    .then_some(*issuer)
            }));
        }
    }
    if authenticated.is_empty() {
        return Err(ReasonCode::InvalidSignature);
    }

    let text = std::str::from_utf8(&bytes).map_err(|_| ReasonCode::InvalidStatement)?;
    let json = parse_exact_json(text).map_err(|_| ReasonCode::InvalidStatement)?;
    let statement: Statement =
        serde_json::from_value(json).map_err(|_| ReasonCode::InvalidStatement)?;
    let [resource] = statement.subject;
    let subject = Subject {
        name: resource.name,
        sha256: resource.digest.sha256,
    };
    let predicate = statement.predicate;
    if statement.kind != STATEMENT_TYPE
        || statement.predicate_type != PREDICATE_TYPE
        || predicate.expires_at <= predicate.issued_at
        || validate_binding(&subject, &predicate.contract_sha256).is_err()
    {
        return Err(ReasonCode::InvalidStatement);
    }
    if !authenticated.contains(predicate.issuer.as_str()) {
        return Err(ReasonCode::IssuerMismatch);
    }
    if policy.revoked_issuers.contains(&predicate.issuer) {
        return Err(ReasonCode::RevokedIssuer);
    }
    Ok(VerifiedEvidence {
        issuer: predicate.issuer,
        subject,
        contract_sha256: predicate.contract_sha256,
        issued_at: predicate.issued_at,
        expires_at: predicate.expires_at,
        evidence: predicate.evidence,
    })
}

fn signing_key(encoded: &str) -> Result<SigningKey> {
    let mut seed = Zeroizing::new([0; 32]);
    hex::decode_to_slice(encoded, seed.as_mut()).context("invalid Ed25519 seed encoding")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn decode_signature(encoded: &str) -> Option<Signature> {
    let bytes = decode_base64(encoded, 64)?;
    Signature::from_slice(&bytes).ok()
}

fn decode_base64(encoded: &str, max_size: usize) -> Option<Vec<u8>> {
    if encoded.len() > max_size.div_ceil(3) * 4 {
        return None;
    }
    [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(encoded).ok())
        .filter(|decoded| decoded.len() <= max_size)
}

fn pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut message = pae_prefix(payload_type, body.len());
    message.extend_from_slice(body);
    message
}

fn pae_prefix(payload_type: &str, body_len: usize) -> Vec<u8> {
    let type_len = payload_type.len();
    format!("DSSEv1 {type_len} {payload_type} {body_len} ").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsse_reference_preauthentication_encoding() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn verification_budget_tracks_attempts_and_bytes_across_reservations() {
        let exceeded = Err(ReasonCode::VerificationBudgetExceeded);
        let mut attempts = VerificationBudget::default();
        assert!(attempts.reserve(MAX_VERIFICATION_ATTEMPTS - 1, 1).is_ok());
        assert!(attempts.reserve(1, 1).is_ok());
        assert_eq!(attempts.reserve(1, 1), exceeded);

        let mut bytes = VerificationBudget::default();
        assert_eq!(bytes.reserve(2, MAX_VERIFICATION_BYTES), exceeded);
        assert_eq!(bytes.reserve(2, usize::MAX), exceeded);
        assert!(bytes.reserve(2, MAX_VERIFICATION_BYTES / 2).is_ok());
        assert_eq!(bytes.reserve(1, 1), exceeded);
    }

    #[test]
    fn authentication_reserves_all_candidates_before_signature_checks() {
        let issuer = "measurement";
        let key = SigningKey::from_bytes(&[1; 32]);
        let second_key = SigningKey::from_bytes(&[2; 32]);
        let subject = Subject {
            name: "fixture".into(),
            sha256: "a".repeat(64),
        };
        let contract_sha256 = "b".repeat(64);
        let policy = TrustPolicy {
            schema: crate::TRUST_POLICY_SCHEMA.into(),
            trusted_issuers: BTreeMap::from([
                (issuer.into(), hex::encode(key.verifying_key().as_bytes())),
                (
                    "other".into(),
                    hex::encode(second_key.verifying_key().as_bytes()),
                ),
            ]),
            required_checks: vec!["privacy".into()],
            max_age_seconds: 30,
            revoked_subjects: BTreeSet::new(),
            revoked_issuers: BTreeSet::new(),
        };
        let envelope = issue(
            issuer,
            &hex::encode(key.to_bytes()),
            subject.clone(),
            &contract_sha256,
            1,
            20,
            serde_json::json!({}),
        )
        .unwrap();
        let request = crate::AdmissionRequest {
            subject,
            contract_sha256,
            now: 5,
        };
        let payload_bytes = STANDARD.decode(&envelope.payload).unwrap();
        let message_bytes = pae(PAYLOAD_TYPE, &payload_bytes).len();
        let mut budget = VerificationBudget {
            remaining_attempts: 2,
            remaining_bytes: message_bytes,
        };
        let mut hintless = envelope.clone();
        hintless.signatures[0].keyid.clear();
        let decision = crate::admit_with_budget(&hintless, &policy, &request, &mut budget, |_| {
            panic!("over-budget evidence must not reach evaluation")
        })
        .unwrap();
        assert_eq!(decision.status, crate::DecisionStatus::Deny);
        assert_eq!(
            decision.reasons[0].code,
            ReasonCode::VerificationBudgetExceeded
        );
        assert_eq!(budget.remaining_attempts, 2);

        let admitted = crate::admit_with_budget(&envelope, &policy, &request, &mut budget, |_| {
            Ok(vec![crate::Check {
                id: "privacy".into(),
                status: crate::CheckStatus::Consistent,
            }])
        })
        .unwrap();
        assert_eq!(admitted.status, crate::DecisionStatus::Allow);
        assert_eq!(budget.remaining_attempts, 1);
        assert_eq!(budget.remaining_bytes, 0);
        let denied = crate::admit_with_budget(&envelope, &policy, &request, &mut budget, |_| {
            panic!("exhausted suite budget must prevent a second evaluation")
        })
        .unwrap();
        assert_eq!(
            denied.reasons[0].code,
            ReasonCode::VerificationBudgetExceeded
        );
    }

    #[test]
    fn valid_signature_cannot_authorize_ambiguous_nested_evidence() {
        let issuer = "test";
        let key = SigningKey::from_bytes(&[1; 32]);
        let keys = BTreeMap::from([(issuer, key.verifying_key())]);
        let policy = TrustPolicy {
            schema: crate::TRUST_POLICY_SCHEMA.into(),
            trusted_issuers: BTreeMap::new(),
            required_checks: vec!["privacy".into()],
            max_age_seconds: 100,
            revoked_subjects: BTreeSet::new(),
            revoked_issuers: BTreeSet::new(),
        };
        let mut envelope = issue(
            issuer,
            &hex::encode(key.to_bytes()),
            Subject {
                name: "fixture".into(),
                sha256: "f".repeat(64),
            },
            &"a".repeat(64),
            100,
            120,
            serde_json::json!({"outcomes":[{"acl":"private", "ratio": 0.5}]}),
        )
        .unwrap();
        let bytes = STANDARD.decode(&envelope.payload).unwrap();
        let valid = String::from_utf8(bytes).unwrap();
        assert!(
            authenticate(
                &envelope,
                &policy,
                &keys,
                &mut VerificationBudget::default()
            )
            .is_ok()
        );
        for ambiguous in [
            valid.replace(r#""acl":"private""#, r#""acl":"private","\u0061cl":"team""#),
            valid.replace(r#""ratio":0.5"#, r#""ratio":0.5000000000000000001"#),
        ] {
            envelope.payload = STANDARD.encode(&ambiguous);
            envelope.signatures[0].sig = STANDARD.encode(
                key.sign(&pae(PAYLOAD_TYPE, ambiguous.as_bytes()))
                    .to_bytes(),
            );
            assert_eq!(
                authenticate(
                    &envelope,
                    &policy,
                    &keys,
                    &mut VerificationBudget::default()
                ),
                Err(ReasonCode::InvalidStatement)
            );
        }
    }
}
