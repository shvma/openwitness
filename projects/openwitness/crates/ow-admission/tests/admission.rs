use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ow_admission::{
    AdmissionRequest, Check, CheckStatus, DecisionStatus, Envelope, PREDICATE_TYPE, Reason,
    ReasonCode, Subject, TrustPolicy, admit, admit_missing, admit_with_evidence, generate_keypair,
    issue, public_key_hex, sha256_hex, verify,
};
use serde_json::{Value, json};

const ISSUER: &str = "ci.test";
const CHECK: &str = "acl.private";

fn seed() -> String {
    hex::encode([1; 32])
}

fn policy() -> TrustPolicy {
    serde_json::from_value(json!({
        "schema": "openwitness.trust-policy/v1",
        "trusted_issuers": {ISSUER: public_key_hex(&seed()).unwrap()},
        "required_checks": [CHECK],
        "max_age_seconds": 10
    }))
    .unwrap()
}

fn request() -> AdmissionRequest {
    AdmissionRequest {
        subject: Subject {
            name: "oci://test/mcp-drafts".into(),
            sha256: sha256_hex(b"artifact-a"),
        },
        contract_sha256: sha256_hex(b"contract-a"),
        now: 1005,
    }
}

fn observation() -> Value {
    json!({"observer":"fixture-acl-reader","value":"private"})
}

fn bundle() -> Envelope {
    let request = request();
    issue(
        ISSUER,
        &seed(),
        request.subject,
        &request.contract_sha256,
        1000,
        1020,
        observation(),
    )
    .unwrap()
}

fn check(id: &str, status: CheckStatus) -> Check {
    Check {
        id: id.into(),
        status,
    }
}

fn reason(code: ReasonCode) -> Reason {
    Reason {
        code,
        check_id: None,
    }
}

fn from_check(code: ReasonCode, id: &str) -> Reason {
    Reason {
        code,
        check_id: Some(id.into()),
    }
}

#[test]
fn attestation_round_trip_uses_in_toto_and_locally_rechecks_evidence() {
    let bundle = bundle();
    let body = STANDARD.decode(&bundle.payload).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let request = request();
    assert_eq!(bundle.payload_type, "application/vnd.in-toto+json");
    assert_eq!(body["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(body["predicateType"], PREDICATE_TYPE);
    assert_eq!(
        body["subject"][0]["digest"]["sha256"],
        request.subject.sha256
    );

    let serialized = serde_json::to_vec(&bundle).unwrap();
    let round_trip = serde_json::from_slice(&serialized).unwrap();
    let payload = verify(&round_trip, &policy()).unwrap();
    assert_eq!(payload.issuer, ISSUER);
    assert_eq!(payload.subject, request.subject);
    assert_eq!(payload.contract_sha256, request.contract_sha256);
    assert_eq!(payload.evidence, observation());
    let decision = admit(&round_trip, &policy(), &request, |payload| {
        assert_eq!(payload, &observation());
        Ok(vec![check(CHECK, CheckStatus::Consistent)])
    })
    .unwrap();
    assert_eq!(decision.status, DecisionStatus::Allow);
    assert_eq!(decision.issuer.as_deref(), Some(ISSUER));
    assert!(decision.reasons.is_empty());
}

#[test]
fn exact_signed_bytes_are_verified_before_the_evaluator_runs() {
    let mut bundle = bundle();
    let mut bytes = STANDARD.decode(&bundle.payload).unwrap();
    bytes.push(b' ');
    bundle.payload = STANDARD.encode(bytes);

    let decision = admit(&bundle, &policy(), &request(), |_| {
        panic!("invalid signature")
    })
    .unwrap();
    assert_eq!(decision.status, DecisionStatus::Deny);
    assert_eq!(decision.reasons, [reason(ReasonCode::InvalidSignature)]);
}

#[test]
fn unsigned_issuer_hints_cannot_grant_authority() {
    let request = request();
    let mut forged = issue(
        "untrusted",
        &hex::encode([2; 32]),
        request.subject.clone(),
        &request.contract_sha256,
        1000,
        1020,
        observation(),
    )
    .unwrap();
    let denied = admit(&forged, &policy(), &request, |_| panic!("untrusted signer")).unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::UntrustedIssuer)]);
    forged.signatures[0].keyid = ISSUER.into();
    let denied = admit(&forged, &policy(), &request, |_| panic!("false hint")).unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::InvalidSignature)]);

    let mut trust = policy();
    trust
        .trusted_issuers
        .insert("alias.test".into(), public_key_hex(&seed()).unwrap());
    let mut renamed = bundle();
    renamed.signatures[0].keyid = "alias.test".into();
    let denied = admit(&renamed, &trust, &request, |_| panic!("issuer relabeling")).unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::IssuerMismatch)]);
}

#[test]
fn accepted_evidence_cannot_be_moved_to_another_subject_or_contract() {
    let mut target = request();
    target.subject.sha256 = sha256_hex(b"artifact-b");
    let denied = admit(&bundle(), &policy(), &target, |_| {
        panic!("different artifact")
    })
    .unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::SubjectMismatch)]);
    target = request();
    target.subject.name = "test/another-name".into();
    let denied = admit(&bundle(), &policy(), &target, |_| {
        panic!("different namespace")
    })
    .unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::SubjectMismatch)]);
    target = request();
    target.contract_sha256 = sha256_hex(b"contract-b");
    let denied = admit(&bundle(), &policy(), &target, |_| {
        panic!("different contract")
    })
    .unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::ContractMismatch)]);
}

#[test]
fn freshness_and_expiration_are_decided_by_the_relying_party() {
    let mut target = request();
    target.now = 999;
    let decision = admit(&bundle(), &policy(), &target, |_| panic!("future proof")).unwrap();
    assert_eq!(decision.status, DecisionStatus::Deny);
    assert_eq!(decision.reasons, [reason(ReasonCode::FutureIssuance)]);
    target.now = 1010;
    let decision = admit(&bundle(), &policy(), &target, |_| {
        Ok(vec![check(CHECK, CheckStatus::Consistent)])
    })
    .unwrap();
    assert_eq!(decision.status, DecisionStatus::Allow);
    target.now = 1011;
    let decision = admit(&bundle(), &policy(), &target, |_| panic!("stale proof")).unwrap();
    assert_eq!(decision.status, DecisionStatus::Review);
    assert_eq!(decision.reasons, [reason(ReasonCode::StaleAttestation)]);
    target.now = 1020;
    let decision = admit(&bundle(), &policy(), &target, |_| panic!("expired proof")).unwrap();
    assert_eq!(decision.status, DecisionStatus::Review);
    assert_eq!(decision.reasons, [reason(ReasonCode::ExpiredAttestation)]);
}

#[test]
fn deny_wins_over_review_and_reports_the_associated_checks() {
    let outcome = admit(&bundle(), &policy(), &request(), |_| {
        Ok(vec![
            check("z-unobservable", CheckStatus::Uncheckable),
            check("a-out-of-contract", CheckStatus::Drift),
        ])
    })
    .unwrap();
    assert_eq!(outcome.status, DecisionStatus::Deny);
    assert_eq!(
        outcome.reasons,
        [
            from_check(ReasonCode::Drift, "a-out-of-contract"),
            from_check(ReasonCode::Uncheckable, "z-unobservable"),
            from_check(ReasonCode::MissingCheck, CHECK),
        ]
    );

    let outcome = admit(&bundle(), &policy(), &request(), |_| {
        Ok(vec![check(CHECK, CheckStatus::Uncheckable)])
    })
    .unwrap();
    assert_eq!(outcome.status, DecisionStatus::Review);
    assert_eq!(
        outcome.reasons,
        [from_check(ReasonCode::Uncheckable, CHECK)]
    );
}

#[test]
fn invalid_and_duplicate_check_results_are_denied() {
    let duplicate = admit(&bundle(), &policy(), &request(), |_| {
        Ok(vec![
            check(CHECK, CheckStatus::Consistent),
            check(CHECK, CheckStatus::Drift),
        ])
    })
    .unwrap();
    assert_eq!(duplicate.status, DecisionStatus::Deny);
    assert_eq!(duplicate.reasons, [reason(ReasonCode::InvalidEvidence)]);

    let invalid = admit(&bundle(), &policy(), &request(), |_| {
        anyhow::bail!("invalid report")
    })
    .unwrap();
    assert_eq!(invalid.status, DecisionStatus::Deny);
    assert_eq!(invalid.reasons, [reason(ReasonCode::InvalidEvidence)]);
}

#[test]
fn revocation_overrides_publication_or_missing_attestation() {
    let mut trust = policy();
    let target = request();
    let missing = admit_missing(&trust, &target).unwrap();
    assert_eq!(missing.status, DecisionStatus::Review);
    assert_eq!(missing.reasons, [reason(ReasonCode::MissingAttestation)]);

    trust.revoked_issuers.insert(ISSUER.into());
    let denied = admit(&bundle(), &trust, &target, |_| panic!("revoked issuer")).unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::RevokedIssuer)]);
    assert!(verify(&bundle(), &trust).is_err());

    trust.revoked_subjects.insert(target.subject.sha256.clone());
    let denied = admit_missing(&trust, &target).unwrap();
    assert_eq!(denied.status, DecisionStatus::Deny);
    assert_eq!(denied.reasons, [reason(ReasonCode::RevokedSubject)]);
    let denied = admit(&bundle(), &trust, &target, |_| panic!("revoked subject")).unwrap();
    assert_eq!(denied.reasons, [reason(ReasonCode::RevokedSubject)]);
}

#[test]
fn dsse_accepts_urlsafe_base64_and_uses_keys_when_the_optional_hint_is_missing() {
    let mut bundle = bundle();
    bundle.payload = URL_SAFE_NO_PAD.encode(STANDARD.decode(&bundle.payload).unwrap());
    let signature = &mut bundle.signatures[0];
    signature.keyid.clear();
    signature.sig = URL_SAFE_NO_PAD.encode(STANDARD.decode(&signature.sig).unwrap());
    assert_eq!(verify(&bundle, &policy()).unwrap().issuer, ISSUER);
    let mut with_an_extra_signature = bundle.clone();
    with_an_extra_signature
        .signatures
        .push(ow_admission::EnvelopeSignature {
            keyid: "unknown.test".into(),
            sig: "another-signature".into(),
        });
    assert_eq!(
        verify(&with_an_extra_signature, &policy()).unwrap().issuer,
        ISSUER
    );
}

#[test]
fn generated_keys_are_ed25519_seeds_and_verifying_keys() {
    let (private, public) = generate_keypair().unwrap();
    assert_eq!(private.len(), 64);
    assert_eq!(public.len(), 64);
    assert_eq!(public, public_key_hex(&private).unwrap());
    assert_ne!(public, private);
}

#[test]
fn relying_party_can_check_payload_bindings_to_the_authenticated_header() {
    let request = request();
    let trust = policy();
    let envelope = issue(
        ISSUER,
        &seed(),
        request.subject.clone(),
        &request.contract_sha256,
        1000,
        1020,
        json!({"completed_at": 900}),
    )
    .unwrap();
    let outcome = admit_with_evidence(&envelope, &trust, &request, |statement| {
        assert_eq!(statement.issuer, ISSUER);
        assert_eq!(statement.issued_at, 1000);
        anyhow::ensure!(
            statement.evidence["completed_at"].as_u64() == Some(statement.issued_at),
            "capture completion and issuance differ"
        );
        Ok(vec![check(CHECK, CheckStatus::Consistent)])
    })
    .unwrap();
    assert_eq!(outcome.status, DecisionStatus::Deny);
    assert_eq!(outcome.reasons, [reason(ReasonCode::InvalidEvidence)]);
}

#[test]
fn trust_policy_can_be_validated_without_an_attestation() {
    let mut trust = policy();
    trust.validate().unwrap();
    trust.required_checks.push(CHECK.into());
    assert!(trust.validate().is_err());
}

#[test]
fn credential_rotation_invalidates_the_previous_proof_for_the_same_issuer() {
    let mut trust = policy();
    let target = request();
    let old = bundle();
    let replacement = hex::encode([2; 32]);
    trust
        .trusted_issuers
        .insert(ISSUER.into(), public_key_hex(&replacement).unwrap());

    let denied = admit(&old, &trust, &target, |_| panic!("old signing key")).unwrap();
    assert_eq!(denied.status, DecisionStatus::Deny);
    assert_eq!(denied.reasons, [reason(ReasonCode::InvalidSignature)]);

    let rotated = issue(
        ISSUER,
        &replacement,
        target.subject.clone(),
        &target.contract_sha256,
        1003,
        1023,
        observation(),
    )
    .unwrap();
    let permitted = admit(&rotated, &trust, &target, |_| {
        Ok(vec![check(CHECK, CheckStatus::Consistent)])
    })
    .unwrap();
    assert_eq!(permitted.status, DecisionStatus::Allow);

    let mut late = target;
    late.now = 1023;
    trust.revoked_issuers.insert(ISSUER.into());
    let denied = admit(&rotated, &trust, &late, |_| panic!("revoked signing key")).unwrap();
    assert_eq!(denied.status, DecisionStatus::Deny);
    assert_eq!(denied.reasons, [reason(ReasonCode::RevokedIssuer)]);
}

#[test]
fn invalid_envelopes_are_rejected_without_evaluating_observations() {
    let mut unsupported_type = bundle();
    unsupported_type.payload_type.push_str(".unknown");
    let mut no_signature = bundle();
    no_signature.signatures.clear();
    let mut too_many_signatures = bundle();
    too_many_signatures
        .signatures
        .resize(17, too_many_signatures.signatures[0].clone());
    let mut malformed_payload = bundle();
    malformed_payload.payload = "!".into();
    let mut malformed_signature = bundle();
    malformed_signature.signatures[0].sig = "!".into();
    for (envelope, expected) in [
        (unsupported_type, ReasonCode::UnsupportedPayloadType),
        (no_signature, ReasonCode::InvalidEnvelope),
        (too_many_signatures, ReasonCode::InvalidEnvelope),
        (malformed_payload, ReasonCode::InvalidEnvelope),
        (malformed_signature, ReasonCode::InvalidSignature),
    ] {
        let denied = admit(&envelope, &policy(), &request(), |_| {
            panic!("unauthenticated envelope")
        })
        .unwrap();
        assert_eq!(denied.status, DecisionStatus::Deny);
        assert_eq!(denied.reasons, [reason(expected)]);
    }
}

#[test]
fn weak_public_keys_are_invalid_configuration_even_without_a_proof() {
    let mut trust = policy();
    let mut identity = [0; 32];
    identity[0] = 1;
    trust
        .trusted_issuers
        .insert(ISSUER.into(), hex::encode(identity));
    assert!(trust.validate().is_err());
    assert!(admit_missing(&trust, &request()).is_err());
}

#[test]
fn an_unrequired_passing_check_cannot_satisfy_a_required_check() {
    let review = admit(&bundle(), &policy(), &request(), |_| {
        Ok(vec![check("label.present", CheckStatus::Consistent)])
    })
    .unwrap();
    assert_eq!(review.status, DecisionStatus::Review);
    assert_eq!(
        review.reasons,
        [from_check(ReasonCode::MissingCheck, CHECK)]
    );
}
