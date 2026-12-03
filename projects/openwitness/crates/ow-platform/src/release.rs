//! Admission policy for one scenario.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use ow_admission::{
    AdmissionRequest, Decision, Envelope, Subject, TrustPolicy, VerificationBudget,
};
use ow_core::effects::Contract;
use ow_core::interface::sha256_hex;

use crate::oci_identity::OciImageIdentity;
use crate::{RUN_CHECK, Requirements, evaluate_release, parse_json, read_text, validate_sha256};

pub struct ReleasePolicy {
    contract: Contract,
    contract_sha256: String,
    policy: TrustPolicy,
    requirements: Requirements,
    revision_sha256: String,
}

impl ReleasePolicy {
    pub fn load(contract: &Path, policy: &Path, requirements: &Path) -> Result<Self> {
        Self::from_contents(
            &read_text(contract)?,
            &read_text(policy)?,
            &read_text(requirements)?,
        )
    }

    pub(crate) fn from_contents(contract: &str, policy: &str, requirements: &str) -> Result<Self> {
        let contract_sha256 = sha256_hex(contract.as_bytes());
        let revision_sha256 = sha256_hex(
            format!(
                "openwitness.release-policy/v1\0{contract_sha256}{}{}",
                sha256_hex(policy.as_bytes()),
                sha256_hex(requirements.as_bytes()),
            )
            .as_bytes(),
        );
        let contract = Contract::parse(contract).context("invalid effect contract")?;
        let policy: TrustPolicy = parse_json(policy).context("invalid trust policy")?;
        let requirements: Requirements =
            parse_json(requirements).context("invalid execution requirements")?;
        policy.validate()?;
        requirements.validate()?;
        let checks: BTreeSet<_> = contract
            .checks
            .iter()
            .map(|check| check.id.as_str())
            .collect();
        ensure!(
            !checks.contains(RUN_CHECK),
            "effect contract defines reserved check ID {RUN_CHECK}"
        );
        for required in &policy.required_checks {
            ensure!(
                required == RUN_CHECK || checks.contains(required.as_str()),
                "required check {required:?} is not defined in the effect contract"
            );
        }
        Ok(Self {
            contract,
            contract_sha256,
            policy,
            requirements,
            revision_sha256,
        })
    }

    pub(crate) fn capture_binding(&self) -> (&str, &str) {
        (
            &self.requirements.scenario_sha256,
            &self.requirements.configuration_sha256,
        )
    }

    pub(crate) fn revision_sha256(&self) -> &str {
        &self.revision_sha256
    }

    pub fn decide(
        &self,
        subject: Subject,
        envelope: Option<&Envelope>,
        now: u64,
    ) -> Result<Decision> {
        self.decide_with_budget(subject, envelope, now, &mut VerificationBudget::default())
    }

    pub fn decide_oci(
        &self,
        subject: String,
        image: &OciImageIdentity,
        network_peer: Option<&OciImageIdentity>,
        envelope: Option<&Envelope>,
        now: u64,
    ) -> Result<Decision> {
        self.decide_oci_with_acl(subject, image, network_peer, None, envelope, now)
    }

    pub fn decide_oci_with_acl(
        &self,
        subject: String,
        image: &OciImageIdentity,
        network_peer: Option<&OciImageIdentity>,
        acl: Option<crate::oci::AclMeasurement<'_>>,
        envelope: Option<&Envelope>,
        now: u64,
    ) -> Result<Decision> {
        ensure!(
            acl.is_none() || network_peer.is_some(),
            "ACL requires a network peer"
        );
        self.decide_oci_profile(subject, image, envelope, now, |evidence| {
            match (network_peer, acl) {
                (Some(peer), Some(acl)) => {
                    crate::oci::acl_effect_evidence(evidence, image, peer, acl)
                }
                (Some(peer), None) => crate::oci::network_effect_evidence(evidence, image, peer),
                (None, _) => crate::oci::effect_evidence(evidence, image),
            }
        })
    }

    pub fn decide_oci_stateful(
        &self,
        subject: String,
        image: &OciImageIdentity,
        binding: crate::oci::StatefulBinding<'_>,
        envelope: Option<&Envelope>,
        now: u64,
    ) -> Result<Decision> {
        self.decide_oci_profile(subject, image, envelope, now, |evidence| {
            crate::oci::stateful_effect_evidence(evidence, image, binding)
        })
    }

    pub(crate) fn decide_isolated_oci_with_budget(
        &self,
        subject: String,
        image: &OciImageIdentity,
        envelope: &Envelope,
        now: u64,
        budget: &mut VerificationBudget,
    ) -> Result<Decision> {
        self.decide_oci_profile_with_budget(
            subject,
            image,
            Some(envelope),
            now,
            budget,
            |evidence| crate::oci::effect_evidence(evidence, image),
        )
    }

    fn decide_oci_profile(
        &self,
        subject: String,
        image: &OciImageIdentity,
        envelope: Option<&Envelope>,
        now: u64,
        effect_evidence: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value>,
    ) -> Result<Decision> {
        self.decide_oci_profile_with_budget(
            subject,
            image,
            envelope,
            now,
            &mut VerificationBudget::default(),
            effect_evidence,
        )
    }

    fn decide_oci_profile_with_budget(
        &self,
        subject: String,
        image: &OciImageIdentity,
        envelope: Option<&Envelope>,
        now: u64,
        budget: &mut VerificationBudget,
        effect_evidence: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value>,
    ) -> Result<Decision> {
        image.validate()?;
        let request = AdmissionRequest {
            subject: Subject {
                name: subject,
                sha256: crate::oci::subject_digest(image)?.to_owned(),
            },
            contract_sha256: self.contract_sha256.clone(),
            now,
        };
        let Some(envelope) = envelope else {
            return ow_admission::admit_missing(&self.policy, &request);
        };
        ow_admission::admit_with_budget(envelope, &self.policy, &request, budget, |verified| {
            let payload = effect_evidence(&verified.evidence)?;
            evaluate_release(
                &payload,
                &self.contract,
                &self.requirements,
                &request.subject.sha256,
                verified.issued_at,
            )
        })
    }

    pub fn decide_with_budget(
        &self,
        subject: Subject,
        envelope: Option<&Envelope>,
        now: u64,
        budget: &mut VerificationBudget,
    ) -> Result<Decision> {
        validate_sha256(&subject.sha256)?;
        let request = AdmissionRequest {
            subject,
            contract_sha256: self.contract_sha256.clone(),
            now,
        };
        let Some(envelope) = envelope else {
            return ow_admission::admit_missing(&self.policy, &request);
        };
        ow_admission::admit_with_budget(envelope, &self.policy, &request, budget, |verified| {
            evaluate_release(
                &verified.evidence,
                &self.contract,
                &self.requirements,
                &request.subject.sha256,
                verified.issued_at,
            )
        })
    }
}

pub fn unix_time() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
