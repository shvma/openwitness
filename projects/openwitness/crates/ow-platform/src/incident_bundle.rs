//! Portable, minimized summaries signed by a separate investigation exporter.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use ow_admission::{
    INCIDENT_BUNDLE_PAYLOAD_TYPE, public_key_hex, record_verifying_key_hex, sign_record,
    verify_record,
};
use ow_core::{
    effects::{Contract, Verdict, evaluate_effects},
    interface::sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::files::open_regular_file;
use crate::provenance::{self, ApprovalDecision, ApprovalStatus, Policy, VerifiedJournal};
use crate::{parse_json, validate_sha256};

const BUNDLE_SCHEMA: &str = "openwitness.incident-bundle/v1";
const MANIFEST_SCHEMA: &str = "openwitness.incident-manifest/v1";
const PROJECTION_SCHEMA: &str = "openwitness.incident-projection/v1";
const EXPORTER: &str = "incident-export";
const MAX_BUNDLE_BYTES: usize = 8 * 1024;
const MAX_SOURCE_ENTRIES: u64 = 4_096;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    projection: Projection,
    manifest: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    issuer: String,
    projection_sha256: String,
}

/// Indicates only whether the source journal contained a verified observer record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationCoverage {
    SignedRecordPresent,
    SignedRecordMissing,
}

#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Executed {
    pub approved: u32,
    pub denied: u32,
    pub unconfirmed: u32,
}

#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Unmatched {
    pub approved: u32,
    pub denied: u32,
}

/// The exporter's summary of a verified source journal. Source signature,
/// observation content, and effect verification require the original evidence.
#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    schema: String,
    pub artifact_sha256: String,
    pub checkpoint_sha256: String,
    pub head_sha256: String,
    pub policy_sha256: String,
    pub entry_count: u64,
    pub executed: Executed,
    pub unmatched: Unmatched,
    pub observation_coverage: ObservationCoverage,
}

impl Projection {
    fn from_journal(journal: VerifiedJournal) -> Self {
        let mut executed = Executed::default();
        let mut unmatched = Unmatched::default();
        for call in &journal.calls {
            match call.approval {
                ApprovalStatus::Approved => executed.approved += 1,
                ApprovalStatus::Denied => executed.denied += 1,
                ApprovalStatus::Unconfirmed => executed.unconfirmed += 1,
            }
        }
        for approval in journal.unmatched_approvals() {
            match approval.decision {
                ApprovalDecision::Approved => unmatched.approved += 1,
                ApprovalDecision::Denied => unmatched.denied += 1,
            }
        }
        let observation_coverage = if journal.observations_sha256.is_some() {
            ObservationCoverage::SignedRecordPresent
        } else {
            ObservationCoverage::SignedRecordMissing
        };
        Self {
            schema: PROJECTION_SCHEMA.into(),
            artifact_sha256: journal.artifact_sha256,
            checkpoint_sha256: journal.checkpoint_sha256,
            head_sha256: journal.head_sha256,
            policy_sha256: journal.policy_sha256,
            entry_count: journal.entry_count,
            executed,
            unmatched,
            observation_coverage,
        }
    }

    fn validate(&self, require_observation: bool) -> Result<()> {
        ensure!(
            self.schema == PROJECTION_SCHEMA,
            "invalid incident projection schema"
        );
        for digest in [
            &self.artifact_sha256,
            &self.checkpoint_sha256,
            &self.head_sha256,
            &self.policy_sha256,
        ] {
            validate_sha256(digest).context("invalid incident source digest")?;
        }
        let observed = self.observation_coverage == ObservationCoverage::SignedRecordPresent;
        ensure!(
            observed || !require_observation,
            "incident source has no signed observation record"
        );
        // Every journal has one session start. An executed call with a decision
        // accounts for two records, and unmatched decisions account for one each.
        let entries = 1
            + 2 * u64::from(self.executed.approved)
            + 2 * u64::from(self.executed.denied)
            + u64::from(self.executed.unconfirmed)
            + u64::from(self.unmatched.approved)
            + u64::from(self.unmatched.denied)
            + u64::from(observed);
        ensure!(
            self.entry_count == entries && entries <= MAX_SOURCE_ENTRIES,
            "incident projection counters do not cover the source entry count"
        );
        Ok(())
    }
}

/// Verify the source against an independently obtained checkpoint pin and sign
/// its minimized projection with a distinct key. Returns compact JSON.
pub fn export(
    journal: &str,
    checkpoint: &str,
    checkpoint_sha256: &str,
    policy: &Policy,
    exporter_private_key: &str,
    require_observation: bool,
) -> Result<String> {
    let verified = provenance::verify(journal, checkpoint, checkpoint_sha256, policy)?;
    let exporter_key = public_key_hex(exporter_private_key)?;
    for issuer in policy.issuers.values() {
        ensure!(
            record_verifying_key_hex(&issuer.public_key)? != exporter_key,
            "incident exporter must use a key distinct from the source issuers"
        );
    }
    let projection = Projection::from_journal(verified);
    projection.validate(require_observation)?;
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        issuer: EXPORTER.into(),
        projection_sha256: sha256_hex(&serde_json::to_vec(&projection)?),
    };
    let signed = sign_record(
        INCIDENT_BUNDLE_PAYLOAD_TYPE,
        &serde_json::to_vec(&manifest)?,
        EXPORTER,
        exporter_private_key,
    )?;
    Ok(serde_json::to_string(&Bundle {
        schema: BUNDLE_SCHEMA.into(),
        projection,
        manifest: serde_json::to_value(signed)?,
    })?)
}

/// Verify exact bundle bytes and the exporter's manifest using independent
/// trust inputs. The returned projection is an exporter assertion about the
/// original records, which must be obtained separately for source verification.
pub fn verify(
    text: &str,
    bundle_sha256: &str,
    exporter_public_key: &str,
    require_observation: bool,
) -> Result<Projection> {
    ensure!(
        text.len() <= MAX_BUNDLE_BYTES,
        "incident bundle exceeds byte limit"
    );
    validate_sha256(bundle_sha256).context("invalid expected incident bundle digest")?;
    ensure!(
        sha256_hex(text.as_bytes()) == bundle_sha256,
        "incident bundle does not match the independent digest"
    );
    let bundle: Bundle = parse_json(text).context("invalid incident bundle")?;
    ensure!(
        bundle.schema == BUNDLE_SCHEMA,
        "invalid incident bundle schema"
    );
    let (envelope, manifest): (_, Manifest) = provenance::read_record(
        &serde_json::to_string(&bundle.manifest)?,
        INCIDENT_BUNDLE_PAYLOAD_TYPE,
    )?;
    verify_record(
        &envelope,
        INCIDENT_BUNDLE_PAYLOAD_TYPE,
        EXPORTER,
        exporter_public_key,
    )?;
    ensure!(
        manifest.schema == MANIFEST_SCHEMA && manifest.issuer == EXPORTER,
        "invalid incident manifest identity or schema"
    );
    ensure!(
        sha256_hex(&serde_json::to_vec(&bundle.projection)?) == manifest.projection_sha256,
        "incident projection does not match the signed manifest"
    );
    bundle.projection.validate(require_observation)?;
    Ok(bundle.projection)
}

/// Read a bounded bundle file and verify its projection.
pub fn verify_file(
    path: &Path,
    bundle_sha256: &str,
    exporter_public_key: &str,
    require_observation: bool,
) -> Result<Projection> {
    let mut text = String::new();
    open_regular_file(path, "a regular incident bundle file")?
        .take(MAX_BUNDLE_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .context("read incident bundle")?;
    verify(
        &text,
        bundle_sha256,
        exporter_public_key,
        require_observation,
    )
}

/// Recompute the public projection from independently pinned original materials.
/// If observations are supplied, verify their bytes and call bindings before
/// evaluating the consumer's effect contract.
pub fn verify_sources(
    projection: &Projection,
    journal: &str,
    checkpoint: &str,
    checkpoint_sha256: &str,
    policy: &Policy,
    observations: Option<(&Contract, &str)>,
) -> Result<Option<Verdict>> {
    let source = provenance::verify(journal, checkpoint, checkpoint_sha256, policy)?;
    let verdict = observations
        .map(|(contract, raw)| {
            let (observed, _) = crate::runtime::verify_observed_calls(&source, raw)?;
            Ok::<_, anyhow::Error>(evaluate_effects(contract, &observed)?.verdict)
        })
        .transpose()?;
    ensure!(
        Projection::from_journal(source) == *projection,
        "incident projection differs from the independently verified source journal"
    );
    Ok(verdict)
}
