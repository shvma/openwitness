//! Require separately bound evidence for every scenario in an operator's release suite.

use std::collections::{BTreeMap, btree_map::Entry};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ow_admission::{Decision, DecisionStatus, Envelope, Subject, VerificationBudget};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::release::ReleasePolicy;
use crate::{files::ReadBudget, oci_identity::OciImageIdentity, parse_json, read_text};

const SUITE_SCHEMA: &str = "openwitness.suite/v1";
const SUITE_DECISION_SCHEMA: &str = "openwitness.suite-decision/v1";
const ATTESTATIONS_SCHEMA: &str = "openwitness.suite-attestations/v1";
pub(crate) const MAX_SCENARIOS: usize = 64;
pub(crate) const MAX_ATTESTATIONS_BYTES: usize = 32 * 1024 * 1024;
const MAX_REPLAY_SOURCE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteConfig {
    schema: String,
    scenarios: Vec<ScenarioConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioConfig {
    id: String,
    contract: PathBuf,
    policy: PathBuf,
    requirements: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteAttestations {
    schema: String,
    attestations: BTreeMap<String, Envelope>,
}

/// Read a suite attestation archive for qualification or historical replay.
pub fn parse_attestations(text: &str) -> Result<BTreeMap<String, Envelope>> {
    ensure!(
        text.len() <= MAX_ATTESTATIONS_BYTES,
        "suite attestations exceed byte limit"
    );
    ensure!(
        text.trim_start().starts_with('{'),
        "suite attestations must be a JSON object"
    );
    let archive: SuiteAttestations = parse_json(text).context("invalid suite attestations")?;
    ensure!(
        archive.schema == ATTESTATIONS_SCHEMA,
        "invalid suite attestations schema"
    );
    ensure!(
        archive.attestations.len() <= MAX_SCENARIOS,
        "too many supplied scenarios"
    );
    for id in archive.attestations.keys() {
        ensure!(valid_id(id), "invalid scenario ID {id:?}");
    }
    Ok(archive.attestations)
}

pub struct SuitePolicy {
    scenarios: BTreeMap<String, ReleasePolicy>,
    input_paths: Vec<PathBuf>,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuiteDecision {
    pub schema: String,
    pub status: DecisionStatus,
    pub subject: Subject,
    pub suite_sha256: String,
    pub scenarios: BTreeMap<String, Decision>,
    pub coverage: SuiteCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuiteCoverage {
    pub required: usize,
    pub supplied: usize,
    pub allowed: usize,
    pub denied: usize,
    pub review: usize,
    /// Missing evidence is counted separately from its review or deny decision.
    pub missing: usize,
}

impl SuitePolicy {
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_with_budget(path, None)
    }

    /// Load a suite with a byte budget charged for every source file reference.
    pub fn load_for_replay(path: &Path) -> Result<Self> {
        let mut budget = ReadBudget::new(MAX_REPLAY_SOURCE_BYTES, 1 + MAX_SCENARIOS * 3);
        Self::load_with_budget(path, Some(&mut budget))
    }

    pub(crate) fn load_with_budget(path: &Path, budget: Option<&mut ReadBudget>) -> Result<Self> {
        let mut documents = SuiteDocuments {
            contents: BTreeMap::new(),
            budget,
        };
        let suite_path = load_document(path, &mut documents)?;
        let config: SuiteConfig =
            parse_json(&documents.contents[&suite_path]).context("invalid suite")?;
        ensure!(config.schema == SUITE_SCHEMA, "invalid suite schema");
        ensure!(
            (1..=MAX_SCENARIOS).contains(&config.scenarios.len()),
            "suite must require between 1 and {MAX_SCENARIOS} scenarios"
        );

        let parent = suite_path.parent().unwrap_or_else(|| Path::new("."));
        let mut scenarios = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for scenario in config.scenarios {
            let id = scenario.id;
            ensure!(valid_id(&id), "invalid scenario ID {id:?}");
            ensure!(!scenarios.contains_key(&id), "duplicate scenario ID {id:?}");
            let policy = load_scenario(
                parent,
                &scenario.contract,
                &scenario.policy,
                &scenario.requirements,
                &mut documents,
            )
            .with_context(|| format!("load suite scenario {id:?}"))?;
            let (scenario_hash, configuration_hash) = policy.capture_binding();
            let binding = (scenario_hash.to_owned(), configuration_hash.to_owned());
            if let Some(previous) = bindings.insert(binding, id.clone()) {
                anyhow::bail!("scenarios {previous:?} and {id:?} share one capture binding");
            }
            scenarios.insert(id, policy);
        }

        // Paths and array order are packaging details. The effective policy is the
        // mapping of scenario IDs to their exact loaded component hashes.
        let revisions: BTreeMap<_, _> = scenarios
            .iter()
            .map(|(id, policy)| (id, policy.revision_sha256()))
            .collect();
        let sha256 = sha256_hex(&serde_json::to_vec(&(SUITE_SCHEMA, revisions))?);
        Ok(Self {
            scenarios,
            input_paths: documents.contents.into_keys().collect(),
            sha256,
        })
    }

    pub fn input_paths(&self) -> &[PathBuf] {
        &self.input_paths
    }

    pub(crate) fn revision_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn decide(
        &self,
        subject: Subject,
        attestations: &BTreeMap<String, Envelope>,
        now: u64,
    ) -> Result<SuiteDecision> {
        self.validate_attestations(attestations)?;
        self.decide_retained(subject, attestations, now)
    }

    pub(crate) fn validate_attestations(
        &self,
        attestations: &BTreeMap<String, Envelope>,
    ) -> Result<()> {
        if let Some(id) = attestations
            .keys()
            .find(|id| !self.scenarios.contains_key(*id))
        {
            anyhow::bail!("attestation supplied for unknown scenario {id:?}");
        }
        Ok(())
    }

    /// Evaluate only evidence keyed to a scenario still present in this suite.
    /// Callers must validate the archive against the historical suite first.
    pub(crate) fn decide_retained(
        &self,
        subject: Subject,
        attestations: &BTreeMap<String, Envelope>,
        now: u64,
    ) -> Result<SuiteDecision> {
        let mut budget = VerificationBudget::default();
        self.decide_scenarios(subject, attestations, |subject, policy, evidence| {
            policy.decide_with_budget(subject.clone(), evidence, now, &mut budget)
        })
    }

    pub(crate) fn decide_isolated_oci_with_budget(
        &self,
        name: String,
        image: &OciImageIdentity,
        attestations: &BTreeMap<String, Envelope>,
        now: u64,
        budget: &mut VerificationBudget,
    ) -> Result<SuiteDecision> {
        let subject = Subject {
            name,
            sha256: crate::oci::subject_digest(image)?.to_owned(),
        };
        self.decide_scenarios(subject, attestations, |subject, policy, evidence| {
            policy.decide_isolated_oci_with_budget(
                subject.name.clone(),
                image,
                evidence,
                now,
                budget,
            )
        })
    }

    fn decide_scenarios(
        &self,
        subject: Subject,
        attestations: &BTreeMap<String, Envelope>,
        mut decide: impl FnMut(&Subject, &ReleasePolicy, Option<&Envelope>) -> Result<Decision>,
    ) -> Result<SuiteDecision> {
        let mut coverage = SuiteCoverage {
            required: self.scenarios.len(),
            ..SuiteCoverage::default()
        };
        let mut scenarios = BTreeMap::new();
        for (id, policy) in &self.scenarios {
            let evidence = attestations.get(id);
            coverage.supplied += usize::from(evidence.is_some());
            let decision = decide(&subject, policy, evidence)
                .with_context(|| format!("decide suite scenario {id:?}"))?;
            match decision.status {
                DecisionStatus::Allow => coverage.allowed += 1,
                DecisionStatus::Deny => coverage.denied += 1,
                DecisionStatus::Review => coverage.review += 1,
            }
            scenarios.insert(id.clone(), decision);
        }
        coverage.missing = coverage.required - coverage.supplied;

        let status = if coverage.denied > 0 {
            DecisionStatus::Deny
        } else if coverage.review > 0 {
            DecisionStatus::Review
        } else {
            DecisionStatus::Allow
        };
        Ok(SuiteDecision {
            schema: SUITE_DECISION_SCHEMA.to_owned(),
            status,
            subject,
            suite_sha256: self.sha256.clone(),
            scenarios,
            coverage,
            evaluated_at: None,
        })
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn load_scenario(
    parent: &Path,
    contract: &Path,
    policy: &Path,
    requirements: &Path,
    documents: &mut SuiteDocuments<'_>,
) -> Result<ReleasePolicy> {
    let contract = load_document(&parent.join(contract), documents)?;
    let policy = load_document(&parent.join(policy), documents)?;
    let requirements = load_document(&parent.join(requirements), documents)?;
    ReleasePolicy::from_contents(
        &documents.contents[&contract],
        &documents.contents[&policy],
        &documents.contents[&requirements],
    )
}

struct SuiteDocuments<'a> {
    contents: BTreeMap<PathBuf, String>,
    budget: Option<&'a mut ReadBudget>,
}

fn load_document(path: &Path, documents: &mut SuiteDocuments<'_>) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    match documents.contents.entry(canonical.clone()) {
        Entry::Occupied(entry) => {
            if let Some(budget) = &mut documents.budget {
                budget.charge_reference(entry.get().len())?;
            }
        }
        Entry::Vacant(entry) => {
            let content = match &mut documents.budget {
                Some(budget) => budget.read_text(entry.key())?,
                None => read_text(entry.key())
                    .with_context(|| format!("read {}", entry.key().display()))?,
            };
            entry.insert(content);
        }
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_budget_charges_cached_references_without_rereading() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let shared = directory.path().join("shared.json");
        let other = directory.path().join("other.json");
        std::fs::write(&shared, b"1234")?;
        std::fs::write(&other, b"12")?;
        let mut budget = ReadBudget::new(9, 4);
        let mut documents = SuiteDocuments {
            contents: BTreeMap::new(),
            budget: Some(&mut budget),
        };
        let cached = load_document(&shared, &mut documents)?;
        std::fs::write(&shared, b"changed on disk")?;
        assert_eq!(
            cached,
            load_document(&directory.path().join("./shared.json"), &mut documents)?
        );
        assert_eq!(documents.contents[&cached], "1234");
        assert!(load_document(&shared, &mut documents).is_err());
        assert!(load_document(&other, &mut documents).is_err());
        assert_eq!(documents.contents.len(), 1);
        documents.budget.as_mut().unwrap().charge_reference(1)?;
        assert!(
            documents
                .budget
                .as_mut()
                .unwrap()
                .charge_reference(1)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn archived_attestations_require_an_unambiguous_object_and_schema() {
        assert!(
            parse_attestations(
                r#"{"schema":"openwitness.suite-attestations/v1","attestations":{}}"#
            )
            .is_ok()
        );
        for invalid in [
            r#"["openwitness.suite-attestations/v1",{}]"#,
            r#"{"schema":"other","attestations":{}}"#,
            r#"{"schema":"openwitness.suite-attestations/v1","attestations":{"a":{"payloadType":"x","payload":"","signatures":[]},"a":{"payloadType":"x","payload":"","signatures":[]}}}"#,
        ] {
            assert!(parse_attestations(invalid).is_err());
        }
    }
}
