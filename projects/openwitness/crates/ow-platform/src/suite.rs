//! Require separately bound evidence for every scenario in an operator's release suite.

use std::collections::{BTreeMap, btree_map::Entry};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ow_admission::{Decision, DecisionStatus, Envelope, Subject, VerificationBudget};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::release::ReleasePolicy;
use crate::{parse_json, read_text};

const SUITE_SCHEMA: &str = "openwitness.suite/v1";
const SUITE_DECISION_SCHEMA: &str = "openwitness.suite-decision/v1";
pub(crate) const MAX_SCENARIOS: usize = 64;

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
        let mut documents = BTreeMap::new();
        let suite_path = load_document(path, &mut documents)?;
        let config: SuiteConfig = parse_json(&documents[&suite_path]).context("invalid suite")?;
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
            input_paths: documents.into_keys().collect(),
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
        if let Some(id) = attestations
            .keys()
            .find(|id| !self.scenarios.contains_key(*id))
        {
            anyhow::bail!("attestation supplied for unknown scenario {id:?}");
        }

        let mut coverage = SuiteCoverage {
            required: self.scenarios.len(),
            supplied: attestations.len(),
            missing: self.scenarios.len() - attestations.len(),
            ..SuiteCoverage::default()
        };
        let mut scenarios = BTreeMap::new();
        let mut budget = VerificationBudget::default();
        for (id, policy) in &self.scenarios {
            let decision = policy
                .decide_with_budget(subject.clone(), attestations.get(id), now, &mut budget)
                .with_context(|| format!("decide suite scenario {id:?}"))?;
            match decision.status {
                DecisionStatus::Allow => coverage.allowed += 1,
                DecisionStatus::Deny => coverage.denied += 1,
                DecisionStatus::Review => coverage.review += 1,
            }
            scenarios.insert(id.clone(), decision);
        }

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
    documents: &mut BTreeMap<PathBuf, String>,
) -> Result<ReleasePolicy> {
    let contract = load_document(&parent.join(contract), documents)?;
    let policy = load_document(&parent.join(policy), documents)?;
    let requirements = load_document(&parent.join(requirements), documents)?;
    ReleasePolicy::from_contents(
        &documents[&contract],
        &documents[&policy],
        &documents[&requirements],
    )
}

fn load_document(path: &Path, documents: &mut BTreeMap<PathBuf, String>) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    if let Entry::Vacant(entry) = documents.entry(canonical.clone()) {
        let content =
            read_text(entry.key()).with_context(|| format!("read {}", entry.key().display()))?;
        entry.insert(content);
    }
    Ok(canonical)
}
