//! Portable effect evidence, consumer requirements and file-backed integration helpers.

pub mod dispatch;
mod files;
pub mod gate;
pub mod incident_bundle;
mod kubernetes;
pub mod mcp_content;
pub mod mcp_security;
mod minimize;
pub mod oci;
pub mod oci_identity;
pub mod otel;
pub mod provenance;
pub mod provenance_http;
pub mod provenance_store;
pub mod release;
pub mod replay;
pub mod runtime;
pub mod suite;

pub use files::{
    create_new, digest_file, fetch, output_outside, publish, read_file_limited, read_text,
    write_json,
};
pub use kubernetes::kubernetes_pod_profile_sha256;
pub use minimize::{arguments_sha256, minimized_evidence};

use anyhow::{Context, Result, ensure};
use ow_admission::{Check, CheckStatus};
use ow_core::effects::{Contract, Observations, Verdict, evaluate_effects};
use ow_core::interface::{parse_strict, sha256_hex};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const EXECUTION_SCHEMA: &str = "openwitness.execution/v1";
const REQUIREMENTS_SCHEMA: &str = "openwitness.requirements/v1";
const RUN_CHECK: &str = "openwitness.run";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    pub schema: String,
    pub run_id: String,
    pub completed_at: u64,
    pub artifact_sha256: String,
    pub interface_sha256: String,
    pub scenario_sha256: String,
    pub configuration_sha256: String,
    pub observations_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub execution: Execution,
    /// Exact JSON captured by the runner, including its original representation.
    pub observations: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    pub schema: String,
    pub scenario_sha256: String,
    pub configuration_sha256: String,
    pub interface_sha256: Option<String>,
}

pub fn parse_json<T: DeserializeOwned>(text: &str) -> Result<T> {
    let value = parse_strict(text).map_err(anyhow::Error::msg)?;
    serde_json::from_value(value).context("invalid JSON document")
}

pub fn validate_sha256(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "expected a lowercase SHA-256 digest"
    );
    Ok(())
}

impl Execution {
    fn validate_artifact(&self, artifact_sha256: &str) -> Result<()> {
        ensure!(self.schema == EXECUTION_SCHEMA, "invalid execution schema");
        ensure!(self.completed_at != 0, "invalid capture completion time");
        for field in [
            &self.artifact_sha256,
            &self.interface_sha256,
            &self.configuration_sha256,
            &self.scenario_sha256,
            &self.observations_sha256,
        ] {
            validate_sha256(field)?;
        }
        ensure!(
            self.artifact_sha256 == artifact_sha256,
            "capture belongs to a different artifact"
        );
        Ok(())
    }

    pub fn verify(&self, observations: &str, artifact_sha256: &str) -> Result<Observations> {
        self.validate_artifact(artifact_sha256)?;
        ensure!(
            self.observations_sha256 == sha256_hex(observations.as_bytes()),
            "capture belongs to different observation bytes"
        );
        let observations = Observations::parse(observations)?;
        ensure!(
            self.run_id == observations.run_id,
            "capture belongs to a different run"
        );
        Ok(observations)
    }
}

impl Requirements {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == REQUIREMENTS_SCHEMA,
            "invalid requirements schema"
        );
        validate_sha256(&self.scenario_sha256)?;
        validate_sha256(&self.configuration_sha256)?;
        if let Some(digest) = &self.interface_sha256 {
            validate_sha256(digest)?;
        }
        Ok(())
    }

    fn matches(&self, execution: &Execution) -> bool {
        self.scenario_sha256 == execution.scenario_sha256
            && self.configuration_sha256 == execution.configuration_sha256
            && self
                .interface_sha256
                .as_ref()
                .is_none_or(|digest| digest == &execution.interface_sha256)
    }
}

fn status(verdict: Verdict) -> CheckStatus {
    match verdict {
        Verdict::Consistent => CheckStatus::Consistent,
        Verdict::Drift => CheckStatus::Drift,
        Verdict::Uncheckable => CheckStatus::Uncheckable,
    }
}

/// Re-evaluate authenticated payload data under the consumer's own requirements.
pub fn evaluate_release(
    payload: &serde_json::Value,
    contract: &Contract,
    requirements: &Requirements,
    artifact_sha256: &str,
    attested_completion: u64,
) -> Result<Vec<Check>> {
    requirements.validate()?;
    let (execution, observations) = if payload.get("schema").is_some() {
        minimize::restore(payload, contract, artifact_sha256)
            .context("invalid minimized evidence")?
    } else {
        let evidence: Evidence =
            serde_json::from_value(payload.clone()).context("invalid evidence")?;
        let observations = evidence
            .execution
            .verify(&evidence.observations, artifact_sha256)?;
        (evidence.execution, observations)
    };
    ensure!(
        execution.completed_at == attested_completion,
        "attestation time does not match the measurement completion"
    );
    let report = evaluate_effects(contract, &observations)?;
    let mut checks = Vec::with_capacity(report.checks.len() + 1);
    for check in report.checks {
        ensure!(check.id != RUN_CHECK, "reserved check ID {RUN_CHECK}");
        checks.push(Check {
            id: check.id.to_owned(),
            status: status(check.verdict),
        });
    }
    let run_status = if requirements.matches(&execution) {
        status(report.verdict)
    } else {
        CheckStatus::Drift
    };
    checks.push(Check {
        id: RUN_CHECK.to_owned(),
        status: run_status,
    });
    Ok(checks)
}

/// Compare evaluations only when they cover the same interface and scenario.
#[derive(Serialize)]
pub struct Comparison {
    pub schema: &'static str,
    pub comparable: bool,
    pub same_interface: bool,
    pub same_scenario: bool,
    pub same_configuration: bool,
    pub baseline_artifact_sha256: String,
    pub candidate_artifact_sha256: String,
    pub baseline: Verdict,
    pub candidate: Verdict,
    pub changed_checks: Vec<ChangedCheck>,
}

#[derive(Serialize)]
pub struct ChangedCheck {
    pub id: String,
    pub baseline: Verdict,
    pub candidate: Verdict,
}

pub fn compare(
    contract: &Contract,
    baseline: &Evidence,
    candidate: &Evidence,
) -> Result<Comparison> {
    fn observations(evidence: &Evidence) -> Result<Observations> {
        evidence
            .execution
            .verify(&evidence.observations, &evidence.execution.artifact_sha256)
    }
    let baseline_observations = observations(baseline)?;
    let candidate_observations = observations(candidate)?;
    let previous = evaluate_effects(contract, &baseline_observations)?;
    let current = evaluate_effects(contract, &candidate_observations)?;
    let same_interface =
        baseline.execution.interface_sha256 == candidate.execution.interface_sha256;
    let same_scenario = baseline.execution.scenario_sha256 == candidate.execution.scenario_sha256;
    let same_configuration =
        baseline.execution.configuration_sha256 == candidate.execution.configuration_sha256;
    let comparable = same_interface && same_scenario;
    let changed_checks = if comparable {
        previous
            .checks
            .into_iter()
            .zip(current.checks)
            .filter(|(before, after)| before.verdict != after.verdict)
            .map(|(before, after)| ChangedCheck {
                id: before.id.to_owned(),
                baseline: before.verdict,
                candidate: after.verdict,
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(Comparison {
        schema: "openwitness.comparison/v1",
        comparable,
        same_interface,
        same_scenario,
        same_configuration,
        baseline_artifact_sha256: baseline.execution.artifact_sha256.clone(),
        candidate_artifact_sha256: candidate.execution.artifact_sha256.clone(),
        baseline: previous.verdict,
        candidate: current.verdict,
        changed_checks,
    })
}
