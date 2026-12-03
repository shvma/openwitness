//! CLI for offline, single-scenario release policy replay.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use ow_platform::{read_text, release::ReleasePolicy, replay, write_json};

#[derive(Args)]
pub(crate) struct PolicyFiles {
    #[arg(long)]
    contract: PathBuf,
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    requirements: PathBuf,
}

impl PolicyFiles {
    fn paths(&self) -> [&Path; 3] {
        [&self.contract, &self.policy, &self.requirements]
    }

    fn load(&self) -> Result<ReleasePolicy> {
        ReleasePolicy::load(&self.contract, &self.policy, &self.requirements)
    }
}

#[derive(Args)]
pub(crate) struct EvaluateArgs {
    #[command(flatten)]
    historical: PolicyFiles,
    #[command(flatten)]
    subject: super::SubjectArgs,
    #[arg(long)]
    attestation: PathBuf,
    /// Expected SHA-256 of the exact archived attestation bytes.
    #[arg(long)]
    attestation_sha256: String,
    /// Expected fingerprint obtained from the independently archived historical policy.
    #[arg(long)]
    historical_policy_sha256: String,
    /// Historical evaluation time in whole UNIX seconds.
    #[arg(long)]
    evaluated_at: u64,
    /// Optionally require the recomputation to match this archived decision JSON.
    #[arg(long)]
    recorded_decision: Option<PathBuf>,
    #[arg(long)]
    candidate_contract: Option<PathBuf>,
    #[arg(long)]
    candidate_policy: Option<PathBuf>,
    #[arg(long)]
    candidate_requirements: Option<PathBuf>,
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Validate a single-scenario policy and print its exact revision fingerprint.
    Fingerprint(PolicyFiles),
    /// Recompute an archived decision and optionally evaluate a candidate policy.
    Evaluate(Box<EvaluateArgs>),
}

pub(crate) fn run(command: Command) -> Result<u8> {
    match command {
        Command::Fingerprint(files) => println!("{}", replay::fingerprint(&files.load()?)),
        Command::Evaluate(arguments) => {
            let EvaluateArgs {
                historical,
                subject,
                attestation,
                attestation_sha256,
                historical_policy_sha256,
                evaluated_at,
                recorded_decision,
                candidate_contract,
                candidate_policy,
                candidate_requirements,
                output,
            } = *arguments;
            let candidate = match (candidate_contract, candidate_policy, candidate_requirements) {
                (Some(contract), Some(policy), Some(requirements)) => Some(PolicyFiles {
                    contract,
                    policy,
                    requirements,
                }),
                (None, None, None) => None,
                _ => bail!("candidate contract, policy and requirements must be supplied together"),
            };
            let mut paths = historical.paths().to_vec();
            paths.push(&attestation);
            paths.extend(recorded_decision.as_deref());
            paths.extend(subject.artifact.as_deref());
            if let Some(candidate) = &candidate {
                paths.extend(candidate.paths());
            }
            super::protect_output(output.as_deref(), &paths)?;
            let archived = recorded_decision.as_deref().map(super::load).transpose()?;
            let report = replay::evaluate(
                &historical.load()?,
                candidate
                    .as_ref()
                    .map(PolicyFiles::load)
                    .transpose()?
                    .as_ref(),
                replay::Inputs {
                    subject: subject.resolve()?,
                    attestation_text: &read_text(&attestation)?,
                    attestation_sha256: &attestation_sha256,
                    historical_policy_sha256: &historical_policy_sha256,
                    evaluated_at,
                    recorded_decision: archived.as_ref(),
                },
            )?;
            write_json(output.as_deref(), &report)?;
        }
    }
    Ok(0)
}
