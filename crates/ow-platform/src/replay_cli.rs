//! CLI for offline replay of release decisions.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand};
use ow_platform::{read_text, release::ReleasePolicy, replay, suite::SuitePolicy, write_json};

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

#[derive(Args)]
pub(crate) struct SuiteEvaluateArgs {
    /// Historical suite and its referenced policy files.
    #[arg(long)]
    suite: PathBuf,
    #[command(flatten)]
    subject: super::SubjectArgs,
    /// Exact archived suite-attestations JSON.
    #[arg(long)]
    attestations: PathBuf,
    /// Expected SHA-256 of the archived evidence file.
    #[arg(long)]
    attestations_sha256: String,
    /// Expected fingerprint of the independently archived historical suite.
    #[arg(long)]
    historical_suite_sha256: String,
    /// Historical evaluation time in whole UNIX seconds.
    #[arg(long)]
    evaluated_at: u64,
    /// Require the recomputation to match this archived qualification decision.
    #[arg(long)]
    recorded_decision: Option<PathBuf>,
    #[arg(long)]
    candidate_suite: Option<PathBuf>,
    /// Write the report and exit 3 if decisions or required scenarios change.
    #[arg(long, requires = "candidate_suite")]
    require_same_decisions: bool,
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Validate a single-scenario policy and print its exact revision fingerprint.
    Fingerprint(PolicyFiles),
    /// Recompute an archived decision and optionally evaluate a candidate policy.
    Evaluate(Box<EvaluateArgs>),
    /// Validate a suite and print the fingerprint of its loaded policies.
    SuiteFingerprint {
        #[arg(long)]
        suite: PathBuf,
    },
    /// Recompute an archived suite decision and optionally compare a candidate suite.
    SuiteEvaluate(Box<SuiteEvaluateArgs>),
}

pub(crate) fn run(command: Command) -> Result<u8> {
    match command {
        Command::Fingerprint(files) => println!("{}", replay::fingerprint(&files.load()?)),
        Command::SuiteFingerprint { suite } => {
            println!(
                "{}",
                replay::suite_fingerprint(&SuitePolicy::load_for_replay(&suite)?)
            );
        }
        Command::SuiteEvaluate(arguments) => return evaluate_suite(*arguments),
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

fn evaluate_suite(arguments: SuiteEvaluateArgs) -> Result<u8> {
    let SuiteEvaluateArgs {
        suite,
        subject,
        attestations,
        attestations_sha256,
        historical_suite_sha256,
        evaluated_at,
        recorded_decision,
        candidate_suite,
        require_same_decisions,
        output,
    } = arguments;
    let historical = SuitePolicy::load_for_replay(&suite)?;
    let candidate = candidate_suite
        .as_deref()
        .map(SuitePolicy::load_for_replay)
        .transpose()?;

    let mut inputs = vec![suite.as_path(), attestations.as_path()];
    inputs.extend(subject.artifact.as_deref());
    inputs.extend(recorded_decision.as_deref());
    inputs.extend(historical.input_paths().iter().map(PathBuf::as_path));
    inputs.extend(candidate_suite.as_deref());
    if let Some(candidate) = &candidate {
        inputs.extend(candidate.input_paths().iter().map(PathBuf::as_path));
    }
    super::protect_output(output.as_deref(), &inputs)?;
    if let Some(path) = &output {
        match path.symlink_metadata() {
            Ok(metadata) => ensure!(
                metadata.is_file(),
                "suite replay output must be a regular file"
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    let archived = recorded_decision.as_deref().map(super::load).transpose()?;
    let report = replay::evaluate_suite(
        &historical,
        candidate.as_ref(),
        replay::SuiteInputs {
            subject: subject.resolve()?,
            attestations_text: &read_text(&attestations)?,
            attestations_sha256: &attestations_sha256,
            historical_suite_sha256: &historical_suite_sha256,
            evaluated_at,
            recorded_decision: archived.as_ref(),
        },
    )?;
    write_json(output.as_deref(), &report)?;
    Ok(if require_same_decisions && report.decisions_changed() {
        3
    } else {
        0
    })
}
