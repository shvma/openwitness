use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use ow_admission::{DecisionStatus, Envelope, Subject};
use ow_core::effects::{Contract, Observations, Verdict, evaluate, evaluate_effects};
use ow_core::interface::sha256_hex;
use ow_platform::gate::{self, ReleasePolicy, unix_time};
use ow_platform::suite::{SuitePolicy, parse_attestations};
use ow_platform::{
    Evidence, compare, digest_file, minimized_evidence, parse_json, read_text, runtime, write_json,
};

mod dispatch_cli;
mod history;
mod history_cli;
mod incident_bundle_cli;
mod mcp_http;
mod oci_cli;
mod provenance_cli;
mod replay_cli;
mod skill_trust_cli;
mod terminal;

#[derive(Parser)]
#[command(
    name = "openwitness",
    version,
    about = "Check, publish and admit MCP tool effects"
)]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Inspect, issue and verify OCI-bound effect evidence for the isolated Docker runner.
    Oci {
        #[command(subcommand)]
        operation: Box<oci_cli::Operation>,
    },
    /// Sign a one-call execution permit or read a durable dispatch receipt.
    Dispatch {
        #[command(subcommand)]
        operation: dispatch_cli::Operation,
    },
    /// Attest to and admit a release based on a bounded resource history.
    History {
        #[command(subcommand)]
        operation: history_cli::Operation,
    },
    /// Export or verify a minimized, separately signed investigation bundle.
    IncidentBundle {
        #[command(subcommand)]
        operation: incident_bundle_cli::Operation,
    },
    /// Recompute signed-evidence decisions offline and compare policy revisions.
    Replay {
        #[command(subcommand)]
        command: replay_cli::Command,
    },
    /// Connect a local stdio harness to a loopback MCP 2026-07-28 HTTP service.
    McpHttp(mcp_http::Args),
    /// Check terminal output from an explicitly launched command before publication.
    Terminal(terminal::Args),
    /// Verify or stage the exact approved contents of an agent skill.
    SkillTrust {
        #[command(subcommand)]
        operation: skill_trust_cli::Operation,
    },
    /// Evaluate captured observations against a contract.
    Verify {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Generate a new Ed25519 signing key and public key.
    Keygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Sign the capture, exact contract and artifact identity as an in-toto statement.
    Issue {
        #[arg(long)]
        contract: PathBuf,
        #[command(flatten)]
        capture: CaptureFiles,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long, default_value_t = 86400)]
        ttl_seconds: u64,
        /// Include full call arguments and snapshots in the signed evidence.
        #[arg(long)]
        include_full_evidence: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify signed evidence and decide whether to admit the subject.
    Admit {
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[command(flatten)]
        subject: SubjectArgs,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        requirements: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Decide whether a release passed every required effect scenario.
    Qualify {
        #[arg(long)]
        suite: PathBuf,
        #[arg(long)]
        attestations: Option<PathBuf>,
        #[command(flatten)]
        subject: SubjectArgs,
        /// Include the actual evaluation time in the decision for later replay.
        #[arg(long)]
        record_evaluation_time: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Serve the admission decision API for a gateway.
    Serve {
        #[arg(long)]
        catalog: PathBuf,
        /// Require this exact catalog fingerprint at startup and after reload.
        #[arg(long)]
        expected_catalog_sha256: Option<String>,
        #[arg(long, default_value = "127.0.0.1:8089")]
        listen: SocketAddr,
        /// Permit a non-loopback listener behind an operator-managed access boundary.
        #[arg(long)]
        allow_non_loopback: bool,
        /// Expose fixed-cardinality counters and latency at /metrics.
        #[arg(long)]
        metrics: bool,
    },
    /// Validate a local admission catalog and print its fingerprint.
    CatalogFingerprint {
        #[arg(long)]
        catalog: PathBuf,
    },
    /// Print the fingerprint of a server-defaulted Kubernetes Pod spec.
    KubernetesPodProfile {
        #[arg(long)]
        pod: PathBuf,
    },
    /// Compare the outcome of two visits to the same interface and scenario.
    Compare {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        baseline_capture: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        candidate_capture: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Sign and verify a role-bound session journal.
    Provenance {
        #[command(subcommand)]
        operation: provenance_cli::Operation,
    },
    /// Combine explicitly correlated execution, policy and outcome evidence.
    Trace {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        bindings: PathBuf,
        #[arg(long)]
        openshell: Option<PathBuf>,
        #[arg(long)]
        appa: Option<PathBuf>,
        #[arg(long)]
        appa_replay: Option<PathBuf>,
        /// Correlate explicitly bound spans from an OTLP/JSON traces export.
        #[arg(long)]
        otlp: Option<PathBuf>,
        #[command(flatten)]
        provenance: provenance_cli::TraceArgs,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Store and fetch portable envelopes by content digest.
    Registry {
        #[arg(long)]
        store: PathBuf,
        #[command(subcommand)]
        command: RegistryOperation,
    },
}

#[derive(Args)]
struct CaptureFiles {
    #[arg(long)]
    observations: PathBuf,
    #[arg(long)]
    capture: PathBuf,
}

#[derive(Args)]
struct SubjectArgs {
    #[arg(
        long,
        required_unless_present = "artifact_sha256",
        conflicts_with = "artifact_sha256"
    )]
    artifact: Option<PathBuf>,
    #[arg(long)]
    artifact_sha256: Option<String>,
    #[arg(long)]
    subject: String,
}

impl SubjectArgs {
    fn resolve(self) -> Result<Subject> {
        let sha256 = match self.artifact {
            Some(path) => digest_file(&path)?,
            None => self.artifact_sha256.context("missing artifact identity")?,
        };
        Ok(Subject {
            name: self.subject,
            sha256,
        })
    }
}

#[derive(Subcommand)]
enum RegistryOperation {
    /// Publish an envelope and print its SHA-256 digest.
    Publish { attestation: PathBuf },
    /// Fetch an exact envelope and verify its content digest.
    Fetch {
        sha256: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    parse_json(&read_text(path)?).with_context(|| format!("parse {}", path.display()))
}

fn protect_output(output: Option<&Path>, inputs: &[&Path]) -> Result<()> {
    if let Some(output) = output {
        let output_target = output.canonicalize().ok();
        for input in inputs {
            let same_target = output_target
                .as_ref()
                .is_some_and(|target| input.canonicalize().ok().as_ref() == Some(target));
            ensure!(
                output != *input && !same_target,
                "output would overwrite an input file"
            );
        }
    }
    Ok(())
}

fn evidence(observations: &Path, capture: &Path) -> Result<Evidence> {
    Ok(Evidence {
        execution: load(capture)?,
        observations: read_text(observations)?,
    })
}

fn verdict_exit(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Consistent => 0,
        Verdict::Drift => 3,
        Verdict::Uncheckable => 4,
    }
}

fn decision_exit(status: DecisionStatus) -> u8 {
    match status {
        DecisionStatus::Allow => 0,
        DecisionStatus::Deny => 3,
        DecisionStatus::Review => 4,
    }
}

fn run(command: Operation) -> Result<u8> {
    match command {
        Operation::Oci { operation } => oci_cli::run(*operation),
        Operation::Dispatch { operation } => dispatch_cli::run(operation),
        Operation::History { operation } => history_cli::run(operation),
        Operation::IncidentBundle { operation } => incident_bundle_cli::run(operation),
        Operation::Replay { command } => replay_cli::run(command),
        Operation::McpHttp(args) => mcp_http::run(args),
        Operation::Terminal(args) => terminal::run(args),
        Operation::SkillTrust { operation } => skill_trust_cli::run(operation),
        Operation::Verify {
            contract,
            observations,
            output,
        } => {
            protect_output(output.as_deref(), &[&contract, &observations])?;
            let contract = Contract::parse(&read_text(&contract)?)?;
            let observations = Observations::parse(&read_text(&observations)?)?;
            let report = evaluate(&contract, &observations)?;
            write_json(output.as_deref(), &report)?;
            Ok(verdict_exit(report.verdict))
        }
        Operation::Keygen {
            private_key,
            public_key,
        } => {
            ensure!(private_key != public_key, "key paths must be different");
            let (private, public) = ow_admission::generate_keypair()?;
            ow_platform::create_new(&private_key, &private)?;
            if let Err(error) = ow_platform::create_new(&public_key, &public) {
                let _ = std::fs::remove_file(&private_key);
                return Err(error);
            }
            Ok(0)
        }
        Operation::Issue {
            contract,
            capture,
            artifact,
            subject,
            issuer,
            private_key,
            ttl_seconds,
            include_full_evidence,
            output,
        } => {
            protect_output(
                output.as_deref(),
                &[
                    &contract,
                    &capture.observations,
                    &capture.capture,
                    &artifact,
                    &private_key,
                ],
            )?;
            let contract_text = read_text(&contract)?;
            let contract = Contract::parse(&contract_text)?;
            let evidence = evidence(&capture.observations, &capture.capture)?;
            let artifact_sha256 = digest_file(&artifact)?;
            let observations = evidence
                .execution
                .verify(&evidence.observations, &artifact_sha256)?;
            let issued_at = evidence.execution.completed_at;
            ensure!(
                issued_at <= unix_time()?,
                "capture completion time is in the future"
            );
            let expires_at = issued_at.checked_add(ttl_seconds).context("TTL overflow")?;
            let payload = if include_full_evidence {
                evaluate_effects(&contract, &observations)?;
                serde_json::to_value(evidence)?
            } else {
                minimized_evidence(evidence.execution, &observations, &contract)?
            };
            let envelope = ow_admission::issue(
                &issuer,
                read_text(&private_key)?.trim(),
                Subject {
                    name: subject,
                    sha256: artifact_sha256,
                },
                &sha256_hex(contract_text.as_bytes()),
                issued_at,
                expires_at,
                payload,
            )?;
            write_json(output.as_deref(), &envelope)?;
            Ok(0)
        }
        Operation::Admit {
            attestation,
            contract,
            subject,
            policy,
            requirements,
            output,
        } => {
            let mut inputs = vec![attestation.as_path(), &contract, &policy, &requirements];
            inputs.extend(subject.artifact.as_deref());
            protect_output(output.as_deref(), &inputs)?;
            let policy = ReleasePolicy::load(&contract, &policy, &requirements)?;
            let envelope: Option<Envelope> = attestation
                .try_exists()?
                .then(|| load(&attestation))
                .transpose()?;
            let decision = policy.decide(subject.resolve()?, envelope.as_ref(), unix_time()?)?;
            write_json(output.as_deref(), &decision)?;
            Ok(decision_exit(decision.status))
        }
        Operation::Qualify {
            suite,
            attestations,
            subject,
            record_evaluation_time,
            output,
        } => {
            let policy = SuitePolicy::load(&suite)?;
            let mut inputs: Vec<&Path> =
                policy.input_paths().iter().map(PathBuf::as_path).collect();
            inputs.push(&suite);
            inputs.extend(attestations.as_deref());
            inputs.extend(subject.artifact.as_deref());
            protect_output(output.as_deref(), &inputs)?;
            let envelopes = match attestations {
                Some(path) => parse_attestations(&read_text(&path)?)
                    .with_context(|| format!("parse {}", path.display()))?,
                None => BTreeMap::new(),
            };
            let subject = subject.resolve()?;
            let evaluated_at = unix_time()?;
            let mut decision = policy.decide(subject, &envelopes, evaluated_at)?;
            if record_evaluation_time {
                decision.evaluated_at = Some(evaluated_at);
            }
            write_json(output.as_deref(), &decision)?;
            Ok(decision_exit(decision.status))
        }
        Operation::Serve {
            catalog,
            expected_catalog_sha256,
            listen,
            allow_non_loopback,
            metrics,
        } => {
            gate::serve_with_metrics(
                &catalog,
                listen,
                allow_non_loopback,
                expected_catalog_sha256.as_deref(),
                metrics,
            )?;
            Ok(0)
        }
        Operation::CatalogFingerprint { catalog } => {
            println!("{}", gate::catalog_fingerprint(&catalog)?);
            Ok(0)
        }
        Operation::KubernetesPodProfile { pod } => {
            println!(
                "{}",
                ow_platform::kubernetes_pod_profile_sha256(&read_text(&pod)?)?
            );
            Ok(0)
        }
        Operation::Compare {
            contract,
            baseline,
            baseline_capture,
            candidate,
            candidate_capture,
            output,
        } => {
            protect_output(
                output.as_deref(),
                &[
                    &contract,
                    &baseline,
                    &baseline_capture,
                    &candidate,
                    &candidate_capture,
                ],
            )?;
            let contract = Contract::parse(&read_text(&contract)?)?;
            let baseline = evidence(&baseline, &baseline_capture)?;
            let candidate = evidence(&candidate, &candidate_capture)?;
            let comparison = compare(&contract, &baseline, &candidate)?;
            write_json(output.as_deref(), &comparison)?;
            Ok(if comparison.comparable {
                verdict_exit(comparison.candidate)
            } else {
                4
            })
        }
        Operation::Provenance { operation } => provenance_cli::run(operation),
        Operation::Trace {
            contract,
            observations,
            bindings,
            openshell,
            appa,
            appa_replay,
            otlp,
            provenance,
            output,
        } => {
            let mut inputs = vec![contract.as_path(), &observations, &bindings];
            inputs.extend(
                [
                    openshell.as_deref(),
                    appa.as_deref(),
                    appa_replay.as_deref(),
                    otlp.as_deref(),
                ]
                .into_iter()
                .flatten(),
            );
            inputs.extend(provenance.paths());
            let output = provenance.report_output(output)?;
            protect_output(output.as_deref(), &inputs)?;
            let verified = provenance.verify()?;
            let contract = Contract::parse(&read_text(&contract)?)?;
            let raw_observations = read_text(&observations)?;
            let bindings = load(&bindings)?;
            let openshell = openshell.as_deref().map(read_text).transpose()?;
            let appa = appa.as_deref().map(read_text).transpose()?;
            let replay = appa_replay.as_deref().map(read_text).transpose()?;
            let otlp = otlp.as_deref().map(read_text).transpose()?;
            let context = runtime::RuntimeEvidence {
                openshell: openshell.as_deref(),
                appa: appa.as_deref(),
                appa_replay: replay.as_deref(),
                otlp: otlp.as_deref(),
            };
            let report = match verified {
                Some(verified) => runtime::correlate_with_verified_context(
                    &contract,
                    &raw_observations,
                    &bindings,
                    context,
                    verified,
                )?,
                None => runtime::correlate_with_context(
                    &contract,
                    &Observations::parse(&raw_observations)?,
                    &bindings,
                    context,
                )?,
            };
            write_json(output.as_deref(), &report)?;
            Ok(0)
        }
        Operation::Registry { store, command } => {
            match command {
                RegistryOperation::Publish { attestation } => {
                    let source = read_text(&attestation)?;
                    let _: Envelope = parse_json(&source).context("invalid registry envelope")?;
                    println!("{}", ow_platform::publish(&store, &source)?);
                }
                RegistryOperation::Fetch { sha256, output } => {
                    ow_platform::fetch(&store, &sha256, output.as_deref())?;
                }
            }
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("openwitness: {error:#}");
            ExitCode::from(2)
        }
    }
}
