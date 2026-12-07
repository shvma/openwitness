use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use ow_admission::{
    AdmissionRequest, Envelope, Subject, TrustPolicy, admit_missing, admit_with_evidence, issue,
};
use ow_core::interface::sha256_hex;
use ow_platform::{
    digest_file, dispatch::Store, output_outside, parse_json, read_file_limited, read_text,
    release::unix_time, write_json,
};
use zeroize::Zeroizing;

use crate::history::{ChangeHistory, Contract};

const CONTRACT_BYTES: usize = 16 * 1024;
const HISTORY_BYTES: usize = 512 * 1024;
const ENVELOPE_BYTES: usize = 1024 * 1024;

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Sign a bounded resource history collected by the trusted observer.
    Attest {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        history: PathBuf,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long, default_value_t = 300)]
        ttl_seconds: u64,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify the observer, coverage and dispatch intent under the consumer policy.
    Admit {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        artifact_sha256: String,
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        call_id: String,
        #[arg(long)]
        attestation: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<String> {
    String::from_utf8(read_file_limited(path, max_bytes)?)
        .with_context(|| format!("{} is not UTF-8", path.display()))
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    match operation {
        Operation::Attest {
            contract,
            history,
            artifact,
            subject,
            issuer,
            private_key,
            ttl_seconds,
            output,
        } => {
            super::protect_output(
                output.as_deref(),
                &[&contract, &history, &artifact, &private_key],
            )?;
            let contract_text = read_bounded(&contract, CONTRACT_BYTES)?;
            let contract = Contract::parse(&contract_text)?;
            let history: ChangeHistory = parse_json(&read_bounded(&history, HISTORY_BYTES)?)?;
            let artifact_sha256 = digest_file(&artifact)?;
            history.validate(&contract, &artifact_sha256)?;
            let key = Zeroizing::new(read_text(&private_key)?);
            let issued_at = unix_time()?;
            let expires_at = issued_at
                .checked_add(ttl_seconds)
                .context("history expiration overflow")?;
            let envelope = issue(
                &issuer,
                key.trim(),
                Subject {
                    name: subject,
                    sha256: artifact_sha256,
                },
                &sha256_hex(contract_text.as_bytes()),
                issued_at,
                expires_at,
                serde_json::to_value(history)?,
            )?;
            write_json(output.as_deref(), &envelope)?;
            Ok(0)
        }
        Operation::Admit {
            contract,
            policy,
            subject,
            artifact_sha256,
            store,
            call_id,
            attestation,
            output,
        } => {
            let mut inputs = vec![contract.as_path(), policy.as_path()];
            inputs.extend(attestation.as_deref());
            super::protect_output(output.as_deref(), &inputs)?;
            let output = output
                .map(|path| output_outside(&path, &store))
                .transpose()?;
            let contract_text = read_bounded(&contract, CONTRACT_BYTES)?;
            let contract = Contract::parse(&contract_text)?;
            let policy: TrustPolicy = super::load(&policy)?;
            let request = AdmissionRequest {
                subject: Subject {
                    name: subject,
                    sha256: artifact_sha256,
                },
                contract_sha256: sha256_hex(contract_text.as_bytes()),
                now: unix_time()?,
            };
            let decision = match attestation.as_deref() {
                Some(path) if path.try_exists()? => {
                    let envelope: Envelope = parse_json(&read_bounded(path, ENVELOPE_BYTES)?)?;
                    admit_with_evidence(&envelope, &policy, &request, |evidence| {
                        let history: ChangeHistory =
                            serde_json::from_value(evidence.evidence.clone())?;
                        let receipt = Store::open(&store)?.read(&contract.run_id, &call_id)?;
                        history.evaluate(
                            &contract,
                            evidence,
                            &receipt,
                            request.now,
                            policy.max_age_seconds,
                        )
                    })?
                }
                _ => admit_missing(&policy, &request)?,
            };
            write_json(output.as_deref(), &decision)?;
            Ok(super::decision_exit(decision.status))
        }
    }
}
