use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use ow_core::{effects::Contract, interface::sha256_hex};
use ow_platform::{create_new, incident_bundle, parse_json, read_text, write_json};
use zeroize::Zeroizing;

#[derive(Args)]
pub(crate) struct BundleInput {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    bundle_sha256: String,
    #[arg(long)]
    export_public_key: PathBuf,
    #[arg(long)]
    require_observation: bool,
}

impl BundleInput {
    fn verify(&self) -> Result<incident_bundle::Projection> {
        let key = read_text(&self.export_public_key)?;
        incident_bundle::verify_file(
            &self.bundle,
            &self.bundle_sha256,
            key.trim(),
            self.require_observation,
        )
    }
}

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Create a signed minimized projection and print the SHA-256 of its file.
    Export {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        checkpoint_sha256: String,
        #[arg(long)]
        export_private_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        require_observation: bool,
    },
    /// Verify a pinned bundle and print the exporter's authenticated projection.
    Verify(BundleInput),
    /// Recompute a bundle from the original journal and optionally re-evaluate its effects.
    VerifySources {
        #[command(flatten)]
        input: BundleInput,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        checkpoint_sha256: String,
        #[arg(long, requires = "observations")]
        contract: Option<PathBuf>,
        #[arg(long, requires = "contract")]
        observations: Option<PathBuf>,
    },
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    match operation {
        Operation::Export {
            journal,
            policy,
            checkpoint,
            checkpoint_sha256,
            export_private_key,
            output,
            require_observation,
        } => {
            let policy = parse_json(&read_text(&policy)?).context("invalid provenance policy")?;
            let key = Zeroizing::new(read_text(&export_private_key)?);
            let bundle = incident_bundle::export(
                &read_text(&journal)?,
                &read_text(&checkpoint)?,
                &checkpoint_sha256,
                &policy,
                key.trim(),
                require_observation,
            )?;
            create_new(&output, &bundle)?;
            // create_new writes a single trailing LF.
            let digest = sha256_hex(format!("{bundle}\n").as_bytes());
            writeln!(io::stdout().lock(), "{digest}")?;
        }
        Operation::Verify(input) => {
            write_json(None, &input.verify()?)?;
        }
        Operation::VerifySources {
            input,
            journal,
            policy,
            checkpoint,
            checkpoint_sha256,
            contract,
            observations,
        } => {
            let projection = input.verify()?;
            let policy = parse_json(&read_text(&policy)?).context("invalid provenance policy")?;
            let contract = contract
                .map(|path| Contract::parse(&read_text(&path)?))
                .transpose()?;
            let observations = observations.map(|path| read_text(&path)).transpose()?;
            let verdict = incident_bundle::verify_sources(
                &projection,
                &read_text(&journal)?,
                &read_text(&checkpoint)?,
                &checkpoint_sha256,
                &policy,
                contract.as_ref().zip(observations.as_deref()),
            )?;
            write_json(
                None,
                &serde_json::json!({
                    "schema": "openwitness.incident-source-verification/v1",
                    "source_verified": true,
                    "projection": projection,
                    "effect_verdict": verdict,
                }),
            )?;
            return Ok(verdict.map_or(0, crate::verdict_exit));
        }
    }
    Ok(0)
}
