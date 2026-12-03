use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Subcommand;
use ow_core::interface::sha256_hex;
use ow_platform::{create_new, incident_bundle, parse_json, read_text, write_json};
use zeroize::Zeroizing;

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
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        bundle_sha256: String,
        #[arg(long)]
        export_public_key: PathBuf,
        #[arg(long)]
        require_observation: bool,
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
        Operation::Verify {
            bundle,
            bundle_sha256,
            export_public_key,
            require_observation,
        } => {
            let key = read_text(&export_public_key)?;
            let projection = incident_bundle::verify_file(
                &bundle,
                &bundle_sha256,
                key.trim(),
                require_observation,
            )?;
            write_json(None, &projection)?;
        }
    }
    Ok(0)
}
