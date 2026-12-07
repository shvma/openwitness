use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use ow_core::effects::parse_exact_json;
use ow_core::interface::sha256_hex;
use ow_platform::{
    create_new, parse_json, provenance, provenance_http, provenance_store, read_text,
    validate_sha256, write_json,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Write one signed event as a single JSONL record.
    SignEvent {
        #[arg(long)]
        event: PathBuf,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify the journal, seal its current head and print the checkpoint file SHA-256.
    Checkpoint {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a session against a checkpoint digest obtained independently.
    Verify {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        checkpoint_sha256: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Accept a checkpoint into independently managed state, rejecting rollback or forks.
    Accept {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        checkpoint_sha256: String,
    },
    /// Verify the session against its current accepted checkpoint.
    VerifyCurrent {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
    },
    /// Receive authenticated checkpoint submissions on a loopback HTTP address.
    Serve {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
    },
    /// Print the argument digest used in approval and tool-call records.
    ArgumentsDigest {
        #[arg(long)]
        arguments: PathBuf,
    },
}

#[derive(Args)]
pub(crate) struct TraceArgs {
    #[arg(long)]
    provenance_journal: Option<PathBuf>,
    #[arg(long)]
    provenance_policy: Option<PathBuf>,
    #[arg(long)]
    provenance_checkpoint: Option<PathBuf>,
    #[arg(long)]
    provenance_checkpoint_sha256: Option<String>,
    #[arg(long)]
    provenance_artifact_sha256: Option<String>,
    #[arg(long, conflicts_with = "provenance_checkpoint_sha256")]
    provenance_store: Option<PathBuf>,
}

impl TraceArgs {
    pub(crate) fn paths(&self) -> impl Iterator<Item = &Path> {
        [
            self.provenance_journal.as_deref(),
            self.provenance_policy.as_deref(),
            self.provenance_checkpoint.as_deref(),
            self.provenance_store.as_deref(),
        ]
        .into_iter()
        .flatten()
    }

    pub(crate) fn report_output(&self, output: Option<PathBuf>) -> Result<Option<PathBuf>> {
        match (&self.provenance_store, output) {
            (Some(store), Some(output)) => ow_platform::output_outside(&output, store)
                .map(Some)
                .context("validate report output against the checkpoint store"),
            (_, output) => Ok(output),
        }
    }

    pub(crate) fn verify(&self) -> Result<Option<provenance::VerifiedJournal>> {
        let flags = (
            &self.provenance_journal,
            &self.provenance_policy,
            &self.provenance_checkpoint,
            &self.provenance_checkpoint_sha256,
            &self.provenance_artifact_sha256,
            &self.provenance_store,
        );
        match flags {
            (None, None, None, None, None, None) => Ok(None),
            (Some(journal), Some(policy), Some(checkpoint), pin, Some(artifact), store)
                if pin.is_some() != store.is_some() =>
            {
                validate_sha256(artifact)
                    .context("invalid expected provenance artifact SHA-256")?;
                let verified = if let Some(store) = store {
                    let policy = parse_json(&read_text(policy)?)?;
                    provenance_store::verify_current(
                        store,
                        &read_text(journal)?,
                        &read_text(checkpoint)?,
                        &policy,
                    )?
                } else {
                    verify_files(
                        journal,
                        policy,
                        checkpoint,
                        pin.as_deref().context("missing checkpoint digest")?,
                    )?
                };
                ensure!(
                    verified.artifact_sha256() == artifact,
                    "provenance belongs to a different artifact"
                );
                Ok(Some(verified))
            }
            _ => anyhow::bail!(
                "trace requires the journal, policy, checkpoint and artifact digest, plus either an expected checkpoint digest or a store"
            ),
        }
    }
}

fn verify_files(
    journal: &Path,
    policy: &Path,
    checkpoint: &Path,
    pin: &str,
) -> Result<provenance::VerifiedJournal> {
    let policy = parse_json(&read_text(policy)?)?;
    provenance::verify(&read_text(journal)?, &read_text(checkpoint)?, pin, &policy)
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    match operation {
        Operation::SignEvent {
            event,
            private_key,
            output,
        } => {
            let event = parse_json(&read_text(&event)?)?;
            let key = Zeroizing::new(read_text(&private_key)?);
            let signed = provenance::sign_event(&event, key.trim())?;
            let line = serde_json::to_string(&signed)?;
            match output {
                Some(path) => create_new(&path, &line)?,
                None => writeln!(io::stdout().lock(), "{line}")?,
            }
        }
        Operation::Checkpoint {
            journal,
            policy,
            issuer,
            private_key,
            output,
        } => {
            let policy = parse_json(&read_text(&policy)?)?;
            let key = Zeroizing::new(read_text(&private_key)?);
            let signed = provenance::seal(&read_text(&journal)?, &policy, &issuer, key.trim())?;
            let line = serde_json::to_string(&signed)?;
            create_new(&output, &line)?;
            #[cfg(unix)]
            {
                let directory = output
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                std::fs::File::open(directory)
                    .and_then(|directory| directory.sync_all())
                    .context("sync provenance checkpoint directory")?;
            }
            writeln!(
                io::stdout().lock(),
                "{}",
                sha256_hex(format!("{line}\n").as_bytes()),
            )?;
        }
        Operation::Verify {
            journal,
            policy,
            checkpoint,
            checkpoint_sha256,
            output,
        } => {
            super::protect_output(output.as_deref(), &[&journal, &policy, &checkpoint])?;
            let verified = verify_files(&journal, &policy, &checkpoint, &checkpoint_sha256)?;
            write_json(output.as_deref(), &verified)?;
        }
        Operation::Accept {
            store,
            journal,
            policy,
            checkpoint,
            checkpoint_sha256,
        } => {
            let policy = parse_json(&read_text(&policy)?)?;
            let verified = provenance_store::accept(
                &store,
                &read_text(&journal)?,
                &read_text(&checkpoint)?,
                &checkpoint_sha256,
                &policy,
            )?;
            write_json(None, &verified)?;
        }
        Operation::VerifyCurrent {
            store,
            journal,
            policy,
            checkpoint,
        } => {
            let policy = parse_json(&read_text(&policy)?)?;
            let verified = provenance_store::verify_current(
                &store,
                &read_text(&journal)?,
                &read_text(&checkpoint)?,
                &policy,
            )?;
            write_json(None, &verified)?;
        }
        Operation::Serve {
            store,
            policy,
            token_file,
            listen,
        } => {
            provenance_http::serve(&store, &policy, &token_file, listen)?;
        }
        Operation::ArgumentsDigest { arguments } => {
            let value = parse_exact_json(&read_text(&arguments)?)?;
            ensure!(value.is_object(), "MCP arguments must be a JSON object");
            writeln!(
                io::stdout().lock(),
                "{}",
                ow_platform::arguments_sha256(&value)?,
            )?;
        }
    }
    Ok(0)
}
