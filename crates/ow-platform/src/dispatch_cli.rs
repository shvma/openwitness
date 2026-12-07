use std::path::PathBuf;

use anyhow::{Result, ensure};
use clap::Subcommand;
use ow_core::interface::sha256_hex;
use ow_platform::{
    create_new, dispatch, output_outside, provenance, read_text, validate_sha256, write_json,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Validate the dispatch trust policy and print its normalized SHA-256.
    PolicyFingerprint {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Sign a proposed permit with the configured authorizer key and print its file SHA-256.
    Sign {
        #[arg(long)]
        permit: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        policy_sha256: String,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Read the trusted runner's receipt. An intent without a reply reports unknown.
    Receipt {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        call_id: String,
    },
    /// Prepare a tool_call event for the separate executor signer from a recorded reply.
    Event {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        call_id: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        sequence: u64,
        #[arg(long)]
        previous_sha256: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    match operation {
        Operation::PolicyFingerprint { policy } => {
            let policy: provenance::Policy = super::load(&policy)?;
            println!("{}", dispatch::policy_sha256(&policy)?);
        }
        Operation::Sign {
            permit,
            policy,
            policy_sha256,
            private_key,
            output,
        } => {
            super::protect_output(Some(&output), &[&permit, &policy, &private_key])?;
            let permit: dispatch::Permit = super::load(&permit)?;
            let policy: provenance::Policy = super::load(&policy)?;
            let private_key = Zeroizing::new(read_text(&private_key)?);
            let envelope = dispatch::sign(&permit, private_key.trim())?;
            let line = serde_json::to_string(&envelope)?;
            let text = format!("{line}\n");
            let pin = sha256_hex(text.as_bytes());
            dispatch::authenticate(&text, &pin, &policy, &policy_sha256)?;
            create_new(&output, &line)?;
            println!("{pin}");
        }
        Operation::Receipt {
            store,
            run_id,
            call_id,
        } => {
            let receipt = dispatch::Store::open(&store)?.read(&run_id, &call_id)?;
            write_json(None, &receipt)?;
        }
        Operation::Event {
            store,
            run_id,
            call_id,
            issuer,
            sequence,
            previous_sha256,
            output,
        } => {
            ow_admission::Subject::validate_name(&issuer)?;
            validate_sha256(&previous_sha256)?;
            ensure!(
                sequence > 1,
                "a tool call must follow the session opening event"
            );
            let output = output
                .map(|path| output_outside(&path, &store))
                .transpose()?;
            let receipt = dispatch::Store::open(&store)?.read(&run_id, &call_id)?;
            ensure!(
                receipt.outcome != dispatch::Outcome::Unknown,
                "dispatch has no recorded reply for an executor event"
            );
            let scope = receipt.intent.scope;
            let event = provenance::Event {
                schema: provenance::EVENT_SCHEMA.to_owned(),
                issuer,
                run_id: scope.run_id,
                artifact_sha256: scope.artifact_sha256,
                sequence,
                previous_sha256: Some(previous_sha256),
                event: provenance::EventKind::ToolCall {
                    call_id: scope.call_id,
                    tool: scope.tool,
                    arguments_sha256: scope.arguments_sha256,
                },
            };
            write_json(output.as_deref(), &event)?;
        }
    }
    Ok(0)
}
