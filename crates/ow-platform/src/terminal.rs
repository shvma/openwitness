//! Collect and filter the output of one explicitly launched command.

use std::{
    cell::Cell,
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::Args as ClapArgs;
use ow_core::interface::sha256_hex;
use ow_platform::{mcp_security::SensitiveData, parse_json, read_file_limited, validate_sha256};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    time::timeout,
};
use zeroize::Zeroizing;

const SCHEMA: &str = "openwitness.terminal-policy/v1";
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_TIMEOUT_MS: u64 = 120_000;

#[derive(ClapArgs)]
pub(crate) struct Args {
    /// Strict JSON output policy for this command.
    #[arg(long)]
    policy: PathBuf,
    /// Independently approved SHA-256 of the precise policy bytes.
    #[arg(long)]
    policy_sha256: String,
    /// Absolute executable path followed by literal arguments.
    #[arg(last = true, required = true, value_name = "PROGRAM [ARGS...]")]
    command: Vec<OsString>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    sensitive_data: SensitiveData,
    timeout_ms: u64,
    max_output_bytes: usize,
    command: Vec<String>,
    #[serde(default)]
    environment: Vec<String>,
}

impl Policy {
    fn load(path: &Path, expected_digest: &str) -> Result<Self> {
        validate_sha256(expected_digest)?;
        let bytes = read_file_limited(path, MAX_POLICY_BYTES)
            .map_err(|_| anyhow!("could not read bounded terminal output policy"))?;
        ensure!(
            sha256_hex(&bytes) == expected_digest,
            "terminal output policy digest mismatch"
        );
        let text = std::str::from_utf8(&bytes).context("terminal output policy is not UTF-8")?;
        let policy: Self =
            parse_json(text).map_err(|_| anyhow!("invalid terminal output policy"))?;
        ensure!(
            policy.schema == SCHEMA,
            "unsupported terminal output policy schema"
        );
        ensure!(
            (1..=MAX_TIMEOUT_MS).contains(&policy.timeout_ms)
                && (1..=MAX_OUTPUT_BYTES).contains(&policy.max_output_bytes),
            "terminal output policy has invalid limits"
        );
        ensure!(
            policy
                .command
                .first()
                .is_some_and(|program| Path::new(program).is_absolute()),
            "terminal output policy requires an absolute executable path"
        );
        policy
            .sensitive_data
            .validate()
            .map_err(|_| anyhow!("invalid terminal sensitive data policy"))?;
        Ok(policy)
    }
}

pub(crate) fn run(args: Args) -> Result<u8> {
    let policy = Policy::load(&args.policy, &args.policy_sha256)?;
    ensure!(
        policy.command.len() == args.command.len()
            && policy
                .command
                .iter()
                .zip(&args.command)
                .all(|(approved, requested)| OsStr::new(approved) == requested),
        "terminal command does not match the output policy"
    );
    let (program, arguments) = args
        .command
        .split_first()
        .context("missing terminal command")?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_environment(&mut command, &policy.environment)?;
    #[cfg(unix)]
    command.process_group(0);

    let (status, stdout, stderr) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(capture(command, &policy))?;
    let stdout = checked_text(&stdout)?;
    let stderr = checked_text(&stderr)?;
    let filter = |text| {
        policy
            .sensitive_data
            .filter_text(text)
            .map_err(|_| anyhow!("terminal output withheld by sensitive data policy"))
    };
    let stdout = filter(stdout)?;
    let stderr = filter(stderr)?;

    let mut output = io::stdout().lock();
    output.write_all(stdout.as_bytes())?;
    output.flush()?;
    let mut errors = io::stderr().lock();
    errors.write_all(stderr.as_bytes())?;
    errors.flush()?;
    Ok(exit_code(status))
}

fn configure_environment(command: &mut Command, names: &[String]) -> Result<()> {
    let distinct = names.iter().collect::<BTreeSet<_>>();
    ensure!(
        distinct.len() == names.len() && names.len() <= 64,
        "invalid terminal environment selection"
    );
    for name in names {
        let mut bytes = name.bytes();
        ensure!(
            name.len() <= 128
                && bytes
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "invalid terminal environment variable name"
        );
        let value = std::env::var_os(name).context("terminal environment variable unavailable")?;
        command.env(name, value);
    }
    Ok(())
}

type CapturedBytes = Zeroizing<Vec<u8>>;

async fn capture(
    mut command: Command,
    policy: &Policy,
) -> Result<(ExitStatus, CapturedBytes, CapturedBytes)> {
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let interrupted = async {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    };
    #[cfg(not(unix))]
    let interrupted = tokio::signal::ctrl_c();

    let mut child = command
        .spawn()
        .map_err(|_| anyhow!("could not launch terminal command"))?;
    let stdout = child
        .stdout
        .take()
        .context("missing terminal stdout pipe")?;
    let stderr = child
        .stderr
        .take()
        .context("missing terminal stderr pipe")?;
    let remaining = Cell::new(policy.max_output_bytes);
    let capture = async {
        let (stdout, stderr) =
            tokio::try_join!(read_pipe(stdout, &remaining), read_pipe(stderr, &remaining))?;
        // Keep the leader unreaped until both pipes close so its group ID is
        // still ours if a reader times out or crosses the shared byte budget.
        let status = child.wait().await.context("wait for terminal command")?;
        Ok((status, stdout, stderr))
    };
    let result = tokio::select! {
        result = timeout(Duration::from_millis(policy.timeout_ms), capture) => {
            result.context("terminal command timed out").and_then(|result| result)
        }
        _ = interrupted => Err(anyhow!("terminal command interrupted")),
    };
    if result.is_err() {
        stop(&mut child).await;
    }
    result
}

async fn read_pipe(
    mut pipe: impl AsyncRead + Unpin,
    remaining: &Cell<usize>,
) -> Result<CapturedBytes> {
    let mut result = Zeroizing::new(Vec::new());
    let mut buffer = Zeroizing::new([0_u8; 8192]);
    loop {
        // Keep a one-byte probe available at the exact limit to detect EOF.
        let limit = buffer.len().min(remaining.get() + 1);
        let count = pipe
            .read(&mut buffer[..limit])
            .await
            .context("read terminal output")?;
        if count == 0 {
            return Ok(result);
        }
        let next = remaining
            .get()
            .checked_sub(count)
            .context("terminal output exceeds byte limit")?;
        remaining.set(next);
        result.extend_from_slice(&buffer[..count]);
    }
}

async fn stop(child: &mut Child) {
    #[cfg(unix)]
    if let Some(id) = child.id().and_then(|id| i32::try_from(id).ok()) {
        // The child's unreaped leader identifies the private group created by
        // process_group(0). This signal stays within that group.
        unsafe {
            libc::kill(-id, libc::SIGKILL);
        }
    }
    let _ = timeout(Duration::from_secs(1), child.kill()).await;
}

fn checked_text(bytes: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(bytes).context("terminal output is not valid UTF-8")?;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        ensure!(
            !character.is_control()
                || matches!(character, '\t' | '\n')
                || (character == '\r' && characters.peek() == Some(&'\n')),
            "terminal output contains unsupported control characters"
        );
    }
    Ok(text)
}

fn exit_code(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return u8::try_from(128 + signal).unwrap_or(1);
        }
    }
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1)
}
