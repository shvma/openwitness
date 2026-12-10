#![cfg(unix)]

use std::{
    fs,
    process::{Command, Output},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use ow_core::interface::sha256_hex;
use serde_json::json;
use tempfile::TempDir;

struct Fixture {
    directory: TempDir,
    mode: String,
    timeout_ms: u64,
    max_output_bytes: usize,
}

impl Fixture {
    fn new(mode: &str, timeout_ms: u64, max_output_bytes: usize) -> Result<Self> {
        Ok(Self {
            directory: tempfile::tempdir()?,
            mode: mode.to_owned(),
            timeout_ms,
            max_output_bytes,
        })
    }

    fn launcher(&self, approved: &[&str]) -> Result<Command> {
        self.launcher_with_environment(approved, &[])
    }

    fn launcher_with_environment(
        &self,
        approved: &[&str],
        environment: &[&str],
    ) -> Result<Command> {
        let mut policy = json!({
            "schema": "openwitness.terminal-policy/v1",
            "sensitive_data": {"mode": self.mode, "detectors": ["email"]},
            "timeout_ms": self.timeout_ms,
            "max_output_bytes": self.max_output_bytes,
            "command": approved,
        });
        if !environment.is_empty() {
            policy["environment"] = json!(environment);
        }
        let policy = policy.to_string();
        fs::write(self.directory.path().join("policy.json"), &policy)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_openwitness"));
        command.args(["terminal", "--policy"]);
        command.arg(self.directory.path().join("policy.json"));
        command.args(["--policy-sha256", &sha256_hex(policy.as_bytes())]);
        Ok(command)
    }

    fn output(&self, arguments: &[&str]) -> Result<Output> {
        Ok(self
            .launcher(arguments)?
            .arg("--")
            .args(arguments)
            .output()?)
    }
}

fn withheld(output: &Output, message: &str) -> Result<()> {
    ensure!(output.status.code() == Some(2), "{:?}", output.status);
    ensure!(
        output.stdout.is_empty(),
        "terminal output escaped on failure"
    );
    ensure!(
        std::str::from_utf8(&output.stderr)?.contains(message),
        "unexpected terminal diagnostic: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(!output.stderr.windows(3).any(|window| window == b"@ex"));
    Ok(())
}

#[test]
fn terminal_redacts_only_the_matching_stream_and_passes_literal_arguments() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 256)?;
    let output = fixture.output(&[
        "/bin/sh",
        "-c",
        "printf '%s' '$literal'; printf '%s' 'private@example.test' >&2",
    ])?;
    assert!(output.status.success());
    assert_eq!(&output.stdout, b"$literal");
    assert_eq!(&output.stderr, b"[REDACTED]");

    let output = fixture.output(&["/usr/bin/printf", "%s", "$(literal)"])?;
    assert!(output.status.success());
    assert_eq!(&output.stdout, b"$(literal)");
    Ok(())
}

#[test]
fn terminal_waits_for_both_streams_and_withholds_on_a_block() -> Result<()> {
    let fixture = Fixture::new("block", 3000, 256)?;
    let output = fixture.output(&[
        "/bin/sh",
        "-c",
        "printf '%s' 'public'; printf '%s' 'private@example.test' >&2",
    ])?;
    withheld(&output, "withheld by sensitive data policy")
}

#[test]
fn terminal_certifies_the_exact_limit_and_rejects_non_text() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 8)?;
    let exact = fixture.output(&["/bin/sh", "-c", "printf '1234'; printf '5678' >&2"])?;
    assert!(exact.status.success());
    assert_eq!(&exact.stdout, b"1234");
    assert_eq!(&exact.stderr, b"5678");

    let over = fixture.output(&["/bin/sh", "-c", "printf '1234'; printf '56789' >&2"])?;
    withheld(&over, "exceeds byte limit")?;
    let nontext = fixture.output(&["/bin/sh", "-c", "printf 'safe'; printf '\\377' >&2"])?;
    withheld(&nontext, "not valid UTF-8")?;
    let escape = fixture.output(&["/bin/sh", "-c", "printf 'safe'; printf '\\033' >&2"])?;
    withheld(&escape, "unsupported control characters")
}

#[test]
fn terminal_rejects_an_invalid_pin_before_launch() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 256)?;
    let marker = fixture.directory.path().join("started");
    let arguments = [
        "/bin/sh",
        "-c",
        "printf x > \"$1\"",
        "fixture",
        marker.to_str().context("test marker path is not UTF-8")?,
    ];
    let mut launcher = fixture.launcher(&arguments)?;
    let policy = fixture.directory.path().join("policy.json");
    fs::write(&policy, format!("{} ", fs::read_to_string(&policy)?))?;
    let output = launcher.arg("--").args(arguments).output()?;
    withheld(&output, "digest mismatch")?;
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn terminal_rejects_unapproved_executables_and_arguments_before_launch() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 256)?;
    let marker = fixture.directory.path().join("started");
    let other = fixture.directory.path().join("other");
    let approved = [
        "/bin/sh",
        "-c",
        "printf x > \"$1\"",
        "fixture",
        marker.to_str().context("test marker path is not UTF-8")?,
    ];
    let mut wrong_arguments = approved;
    wrong_arguments[4] = other.to_str().context("test marker path is not UTF-8")?;
    let mut wrong_executable = approved;
    wrong_executable[0] = "/bin/bash";
    for rejected in [wrong_arguments, wrong_executable] {
        let output = fixture
            .launcher(&approved)?
            .arg("--")
            .args(rejected)
            .output()?;
        withheld(&output, "does not match the output policy")?;
    }
    assert!(!marker.exists() && !other.exists());
    Ok(())
}

#[test]
fn terminal_clears_the_environment_and_preserves_a_safe_exit_code() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 256)?;
    let arguments = [
        "/bin/sh",
        "-c",
        "printf '%s/%s' \"$OW_TERMINAL_FIXTURE_KEEP\" \"$OW_TERMINAL_FIXTURE_OTHER\"; exit 7",
    ];
    let output = fixture
        .launcher_with_environment(&arguments, &["OW_TERMINAL_FIXTURE_KEEP"])?
        .env("OW_TERMINAL_FIXTURE_KEEP", "visible")
        .env("OW_TERMINAL_FIXTURE_OTHER", "private")
        .arg("--")
        .args(arguments)
        .output()?;
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(&output.stdout, b"visible/");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn terminal_rejects_env_outside_the_pinned_policy() -> Result<()> {
    let fixture = Fixture::new("redact", 3000, 256)?;
    let marker = fixture.directory.path().join("started");
    let arguments = [
        "/bin/sh",
        "-c",
        "printf x > \"$1\"",
        "fixture",
        marker.to_str().context("test marker path is not UTF-8")?,
    ];
    let output = fixture
        .launcher(&arguments)?
        .env("OW_TERMINAL_FIXTURE_OTHER", "private")
        .args(["--env", "OW_TERMINAL_FIXTURE_OTHER", "--"])
        .args(arguments)
        .output()?;
    withheld(&output, "unexpected argument '--env'")?;
    let output = fixture
        .launcher_with_environment(&arguments, &["OW_TERMINAL_FIXTURE_KEEP"])?
        .env_remove("OW_TERMINAL_FIXTURE_KEEP")
        .arg("--")
        .args(arguments)
        .output()?;
    withheld(&output, "terminal environment variable unavailable")?;
    let mut launcher = fixture.launcher(&arguments)?;
    let policy_path = fixture.directory.path().join("policy.json");
    let mut policy: serde_json::Value = serde_json::from_slice(&fs::read(&policy_path)?)?;
    policy["environment"] = json!(["OW_TERMINAL_FIXTURE_OTHER"]);
    fs::write(&policy_path, serde_json::to_vec(&policy)?)?;
    let output = launcher
        .env("OW_TERMINAL_FIXTURE_OTHER", "private")
        .arg("--")
        .args(arguments)
        .output()?;
    withheld(&output, "digest mismatch")?;
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn terminal_timeout_stops_a_child_that_keeps_the_pipes_open() -> Result<()> {
    let fixture = Fixture::new("redact", 250, 256)?;
    let started = fixture.directory.path().join("started");
    let completed = fixture.directory.path().join("completed");
    let arguments = [
        "/bin/sh",
        "-c",
        "printf started > \"$1\"; (/bin/sleep 0.75; printf completed > \"$2\") &",
        "fixture",
        started.to_str().context("test marker path is not UTF-8")?,
        completed
            .to_str()
            .context("test marker path is not UTF-8")?,
    ];
    let output = fixture.output(&arguments)?;
    withheld(&output, "timed out")?;
    assert!(started.exists());
    thread::sleep(Duration::from_millis(850));
    assert!(!completed.exists());
    Ok(())
}
