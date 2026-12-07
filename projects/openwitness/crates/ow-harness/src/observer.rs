use anyhow::{Context, Result, anyhow, ensure};
use ow_core::effects::{EvidenceState, parse_exact_json};
use ow_stand::{MAX_MESSAGE_BYTES, Operation, Readiness, Reply, Request};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::mcp::{MAX_JSON_BYTES, read_bounded_line, read_json_line};

pub fn read_environment(
    input: impl Read,
    declared: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut bytes = Vec::new();
    input
        .take((MAX_JSON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("read observer environment")?;
    ensure!(
        bytes.len() <= MAX_JSON_BYTES,
        "observer environment is too large"
    );
    let invalid = || anyhow!("invalid observer environment JSON");
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let document = parse_exact_json(text).map_err(|_| invalid())?;
    let values: BTreeMap<String, String> =
        serde_json::from_value(document).map_err(|_| invalid())?;
    ensure!(
        values.keys().eq(declared.keys()) && values.values().all(|value| !value.contains('\0')),
        "observer environment must supply exactly the declared names and valid values"
    );
    Ok(values)
}

pub enum Observer {
    Fixture { readiness: Readiness },
    Executable(PathBuf),
}

impl Observer {
    pub async fn snapshot(
        &self,
        resource: &str,
        environment: &BTreeMap<String, String>,
        deadline: Duration,
    ) -> EvidenceState {
        let observation = match self {
            Self::Fixture { readiness } => run_fixture_observer(readiness, resource, deadline)
                .await
                .ok(),
            Self::Executable(path) => run_observer(path, resource, environment, deadline)
                .await
                .ok(),
        };
        match observation {
            Some(value) => EvidenceState::Observed { value },
            None => EvidenceState::Unavailable,
        }
    }
}

async fn run_fixture_observer(
    readiness: &Readiness,
    resource: &str,
    deadline: Duration,
) -> Result<Value> {
    timeout(deadline.min(Duration::from_secs(2)), async {
        let mut request = serde_json::to_vec(&Request {
            token: readiness.reader_token.clone(),
            operation: Operation::Read {
                id: resource.to_owned(),
            },
        })?;
        ensure!(
            request.len() < MAX_MESSAGE_BYTES,
            "fixture request too large"
        );
        request.push(b'\n');
        let mut stream = TcpStream::connect(readiness.address).await?;
        stream.write_all(&request).await?;
        let line = read_bounded_line(&mut BufReader::new(stream), MAX_MESSAGE_BYTES)
            .await?
            .context("empty fixture observation reply")?;
        let response = parse_exact_json(std::str::from_utf8(&line)?)?;
        match serde_json::from_value(response)? {
            Reply::Observed { value } => Ok(value),
            _ => anyhow::bail!("fixture observation unavailable"),
        }
    })
    .await
    .context("fixture observer timed out")?
}

async fn run_observer(
    path: &PathBuf,
    resource: &str,
    environment: &BTreeMap<String, String>,
    deadline: Duration,
) -> Result<Value> {
    let mut child = Command::new(path)
        .args(["--resource", resource])
        .env_clear()
        .envs(environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .context("observer output not captured")?;
    timeout(deadline, async {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_JSON_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(bytes.len() <= MAX_JSON_BYTES, "observer output too large");
        ensure!(child.wait().await?.success(), "observer failed");
        parse_exact_json(std::str::from_utf8(&bytes)?)
    })
    .await
    .context("observer timed out")?
}

pub async fn start_stand(
    executable: &std::path::Path,
    unavailable: bool,
    deadline: Duration,
) -> Result<(Child, Readiness)> {
    let mut command = Command::new(executable);
    command.arg("serve");
    if unavailable {
        command.arg("--observer-unavailable");
    }
    let mut child = command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let mut reader = BufReader::new(child.stdout.take().context("stand output not captured")?);
    let published = timeout(deadline, read_json_line(&mut reader))
        .await
        .context("stand did not become ready")??
        .context("stand closed before publishing readiness; check loopback availability")?;
    let readiness: Readiness = serde_json::from_value(published)?;
    ensure!(
        readiness.address.ip() == &Ipv4Addr::LOCALHOST
            && readiness.address.port() != 0
            && readiness.reader_token.len() == 64
            && readiness.writer_token.len() == 64
            && readiness.reader_token != readiness.writer_token,
        "invalid stand readiness"
    );
    Ok((child, readiness))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_declared_observer_environment() {
        let declared = BTreeMap::from([("READER_CONFIG".to_owned(), String::new())]);
        let values = read_environment(&br#"{"READER_CONFIG":"fixture"}"#[..], &declared).unwrap();
        assert_eq!(values["READER_CONFIG"], "fixture");
        for invalid in [
            br#"{}"#.as_slice(),
            br#"{"READER_CONFIG":"fixture","EXTRA":"value"}"#.as_slice(),
            br#"{"READER_CONFIG":"fixture","READER_CONFIG":"duplicate"}"#.as_slice(),
        ] {
            assert!(read_environment(invalid, &declared).is_err());
        }
    }
}
