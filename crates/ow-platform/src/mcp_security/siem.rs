use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use axum::body::Body;
use hyper::{
    Request, Uri,
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::{net::TcpStream, time::timeout};
use zeroize::Zeroizing;

use crate::release::unix_time;

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Stdio,
    StreamableHttp,
}

pub(super) enum Decision {
    Allowed,
    Redacted,
    SensitiveWithheld,
    InvalidResult,
    ToolNotCovered,
    ToolError,
}

#[derive(Serialize)]
struct Event<'a> {
    schema: &'static str,
    event_id: String,
    session_id: &'a str,
    occurred_at: u64,
    policy_sha256: &'a str,
    transport: Transport,
    outcome: &'static str,
    reason: &'static str,
    redacted_fields: usize,
}

pub struct Siem {
    address: SocketAddr,
    authority: HeaderValue,
    path: Uri,
    authorization: Option<HeaderValue>,
    session_id: String,
}

impl Siem {
    pub fn new(url: &str, bearer_token_env: Option<&str>) -> Result<Self> {
        ensure!(
            url.len() <= 2048 && !url.contains(['?', '#']),
            "invalid SIEM collector URL"
        );
        let uri: Uri = url
            .parse()
            .map_err(|_| anyhow!("invalid SIEM collector URL"))?;
        let authority = uri
            .authority()
            .context("missing SIEM collector authority")?;
        ensure!(
            uri.scheme_str() == Some("http") && !authority.as_str().contains('@'),
            "SIEM collector must use numeric loopback HTTP",
        );
        let ip: IpAddr = authority
            .host()
            .trim_matches(['[', ']'])
            .parse()
            .map_err(|_| anyhow!("SIEM collector must use numeric loopback HTTP"))?;
        ensure!(
            ip.is_loopback(),
            "SIEM collector must use numeric loopback HTTP"
        );
        let port = authority
            .port_u16()
            .filter(|port| *port != 0)
            .context("SIEM collector needs an explicit nonzero port")?;
        let path = uri
            .path()
            .parse()
            .map_err(|_| anyhow!("invalid SIEM collector path"))?;
        let authority = HeaderValue::from_str(authority.as_str())
            .map_err(|_| anyhow!("invalid SIEM collector authority"))?;
        Ok(Self {
            address: SocketAddr::new(ip, port),
            authority,
            path,
            authorization: bearer_token_env.map(bearer).transpose()?,
            session_id: random_id()?,
        })
    }

    pub(super) async fn send(
        &self,
        policy_sha256: &str,
        transport: Transport,
        decision: Decision,
        redacted_fields: usize,
    ) -> Result<()> {
        let (outcome, reason) = match decision {
            Decision::Allowed => ("allowed", "public_fields"),
            Decision::Redacted => ("redacted", "sensitive_data"),
            Decision::SensitiveWithheld => ("withheld", "sensitive_data"),
            Decision::InvalidResult => ("withheld", "invalid_result"),
            Decision::ToolNotCovered => ("denied", "tool_not_covered"),
            Decision::ToolError => ("error", "tool_error"),
        };
        let body = serde_json::to_vec(&Event {
            schema: "openwitness.mcp-security-event/v1",
            event_id: random_id()?,
            session_id: &self.session_id,
            occurred_at: unix_time()?,
            policy_sha256,
            transport,
            outcome,
            reason,
            redacted_fields,
        })?;
        timeout(DELIVERY_TIMEOUT, self.post(body))
            .await
            .context("SIEM collector timed out")?
    }

    async fn post(&self, body: Vec<u8>) -> Result<()> {
        let socket = TcpStream::connect(self.address)
            .await
            .context("connect to SIEM collector")?;
        let (mut client, connection) = http1::Builder::new()
            .max_headers(24)
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(socket))
            .await
            .map_err(|_| anyhow!("establish SIEM collector connection"))?;
        let connection = Connection(tokio::spawn(connection).abort_handle());
        let mut request = Request::post(self.path.clone())
            .header(header::HOST, self.authority.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close");
        if let Some(value) = &self.authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let request = request
            .body(Body::from(body))
            .map_err(|_| anyhow!("construct SIEM event request"))?;
        let response = client
            .send_request(request)
            .await
            .map_err(|_| anyhow!("send SIEM event"))?;
        let accepted = response.status().is_success();
        drop(response);
        drop(connection);
        ensure!(accepted, "SIEM collector did not acknowledge the event");
        Ok(())
    }
}

struct Connection(tokio::task::AbortHandle);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn random_id() -> Result<String> {
    use std::fmt::Write as _;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow!("generate SIEM event identifier"))?;
    let mut hex = String::with_capacity(2 * random.len());
    for byte in random {
        write!(&mut hex, "{byte:02x}")?;
    }
    Ok(hex)
}

fn bearer(variable: &str) -> Result<HeaderValue> {
    ensure!(
        !variable.is_empty()
            && variable
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid SIEM bearer environment variable name"
    );
    let token = Zeroizing::new(
        std::env::var(variable).map_err(|_| anyhow!("SIEM bearer token unavailable"))?,
    );
    let bare = token.trim_end_matches('=');
    ensure!(
        !bare.is_empty()
            && token.len() <= 4096
            && bare
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)),
        "invalid SIEM bearer token"
    );
    let value = Zeroizing::new(format!("Bearer {}", *token));
    let mut header =
        HeaderValue::from_str(&value).map_err(|_| anyhow!("invalid SIEM bearer token"))?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_explicit_numeric_loopback_without_credentials_or_queries() {
        assert!(Siem::new("http://127.0.0.1:9880/events", None).is_ok());
        assert!(Siem::new("http://[::1]:9880/events", None).is_ok());
        for invalid in [
            "http://localhost:9880/events",
            "http://0.0.0.0:9880/events",
            "http://192.0.2.1:9880/events",
            "http://127.0.0.1/events",
            "http://127.0.0.1:0/events",
            "http://placeholder@127.0.0.1:9880/events",
            "http://127.0.0.1:9880/events?query=x",
            "http://127.0.0.1:9880/events#fragment",
            "https://127.0.0.1:9880/events",
        ] {
            assert!(Siem::new(invalid, None).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn bounds_a_collector_that_accepts_but_never_acknowledges() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let sink = Siem::new(&format!("http://{}/events", listener.local_addr()?), None)?;
        let fixture = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = timeout(
            Duration::from_secs(5),
            sink.send(&"a".repeat(64), Transport::Stdio, Decision::Redacted, 1),
        )
        .await;
        fixture.abort();
        assert!(result?.unwrap_err().to_string().contains("timed out"));
        Ok(())
    }
}
