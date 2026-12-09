//! Local MCP 2026-07-28 stdio-to-HTTP transport for the qualification harness.

use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::body::{Body, to_bytes};
use clap::Args as ClapArgs;
use hyper::{
    Request, Response, StatusCode, Uri,
    body::{Body as HttpBody, Incoming},
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use ow_platform::{
    mcp_security::{Profile, ResponsePolicy, Siem, Transport, valid_tool_name},
    parse_json,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter},
    net::TcpStream,
    task::AbortHandle,
    time::timeout,
};
use zeroize::Zeroizing;

const VERSION: &str = "2026-07-28";
const PROTOCOL_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const MAX_MESSAGE_BYTES: usize = 1_048_576;
const MAX_STREAM_BYTES: usize = 8 * MAX_MESSAGE_BYTES;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_SAFE_JSON_INTEGER: u64 = (1 << 53) - 1;

#[derive(ClapArgs)]
pub(crate) struct Args {
    /// MCP HTTP endpoint on a numeric loopback address, including its port.
    #[arg(long)]
    endpoint: String,
    /// Environment variable containing an optional bearer token.
    #[arg(long)]
    bearer_token_env: Option<String>,
    /// Project MCP tool responses onto the public fields in this pinned policy.
    #[arg(long, requires = "response_policy_sha256")]
    response_policy: Option<PathBuf>,
    /// SHA-256 of the exact response policy bytes.
    #[arg(long, requires = "response_policy")]
    response_policy_sha256: Option<String>,
    /// Numeric loopback HTTP collector to receive minimized policy events.
    #[arg(long, requires = "response_policy")]
    siem_endpoint: Option<String>,
    /// Dedicated environment variable containing the SIEM collector bearer token.
    #[arg(long, requires = "siem_endpoint")]
    siem_bearer_token_env: Option<String>,
    /// Deadline for each complete HTTP exchange.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout_seconds: u64,
}

struct Endpoint {
    address: SocketAddr,
    authority: HeaderValue,
    path: Uri,
}

impl Endpoint {
    fn parse(raw: &str) -> Result<Self> {
        ensure!(
            !raw.contains(['#', '?']) && raw.len() <= 2048,
            "invalid local MCP endpoint"
        );
        let uri: Uri = raw
            .parse()
            .map_err(|_| anyhow!("invalid local MCP endpoint"))?;
        let authority = uri
            .authority()
            .context("missing local MCP endpoint authority")?;
        ensure!(
            uri.scheme_str() == Some("http") && !authority.as_str().contains('@'),
            "MCP endpoint must be a numeric loopback HTTP address"
        );
        let host = authority.host();
        let ip: IpAddr = host
            .trim_matches(['[', ']'])
            .parse()
            .map_err(|_| anyhow!("MCP endpoint must be a numeric loopback HTTP address"))?;
        ensure!(
            ip.is_loopback(),
            "MCP endpoint must be a numeric loopback HTTP address"
        );
        let port = authority
            .port_u16()
            .filter(|port| *port != 0)
            .context("MCP endpoint must have an explicit nonzero port")?;
        let path = uri
            .path()
            .parse()
            .map_err(|_| anyhow!("invalid local MCP endpoint path"))?;
        let authority = HeaderValue::from_str(authority.as_str())
            .map_err(|_| anyhow!("invalid local MCP endpoint authority"))?;
        Ok(Self {
            address: SocketAddr::new(ip, port),
            authority,
            path,
        })
    }
}

fn bearer(variable: &str) -> Result<HeaderValue> {
    ensure!(
        !variable.is_empty()
            && variable
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "invalid MCP bearer environment variable name"
    );
    let token = Zeroizing::new(
        std::env::var(variable).map_err(|_| anyhow!("MCP bearer token unavailable"))?,
    );
    let bare = token.trim_end_matches('=');
    ensure!(
        !bare.is_empty()
            && token.len() <= 4096
            && bare
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)),
        "invalid MCP bearer token"
    );
    let value = Zeroizing::new(format!("Bearer {}", *token));
    let mut credential =
        HeaderValue::from_str(&value).map_err(|_| anyhow!("invalid MCP bearer token"))?;
    credential.set_sensitive(true);
    Ok(credential)
}

struct Routing<'a> {
    id: &'a Value,
    method: &'a str,
    name: Option<&'a str>,
}

fn routing(request: &Value) -> Result<Routing<'_>> {
    ensure!(request["jsonrpc"] == "2.0", "invalid MCP JSON-RPC version");
    let method = request["method"]
        .as_str()
        .context("missing MCP request method")?;
    ensure!(
        matches!(method, "server/discover" | "tools/list" | "tools/call"),
        "MCP method is outside the local HTTP profile"
    );
    let id = &request["id"];
    let valid_id = id
        .as_str()
        .is_some_and(|id| !id.is_empty() && id.len() <= 128 && !id.chars().any(char::is_control))
        || id
            .as_i64()
            .is_some_and(|id| id.unsigned_abs() <= MAX_SAFE_JSON_INTEGER);
    ensure!(valid_id, "invalid MCP request ID");
    ensure!(
        request.get("result").is_none() && request.get("error").is_none(),
        "invalid MCP request envelope"
    );
    let meta = request["params"]["_meta"]
        .as_object()
        .context("missing MCP request metadata")?;
    ensure!(
        request["params"].get("inputResponses").is_none()
            && request["params"].get("requestState").is_none(),
        "MCP input continuation is outside the local HTTP profile"
    );
    ensure!(
        meta.get(PROTOCOL_KEY)
            .is_some_and(|version| version == VERSION),
        "MCP request must declare protocol 2026-07-28"
    );
    ensure!(
        meta.get(CAPABILITIES_KEY).is_none_or(Value::is_object),
        "invalid MCP client capabilities"
    );
    let name = if method == "tools/call" {
        let name = request["params"]["name"]
            .as_str()
            .context("missing MCP tool name")?;
        ensure!(
            valid_tool_name(name),
            "MCP tool name is outside the local HTTP profile"
        );
        ensure!(
            request["params"]
                .get("arguments")
                .is_none_or(Value::is_object),
            "invalid MCP tool arguments"
        );
        Some(name)
    } else {
        None
    };
    Ok(Routing { id, method, name })
}

fn decode(bytes: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("MCP message is not UTF-8"))?;
    parse_json(text).map_err(|_| anyhow!("invalid MCP JSON message"))
}

struct Connection(AbortHandle);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn post(
    endpoint: &Endpoint,
    authorization: Option<&HeaderValue>,
    policy: Option<&ResponsePolicy>,
    siem: Option<&Siem>,
    message: &[u8],
) -> Result<Value> {
    let input = decode(message)?;
    let route = routing(&input)?;
    let response_policy = policy.zip(route.name);
    let audit = siem.map(|siem| (siem, Transport::StreamableHttp));
    if let Some((policy, name)) = response_policy {
        policy.check_request(name, audit).await?;
    }
    let socket = TcpStream::connect(endpoint.address)
        .await
        .context("connect to local MCP endpoint")?;
    let (mut client, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(MAX_HTTP_HEADER_BYTES)
        .handshake(TokioIo::new(socket))
        .await
        .map_err(|_| anyhow!("establish local MCP HTTP connection"))?;
    let _connection = Connection(tokio::spawn(connection).abort_handle());
    let mut request = Request::post(endpoint.path.clone())
        .header(header::HOST, endpoint.authority.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONNECTION, "close")
        .header("mcp-protocol-version", VERSION)
        .header("mcp-method", route.method);
    if let Some(name) = route.name {
        request = request.header("mcp-name", name);
    }
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }
    let request = request
        .body(Body::from(message.to_vec()))
        .map_err(|_| anyhow!("construct local MCP HTTP request"))?;
    let response = client
        .send_request(request)
        .await
        .map_err(|_| anyhow!("local MCP HTTP request failed"))?;
    let response = receive(response, route.id).await?;
    if route.method == "tools/list"
        && let Some(result) = response.get("result")
        && result["resultType"] != "input_required"
    {
        validate_tool_catalog(result)?;
    }
    if let Some((policy, name)) = response_policy {
        return match response.get("result") {
            Some(result) => Ok(json!({
                "jsonrpc": "2.0", "id": route.id,
                "result": policy.protect(name, result, Profile::Stateless, audit).await?,
            })),
            None => Ok(json!({
                "jsonrpc": "2.0", "id": route.id,
                "error": policy.protect_error(audit).await?,
            })),
        };
    }
    Ok(response)
}

fn validate_tool_catalog(result: &Value) -> Result<()> {
    let tools = result["tools"]
        .as_array()
        .context("missing MCP tool catalog")?;
    for tool in tools {
        ensure!(
            tool["name"].as_str().is_some_and(valid_tool_name),
            "MCP catalog contains a tool name outside the local HTTP profile"
        );
        let schema = &tool["inputSchema"];
        ensure!(schema.is_object(), "invalid MCP tool input schema");
        ensure!(
            !contains_header_annotation(schema),
            "MCP catalog uses x-mcp-header outside the local HTTP profile"
        );
    }
    Ok(())
}

fn contains_header_annotation(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            object.contains_key("x-mcp-header") || object.values().any(contains_header_annotation)
        }
        Value::Array(values) => values.iter().any(contains_header_annotation),
        _ => false,
    }
}

async fn receive(response: Response<Incoming>, id: &Value) -> Result<Value> {
    let status = response.status();
    ensure!(
        status == StatusCode::OK || status.is_client_error() || status.is_server_error(),
        "unexpected local MCP HTTP status {status}"
    );
    ensure!(
        !response.headers().contains_key(header::CONTENT_ENCODING),
        "encoded MCP HTTP responses are outside the local profile"
    );
    let media = response.headers().get_all(header::CONTENT_TYPE);
    let mut values = media.iter();
    let content_type = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    ensure!(
        values.next().is_none(),
        "ambiguous MCP HTTP response content type"
    );
    match content_type {
        Some(media) if media.eq_ignore_ascii_case("application/json") => {
            let bytes = to_bytes(Body::new(response.into_body()), MAX_MESSAGE_BYTES)
                .await
                .map_err(|_| anyhow!("read bounded MCP JSON response"))?;
            terminal(decode(&bytes)?, id, status)
        }
        Some(media)
            if media.eq_ignore_ascii_case("text/event-stream") && status == StatusCode::OK =>
        {
            read_sse(response.into_body(), id).await
        }
        _ => bail!("unexpected MCP HTTP response content type"),
    }
}

fn terminal(message: Value, id: &Value, status: StatusCode) -> Result<Value> {
    ensure!(
        message["jsonrpc"] == "2.0"
            && message.get("id") == Some(id)
            && message.get("method").is_none(),
        "MCP response does not match the outstanding request"
    );
    match (message.get("result"), message.get("error")) {
        (Some(result), None) if status == StatusCode::OK && result.is_object() => {
            if let Some(meta) = result.get("_meta") {
                ensure!(
                    meta.is_object()
                        && meta
                            .get(PROTOCOL_KEY)
                            .is_none_or(|version| version == VERSION),
                    "invalid MCP response metadata"
                );
            }
            Ok(message)
        }
        (None, Some(error)) => {
            let code = error["code"].as_i64().context("invalid MCP error code")?;
            ensure!(error["message"].is_string(), "invalid MCP error message");
            Ok(
                json!({"jsonrpc":"2.0", "id": id, "error": {"code": code, "message": "local MCP endpoint returned an error"}}),
            )
        }
        _ => bail!("invalid MCP response envelope"),
    }
}

#[derive(Default)]
struct EventStream {
    line: Vec<u8>,
    data: Vec<u8>,
    after_cr: bool,
    seen_line: bool,
}

impl EventStream {
    fn push(&mut self, byte: u8) -> Result<Option<Value>> {
        if std::mem::take(&mut self.after_cr) && byte == b'\n' {
            return Ok(None);
        }
        if !matches!(byte, b'\n' | b'\r') {
            ensure!(
                self.line.len() < MAX_MESSAGE_BYTES,
                "MCP SSE line exceeds its byte limit"
            );
            self.line.push(byte);
            return Ok(None);
        }
        self.after_cr = byte == b'\r';
        if !std::mem::replace(&mut self.seen_line, true) && self.line.starts_with(b"\xef\xbb\xbf") {
            self.line.drain(..3);
        }
        if self.line.is_empty() {
            if self.data.is_empty() {
                return Ok(None);
            }
            let result = decode(&self.data);
            self.data.clear();
            return result.map(Some);
        }
        let text =
            std::str::from_utf8(&self.line).map_err(|_| anyhow!("invalid UTF-8 MCP SSE line"))?;
        let (field, value) = text.split_once(':').unwrap_or((text, ""));
        if field == "data" {
            let value = value.strip_prefix(' ').unwrap_or(value);
            ensure!(
                self.data.len() + value.len() < MAX_MESSAGE_BYTES,
                "MCP SSE event exceeds its byte limit"
            );
            self.data.extend_from_slice(value.as_bytes());
            self.data.push(b'\n');
        }
        self.line.clear();
        Ok(None)
    }
}

async fn read_sse(mut body: Incoming, id: &Value) -> Result<Value> {
    let mut seen_bytes = 0;
    let mut events = EventStream::default();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let frame = frame.map_err(|_| anyhow!("read local MCP SSE response"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        for byte in data {
            seen_bytes += 1;
            ensure!(
                seen_bytes <= MAX_STREAM_BYTES,
                "MCP SSE response exceeds its byte limit"
            );
            if let Some(message) = events.push(byte)? {
                let notification = message["jsonrpc"] == "2.0"
                    && message.get("id").is_none()
                    && message.get("result").is_none()
                    && message.get("error").is_none()
                    && matches!(
                        message["method"].as_str(),
                        Some("notifications/progress" | "notifications/message")
                    );
                if !notification {
                    return terminal(message, id, StatusCode::OK);
                }
            }
        }
    }
    bail!("MCP SSE closed without a terminal response")
}

pub(crate) fn run(args: Args) -> Result<u8> {
    let endpoint = Endpoint::parse(&args.endpoint)?;
    let policy = match (args.response_policy, args.response_policy_sha256) {
        (Some(path), Some(digest)) => Some(ResponsePolicy::load(&path, &digest)?),
        (None, None) => None,
        _ => bail!("MCP response policy and SHA-256 must be supplied together"),
    };
    let authorization = args.bearer_token_env.as_deref().map(bearer).transpose()?;
    ensure!(
        args.siem_bearer_token_env.is_none() || args.siem_bearer_token_env != args.bearer_token_env,
        "MCP endpoint and SIEM collector require distinct bearer settings"
    );
    let siem = args
        .siem_endpoint
        .as_deref()
        .map(|url| Siem::new(url, args.siem_bearer_token_env.as_deref()))
        .transpose()?;
    let duration = Duration::from_secs(args.timeout_seconds);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut input = BufReader::new(tokio::io::stdin());
            let mut output = BufWriter::new(tokio::io::stdout());
            let mut line = Vec::new();
            loop {
                line.clear();
                let count = (&mut input)
                    .take(MAX_MESSAGE_BYTES as u64 + 1)
                    .read_until(b'\n', &mut line)
                    .await
                    .context("read MCP request from stdin")?;
                if count == 0 {
                    return Ok(0);
                }
                ensure!(
                    count <= MAX_MESSAGE_BYTES && line.ends_with(b"\n"),
                    "MCP stdin line is oversized or incomplete"
                );
                let result = timeout(
                    duration,
                    post(
                        &endpoint,
                        authorization.as_ref(),
                        policy.as_ref(),
                        siem.as_ref(),
                        &line,
                    ),
                )
                .await
                .context("local MCP HTTP request timed out")??;
                let mut response = serde_json::to_vec(&result).context("serialize MCP response")?;
                response.push(b'\n');
                ensure!(
                    response.len() <= MAX_MESSAGE_BYTES,
                    "MCP stdout line exceeds its byte limit"
                );
                output
                    .write_all(&response)
                    .await
                    .context("write MCP response to stdout")?;
                output
                    .flush()
                    .await
                    .context("flush MCP response to stdout")?;
            }
        })
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        convert::Infallible,
        task::{Context as TaskContext, Poll},
    };

    use hyper::{
        body::{Bytes, Frame},
        service::service_fn,
    };
    use tokio::{net::TcpListener, sync::oneshot};

    use super::*;

    fn call() -> Value {
        json!({
            "jsonrpc":"2.0", "id":7, "method":"tools/call",
            "params":{
                "name":"write_draft", "arguments":{"private":true},
                "_meta":{(PROTOCOL_KEY):VERSION,(CAPABILITIES_KEY):{}}
            },
        })
    }

    async fn fixture(
        response: Response<Body>,
        expected_request: Value,
    ) -> Result<(Endpoint, oneshot::Receiver<hyper::HeaderMap>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Endpoint::parse(&format!("http://{}/mcp", listener.local_addr()?))?;
        let (send, received) = oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let exchange = RefCell::new(Some((response, send, expected_request)));
            let service = service_fn(move |request: Request<Incoming>| {
                let (response, send, expected_request) = exchange.borrow_mut().take().unwrap();
                async move {
                    let (parts, body) = request.into_parts();
                    assert_eq!(parts.method, hyper::Method::POST);
                    assert_eq!(parts.uri.path(), "/mcp");
                    let body = to_bytes(Body::new(body), MAX_MESSAGE_BYTES).await?;
                    assert_eq!(decode(&body)?, expected_request);
                    let _ = send.send(parts.headers);
                    Ok::<_, anyhow::Error>(response)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
        Ok((endpoint, received))
    }

    struct OpenStream(Option<Bytes>);

    impl HttpBody for OpenStream {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _context: &mut TaskContext<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            match self.0.take() {
                Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
                None => Poll::Pending,
            }
        }
    }

    #[test]
    fn requires_a_numeric_loopback_endpoint_and_matching_modern_metadata() -> Result<()> {
        assert!(Endpoint::parse("http://[::1]:8080/mcp").is_ok());
        for endpoint in [
            "http://localhost:8080/mcp",
            "http://0.0.0.0:8080/mcp",
            "http://127.0.0.1/mcp",
            "https://127.0.0.1:8080/mcp",
            "http://127.0.0.1:0/mcp",
            "http://127.0.0.1:8080/mcp?token=redacted",
            "http://name@127.0.0.1:8080/mcp",
        ] {
            assert!(Endpoint::parse(endpoint).is_err());
        }
        let valid = call();
        assert_eq!(routing(&valid)?.name, Some("write_draft"));
        let mut invalid = valid.clone();
        invalid["params"]["_meta"][PROTOCOL_KEY] = json!("2025-11-25");
        assert!(routing(&invalid).is_err());
        invalid = valid.clone();
        invalid["method"] = json!("resources/read");
        assert!(routing(&invalid).is_err());
        invalid = valid;
        invalid["params"]["name"] = json!("non header safe");
        assert!(routing(&invalid).is_err());
        for field in ["inputResponses", "requestState"] {
            let mut continuation = call();
            continuation["params"][field] = json!(null);
            assert!(
                routing(&continuation)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("continuation")
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_unsupported_tools_during_catalog_discovery() -> Result<()> {
        let list = json!({
            "jsonrpc":"2.0", "id":7, "method":"tools/list",
            "params":{"_meta":{(PROTOCOL_KEY):VERSION,(CAPABILITIES_KEY):{}}},
        });
        for (name, schema, rejection) in [
            ("write_draft", json!({"type":"object"}), None),
            (
                "non header safe",
                json!({"type":"object"}),
                Some("tool name"),
            ),
            (
                "write_draft",
                json!({"type":"object","properties":{"options":{
                    "type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}
                }}}),
                Some("x-mcp-header"),
            ),
        ] {
            let catalog = json!({"jsonrpc":"2.0","id":7,"result":{
                "resultType":"complete", "tools":[{"name":name,"inputSchema":schema}],
            }});
            let (endpoint, received) = fixture(
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(catalog.to_string()))?,
                list.clone(),
            )
            .await?;
            let result = timeout(
                Duration::from_secs(2),
                post(&endpoint, None, None, None, &serde_json::to_vec(&list)?),
            )
            .await?;
            match rejection {
                Some(rejection) => assert!(result.unwrap_err().to_string().contains(rejection)),
                None => assert_eq!(result?, catalog),
            }
            let headers = received.await?;
            assert_eq!(headers["mcp-method"], "tools/list");
            assert!(!headers.contains_key("mcp-name"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn sends_modern_headers_and_preserves_input_required_without_retry() -> Result<()> {
        let input_required = json!({"jsonrpc":"2.0","id":7,"result":{
            "resultType":"input_required", "inputRequests":{}, "requestState":"synthetic-state",
        }});
        let (endpoint, received) = fixture(
            Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(input_required.to_string()))?,
            call(),
        )
        .await?;
        let result = timeout(
            Duration::from_secs(2),
            post(
                &endpoint,
                Some(&HeaderValue::from_static("Bearer synthetic-token")),
                None,
                None,
                &serde_json::to_vec(&call())?,
            ),
        )
        .await??;
        assert_eq!(result, input_required);
        let headers = received.await?;
        assert_eq!(headers["mcp-protocol-version"], VERSION);
        assert_eq!(headers["mcp-method"], "tools/call");
        assert_eq!(headers["mcp-name"], "write_draft");
        assert_eq!(headers[header::AUTHORIZATION], "Bearer synthetic-token");
        assert_eq!(
            headers[header::ACCEPT],
            "application/json, text/event-stream"
        );
        Ok(())
    }

    #[tokio::test]
    async fn consumes_scoped_sse_until_the_matching_terminal_event() -> Result<()> {
        let stream = concat!(
            ": keepalive\r\n\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\r\n",
            "data: \"result\":{\"resultType\":\"complete\",\"content\":[]}}\r\n\r\n"
        );
        let (endpoint, _) = fixture(
            Response::builder()
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::new(OpenStream(Some(Bytes::from_static(
                    stream.as_bytes(),
                )))))?,
            call(),
        )
        .await?;
        let result = timeout(
            Duration::from_secs(2),
            post(&endpoint, None, None, None, &serde_json::to_vec(&call())?),
        )
        .await??;
        assert_eq!(result["id"], 7);
        assert_eq!(result["result"]["resultType"], "complete");
        Ok(())
    }

    #[tokio::test]
    async fn rejects_redirects_unmatched_responses_and_oversized_bodies() -> Result<()> {
        let bytes = serde_json::to_vec(&call())?;
        for (status, body, problem) in [
            (StatusCode::TEMPORARY_REDIRECT, Body::empty(), "status"),
            (
                StatusCode::OK,
                Body::from(r#"{"jsonrpc":"2.0","id":8,"result":{}}"#),
                "outstanding request",
            ),
            (
                StatusCode::OK,
                Body::from(" ".repeat(MAX_MESSAGE_BYTES + 1)),
                "bounded",
            ),
        ] {
            let (endpoint, _) = fixture(
                Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::LOCATION, "http://127.0.0.1:1/mcp")
                    .body(body)?,
                call(),
            )
            .await?;
            let error = timeout(
                Duration::from_secs(2),
                post(&endpoint, None, None, None, &bytes),
            )
            .await?
            .unwrap_err();
            assert!(error.to_string().contains(problem), "{error}");
        }
        Ok(())
    }

    #[test]
    fn does_not_reflect_upstream_error_text() -> Result<()> {
        let original = json!({"jsonrpc":"2.0","id":7,"error":{
            "code":-32020, "message":"synthetic sensitive input", "data":"synthetic sensitive payload",
        }});
        let sanitized = terminal(original, &json!(7), StatusCode::BAD_REQUEST)?;
        assert_eq!(sanitized["error"]["code"], -32020);
        assert!(!sanitized.to_string().contains("synthetic sensitive"));
        Ok(())
    }

    fn response_policy(raw: &str) -> Result<ResponsePolicy> {
        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(file.path(), raw)?;
        ResponsePolicy::load(file.path(), &ow_core::interface::sha256_hex(raw.as_bytes()))
    }

    #[test]
    fn response_policy_requires_an_exact_pin_and_strict_bounded_schema() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let valid = r#"{"schema":"openwitness.mcp-response-policy/v1",
            "tools":{"write_draft":{"public_fields":["status"]}}}"#;
        std::fs::write(file.path(), valid)?;
        assert!(ResponsePolicy::load(file.path(), &"a".repeat(64)).is_err());
        assert!(response_policy(valid).is_ok());
        for invalid in [
            valid.replace(r#""status""#, r#""status","status""#),
            valid.replace(r#""status""#, r#""nested/status""#),
            valid.replace(
                r#""public_fields":"#,
                r#""extra":"fixture","public_fields":"#,
            ),
            valid.replace(
                r#""public_fields":"#,
                r#""public_fields":[],"public_fields":"#,
            ),
            valid.replace("v1", "v2"),
            format!("{}{}", valid, " ".repeat(64 * 1024)),
        ] {
            assert!(response_policy(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn sensitive_data_policy_requires_an_explicit_mode_and_distinct_known_detectors() {
        let configured = |sensitive_data| {
            response_policy(
                &json!({
                    "schema": "openwitness.mcp-response-policy/v1",
                    "tools": {"write_draft": {"public_fields": ["status"]}},
                    "sensitive_data": sensitive_data,
                })
                .to_string(),
            )
        };
        assert!(configured(json!({"mode":"redact","detectors":["email"]})).is_ok());
        for invalid in [
            json!(null),
            json!({"mode":"pass","detectors":["email"]}),
            json!({"mode":"block","detectors":[]}),
            json!({"mode":"block","detectors":["email","email"]}),
            json!({"mode":"block","detectors":["unexpected"]}),
            json!({"mode":"block","detectors":["email"],"ignore":true}),
        ] {
            assert!(configured(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn applies_one_projection_to_json_and_sse_and_does_not_send_unknown_tools() -> Result<()>
    {
        let policy = response_policy(
            r#"{"schema":"openwitness.mcp-response-policy/v1",
                "tools":{"write_draft":{"public_fields":["status","revision"]}}}"#,
        )?;
        let raw = json!({
            "jsonrpc": "2.0", "id": 7, "extra": "synthetic-private",
            "result": {
                "resultType": "complete",
                "structuredContent": {"status": "written", "revision": 4, "private": "synthetic-private"},
                "content": [{"type": "text", "text": "synthetic-private"}],
                "_meta": {"private": "synthetic-private"},
            },
        });
        for (media, body) in [
            ("application/json", raw.to_string()),
            ("text/event-stream", format!("data: {raw}\n\n")),
        ] {
            let (endpoint, received) = fixture(
                Response::builder()
                    .header(header::CONTENT_TYPE, media)
                    .body(Body::from(body))?,
                call(),
            )
            .await?;
            let result = timeout(
                Duration::from_secs(2),
                post(
                    &endpoint,
                    None,
                    Some(&policy),
                    None,
                    &serde_json::to_vec(&call())?,
                ),
            )
            .await??;
            received.await?;
            let expected = json!({"status": "written", "revision": 4});
            assert_eq!(result["result"]["structuredContent"], expected);
            assert_eq!(
                decode(
                    result["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .as_bytes()
                )?,
                expected
            );
            assert!(!result.to_string().contains("synthetic-private"));
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Endpoint::parse(&format!("http://{}/mcp", listener.local_addr()?))?;
        let mut unknown = call();
        unknown["params"]["name"] = json!("unconfigured");
        let error = timeout(
            Duration::from_secs(2),
            post(
                &endpoint,
                None,
                Some(&policy),
                None,
                &serde_json::to_vec(&unknown)?,
            ),
        )
        .await?
        .unwrap_err();
        assert!(error.to_string().contains("not covered"));
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn protected_results_preserve_failure_without_private_payloads() -> Result<()> {
        let policy = response_policy(
            r#"{"schema":"openwitness.mcp-response-policy/v1",
                "tools":{"write_draft":{"public_fields":["status"]}}}"#,
        )?;
        let id = json!(7);
        let mut raw = json!({"jsonrpc":"2.0", "id":7, "result":{
            "resultType":"complete", "content":[], "structuredContent":{"status":{"private":"x"}}
        }});
        assert!(
            policy
                .protect("write_draft", &raw["result"], Profile::Stateless, None)
                .await
                .is_err()
        );
        raw["result"]["structuredContent"]["status"] = json!("written");
        raw["result"]["content"] = json!([{"type":"text"}]);
        assert!(
            policy
                .protect("write_draft", &raw["result"], Profile::Stateless, None)
                .await
                .is_err()
        );
        raw["result"]["content"] = json!([]);
        raw["result"]["resultType"] = json!("input_required");
        assert!(
            policy
                .protect("write_draft", &raw["result"], Profile::Stateless, None)
                .await
                .is_err()
        );
        raw["result"]["resultType"] = json!("complete");
        raw["result"]["isError"] = json!(true);
        raw["result"]["content"] = json!([{"type":"text", "text":"private-error"}]);
        let result = policy
            .protect("write_draft", &raw["result"], Profile::Stateless, None)
            .await?;
        assert_eq!(result["isError"], true);
        assert!(result.get("structuredContent").is_none());
        assert!(!result.to_string().contains("private-error"));

        let error = json!({"jsonrpc":"2.0", "id":7, "error":{
            "code":-32042, "message":"private-protocol-error"
        }});
        assert!(
            terminal(error, &id, StatusCode::BAD_REQUEST)?
                .get("error")
                .is_some()
        );
        let error = policy.protect_error(None).await?;
        assert_eq!(error["code"], -32000);
        assert!(!error.to_string().contains("private-protocol-error"));
        Ok(())
    }
}
