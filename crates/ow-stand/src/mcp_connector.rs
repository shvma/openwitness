//! Loopback MCP connector for the guarded PostgreSQL pilot.

use std::{
    io::stdout,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use hyper::{
    Method, Request, Response, StatusCode,
    header::{self, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

use crate::{
    attribution::{self, Mutation, Operation, Reply, valid_digest},
    recipient::{bearer, exact_header, json_headers, runtime, serve_connections, status},
    write_message,
};

pub const UPSTREAM_ENV: &str = "OW_MCP_CONNECTOR_UPSTREAM";
pub const TOKEN_ENV: &str = "OW_MCP_CONNECTOR_TOKEN";
const VERSION: &str = "2026-07-28";
const MAX_REQUEST_BYTES: usize = 8 * 1024;
const MAX_IN_FLIGHT_WRITES: usize = 4;
const SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Serialize)]
struct Ready {
    endpoint: String,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum RpcId {
    Number(i64),
    Text(String),
}

impl RpcId {
    fn is_valid(&self) -> bool {
        match self {
            Self::Number(value) => value.unsigned_abs() <= SAFE_INTEGER,
            Self::Text(value) => {
                !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rpc {
    jsonrpc: String,
    id: RpcId,
    method: String,
    params: Params,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    #[serde(rename = "_meta")]
    meta: Meta,
    name: Option<String>,
    arguments: Option<Mutation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    #[serde(rename = "io.modelcontextprotocol/protocolVersion")]
    version: String,
    #[serde(rename = "io.modelcontextprotocol/clientCapabilities")]
    _capabilities: Option<serde_json::Map<String, Value>>,
    #[serde(rename = "io.modelcontextprotocol/clientInfo")]
    _client_info: Option<serde_json::Map<String, Value>>,
    #[serde(rename = "openwitness.io/stand-attribution")]
    attribution: Option<Ticket>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    address: SocketAddrV4,
    ticket: String,
}

struct Connector {
    authority: String,
    upstream: SocketAddrV4,
    authorization: HeaderValue,
    writes: Arc<Semaphore>,
}

/// Serve the local MCP profile with a single configured attribution stand.
pub fn serve() -> Result<()> {
    let upstream = std::env::var(UPSTREAM_ENV)
        .context("missing MCP connector upstream")?
        .parse::<SocketAddrV4>()
        .context("invalid MCP connector upstream")?;
    ensure!(
        *upstream.ip() == Ipv4Addr::LOCALHOST && upstream.port() != 0,
        "MCP connector upstream must be on 127.0.0.1 with a nonzero port"
    );
    let authorization =
        bearer(&std::env::var(TOKEN_ENV).context("missing MCP connector bearer token")?)?;
    runtime()?.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let authority = listener.local_addr()?.to_string();
        write_message(
            stdout().lock(),
            &Ready {
                endpoint: format!("http://{authority}/mcp"),
            },
        )?;
        let connector = Arc::new(Connector {
            authority,
            upstream,
            authorization,
            writes: Arc::new(Semaphore::new(MAX_IN_FLIGHT_WRITES)),
        });
        serve_connections(listener, move |request| {
            let connector = connector.clone();
            async move { connector.handle(request).await }
        })
        .await
    })
}

impl Connector {
    async fn handle(&self, request: Request<Body>) -> Response<Body> {
        match self.respond(request).await {
            Ok(reply) => {
                let mut response = Response::new(Body::from(reply.to_string()));
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                response
            }
            Err(code) => status(code),
        }
    }

    async fn respond(&self, request: Request<Body>) -> Result<Value, StatusCode> {
        if request.uri() != "/mcp" {
            return Err(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::POST {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let headers = request.headers();
        if headers.contains_key(header::ORIGIN)
            || !exact_header(headers, header::HOST, self.authority.as_bytes())
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if !exact_header(
            headers,
            header::AUTHORIZATION,
            self.authorization.as_bytes(),
        ) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !json_headers(headers) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let (parts, body) = request.into_parts();
        let body = timeout(Duration::from_secs(2), to_bytes(body, MAX_REQUEST_BYTES))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let request: Rpc = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let params = request.params;
        if request.jsonrpc != "2.0"
            || !request.id.is_valid()
            || params.meta.version != VERSION
            || !exact_header(
                &parts.headers,
                header::HeaderName::from_static("mcp-protocol-version"),
                VERSION.as_bytes(),
            )
            || !exact_header(
                &parts.headers,
                header::HeaderName::from_static("mcp-method"),
                request.method.as_bytes(),
            )
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let result = if request.method == "tools/call" {
            if params.name.as_deref() != Some("set_label")
                || !exact_header(
                    &parts.headers,
                    header::HeaderName::from_static("mcp-name"),
                    b"set_label",
                )
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let ticket = params.meta.attribution.ok_or(StatusCode::FORBIDDEN)?;
            let mutation = params.arguments.ok_or(StatusCode::BAD_REQUEST)?;
            self.apply(ticket, mutation).await?
        } else {
            if params.name.is_some()
                || params.arguments.is_some()
                || params.meta.attribution.is_some()
                || parts.headers.contains_key("mcp-name")
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            match request.method.as_str() {
                "server/discover" => json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "supportedVersions": [VERSION], "capabilities": {"tools": {}}
                }),
                "tools/list" => json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "tools": [{
                        "name": "set_label", "description": "Set a label on the pilot resource",
                        "inputSchema": {
                            "type": "object", "required": ["id", "label"], "additionalProperties": false,
                            "properties": {"id": {"const": attribution::RESOURCE_ID},
                                           "label": {"type": "string", "minLength": 1, "maxLength": 200,
                                                     "description": "Between 1 and 200 bytes in UTF-8"}}
                        }
                    }]
                }),
                _ => return Err(StatusCode::BAD_REQUEST),
            }
        };
        Ok(json!({"jsonrpc": "2.0", "id": request.id, "result": result}))
    }

    async fn apply(&self, ticket: Ticket, mutation: Mutation) -> Result<Value, StatusCode> {
        if ticket.address != self.upstream || !valid_digest(&ticket.ticket) {
            return Err(StatusCode::FORBIDDEN);
        }
        mutation.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
        let permit = self
            .writes
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let upstream = self.upstream;
        let reply = tokio::task::spawn_blocking(move || {
            // Keep the slot occupied even if the HTTP caller disconnects during the write.
            let _permit = permit;
            attribution::request(upstream, ticket.ticket, Operation::Apply { mutation })
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let (text, is_error) = match reply {
            Reply::Written => ("Updated", false),
            Reply::Reused { .. } => ("Original write reused", false),
            Reply::Conflict => ("Business operation conflicts with the original write", true),
            Reply::Rejected => ("The attribution stand rejected the mutation", true),
            _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
        };
        Ok(json!({
            "resultType": "complete", "content": [{"type": "text", "text": text}],
            "structuredContent": reply, "isError": is_error
        }))
    }
}
