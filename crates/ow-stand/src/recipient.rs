//! HTTP boundary for the local PostgreSQL history recipient.

use std::convert::Infallible;
use std::io::{self, stdout};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::body::{Body, to_bytes};
use hyper::header::{self, HeaderValue};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::attribution::{
    IdempotencyKey, MAX_GRANT_LIFETIME_SECONDS, Mutation, RESOURCE_ID, RecordSnapshot, Visibility,
    random_id, valid_digest,
};
use crate::history::{Database, IdempotentWrite};
use crate::write_message;

pub const ADDRESS_ENV: &str = "OW_HISTORY_RECIPIENT_ADDR";
pub const TOKEN_ENV: &str = "OW_HISTORY_RECIPIENT_TOKEN";
const PATH: &str = "/v1/history";
const MAX_WIRE_BYTES: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 16;
const MAX_PENDING: usize = 4;
const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_TIMEOUT: Duration = Duration::from_millis(1950);
const WORK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Serialize)]
struct Readiness<'a> {
    address: SocketAddrV4,
    token: &'a str,
    source_id: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    sha256: String,
    expires_at: u64,
}

impl Intent {
    fn new(sha256: &str, expires_at: u64) -> Self {
        Self {
            sha256: sha256.to_owned(),
            expires_at,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(valid_digest(&self.sha256), "invalid intent SHA-256");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            self.expires_at
                .checked_sub(now)
                .is_some_and(|remaining| (1..=MAX_GRANT_LIFETIME_SECONDS).contains(&remaining)),
            "intent is outside its grant window"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Describe {},
    Write {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent: Option<Intent>,
    },
    SetVisibility {
        visibility: Visibility,
    },
    Observe {
        intent_sha256: String,
    },
    WriteIdempotent {
        label: String,
        intent: Intent,
        key: IdempotencyKey,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientReply {
    source_id: String,
    result: RecipientResult,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum RecipientResult {
    Ready {},
    Written { revision: Option<u64> },
    Observed { snapshot: RecordSnapshot },
    Idempotent { write: IdempotentWrite },
}

impl Command {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Describe {} | Self::SetVisibility { .. } => {}
            Self::Write { label, intent } => {
                validate_label(label)?;
                if let Some(intent) = intent {
                    intent.validate()?;
                }
            }
            Self::Observe { intent_sha256 } => {
                ensure!(valid_digest(intent_sha256), "invalid intent SHA-256");
            }
            Self::WriteIdempotent { label, intent, key } => {
                validate_label(label)?;
                intent.validate()?;
                key.validate()?;
            }
        }
        Ok(())
    }

    fn execute(self, database: &Database) -> Result<RecipientResult> {
        match self {
            Self::Describe {} => {
                database.require_writable_primary()?;
                Ok(RecipientResult::Ready {})
            }
            Self::Write { label, intent } => Ok(RecipientResult::Written {
                revision: database.mutate(
                    Some(&label),
                    None,
                    intent
                        .as_ref()
                        .map(|intent| (intent.sha256.as_str(), intent.expires_at)),
                )?,
            }),
            Self::SetVisibility { visibility } => Ok(RecipientResult::Written {
                revision: database.mutate(None, Some(visibility.as_str()), None)?,
            }),
            Self::Observe { intent_sha256 } => Ok(RecipientResult::Observed {
                snapshot: database.observe(&intent_sha256)?,
            }),
            Self::WriteIdempotent { label, intent, key } => Ok(RecipientResult::Idempotent {
                write: database.mutate_idempotent(
                    &label,
                    &intent.sha256,
                    intent.expires_at,
                    &key,
                )?,
            }),
        }
    }
}

fn validate_label(label: &str) -> Result<()> {
    ensure!(
        (1..=200).contains(&label.len()) && !label.contains('\0'),
        "invalid fixture label"
    );
    Ok(())
}

struct Job {
    command: Command,
    deadline: Instant,
    response: oneshot::Sender<Result<RecipientResult>>,
}

struct Service {
    source_id: String,
    authorization: HeaderValue,
    jobs: mpsc::Sender<Job>,
}

/// Serve the independent loopback HTTP recipient using the PostgreSQL writer role.
pub fn serve() -> Result<()> {
    let database = Database::recipient_writer()?;
    let source_id = database
        .source_id()
        .context("missing recipient source ID")?
        .to_owned();
    let token = random_id()?;
    let authorization = bearer(&token)?;
    let (jobs, mut pending) = mpsc::channel::<Job>(MAX_PENDING);
    // The existing database uses a synchronous runtime. Keep all SQL, including
    // connection cleanup, on one worker outside the HTTP runtime.
    std::thread::Builder::new()
        .name("history-recipient-sql".to_owned())
        .spawn(move || {
            while let Some(job) = pending.blocking_recv() {
                if Instant::now() < job.deadline && !job.response.is_closed() {
                    let _ = job.response.send(job.command.execute(&database));
                }
            }
        })
        .context("start recipient SQL worker")?;
    let service = Arc::new(Service {
        source_id,
        authorization,
        jobs,
    });

    runtime()?.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let std::net::SocketAddr::V4(address) = listener.local_addr()? else {
            bail!("expected an IPv4 listener");
        };
        write_message(
            stdout().lock(),
            &Readiness {
                address,
                token: &token,
                source_id: &service.source_id,
            },
        )?;
        serve_connections(listener, move |request| {
            let service = service.clone();
            async move { service.handle(request).await }
        })
        .await
    })
}

pub(crate) async fn serve_connections<F>(
    listener: TcpListener,
    handle: impl Fn(Request<Body>) -> F + Clone + Send + Sync + 'static,
) -> Result<()>
where
    F: Future<Output = Response<Body>> + Send + 'static,
{
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {},
            stream = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (stream, _) = match stream {
                    Ok(stream) => stream,
                    Err(error) if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) => continue,
                    Err(error) => return Err(error.into()),
                };
                let handle = handle.clone();
                connections.spawn(async move {
                    let handler = service_fn(|request: Request<hyper::body::Incoming>| {
                        let response = handle(request.map(Body::new));
                        async move { Ok::<_, Infallible>(response.await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .keep_alive(false)
                        .max_buf_size(MAX_WIRE_BYTES)
                        .serve_connection(TokioIo::new(stream), handler)
                        .await;
                });
            }
        }
    }
}

impl Service {
    async fn job(&self, command: Command) -> Result<RecipientResult> {
        let (response, complete) = oneshot::channel();
        let deadline = Instant::now() + WORK_TIMEOUT;
        self.jobs
            .try_send(Job {
                command,
                deadline,
                response,
            })
            .map_err(|_| anyhow!("recipient SQL worker unavailable"))?;
        timeout(WORK_TIMEOUT, complete).await??
    }

    async fn handle(&self, request: Request<Body>) -> Response<Body> {
        match self.respond(request).await {
            Ok(reply) => match serde_json::to_vec(&reply) {
                Ok(payload) if payload.len() <= MAX_WIRE_BYTES => {
                    let mut response = Response::new(Body::from(payload));
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    response
                }
                _ => status(StatusCode::INTERNAL_SERVER_ERROR),
            },
            Err(error) => status(error),
        }
    }

    async fn respond(&self, request: Request<Body>) -> Result<RecipientReply, StatusCode> {
        if request.uri() != PATH {
            return Err(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::POST {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !exact_header(
            request.headers(),
            header::AUTHORIZATION,
            self.authorization.as_bytes(),
        ) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !json_headers(request.headers()) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }

        let body = timeout(BODY_TIMEOUT, to_bytes(request.into_body(), MAX_WIRE_BYTES))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let command: Command =
            serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        command.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
        let result = self
            .job(command)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(RecipientReply {
            source_id: self.source_id.clone(),
            result,
        })
    }
}

pub(crate) fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    if code == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

pub(crate) fn json_headers(headers: &HeaderMap) -> bool {
    !headers.contains_key(header::CONTENT_ENCODING)
        && exact_header(headers, header::CONTENT_TYPE, b"application/json")
}

pub(crate) fn exact_header(headers: &HeaderMap, name: header::HeaderName, expected: &[u8]) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().is_some_and(|value| {
        values.next().is_none() && bool::from(value.as_bytes().ct_eq(expected))
    })
}

pub(crate) fn bearer(token: &str) -> Result<HeaderValue> {
    ensure!(valid_digest(token), "invalid loopback bearer token");
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn address(value: &str) -> Result<SocketAddrV4> {
    let address: SocketAddrV4 = value.parse().context("invalid recipient address")?;
    ensure!(
        *address.ip() == Ipv4Addr::LOCALHOST && address.port() != 0,
        "recipient requires a numeric IPv4 loopback endpoint"
    );
    Ok(address)
}

pub(crate) fn runtime() -> Result<Runtime> {
    Ok(Builder::new_current_thread().enable_all().build()?)
}

pub(crate) struct RecipientClient {
    target: SocketAddrV4,
    authorization: HeaderValue,
    source_id: String,
    runtime: Runtime,
}

impl RecipientClient {
    pub(crate) fn connect() -> Result<Self> {
        let target = address(&std::env::var(ADDRESS_ENV).context("missing recipient address")?)?;
        let authorization = bearer(&std::env::var(TOKEN_ENV).context("missing recipient token")?)?;
        let runtime = runtime()?;
        let response = runtime.block_on(exchange(target, &authorization, Command::Describe {}))?;
        ensure!(
            matches!(response.result, RecipientResult::Ready {})
                && valid_digest(&response.source_id),
            "invalid recipient readiness response"
        );
        Ok(Self {
            target,
            authorization,
            source_id: response.source_id,
            runtime,
        })
    }

    pub(crate) fn source_id(&self) -> &str {
        &self.source_id
    }

    fn send(&self, command: Command) -> Result<RecipientResult> {
        let reply = self
            .runtime
            .block_on(exchange(self.target, &self.authorization, command))?;
        ensure!(
            reply.source_id == self.source_id,
            "recipient PostgreSQL source changed"
        );
        Ok(reply.result)
    }

    pub(crate) fn write(&self, label: &str, intent: Option<(&str, u64)>) -> Result<Option<u64>> {
        self.mutation(Command::Write {
            label: label.to_owned(),
            intent: intent.map(|(sha256, expires_at)| Intent::new(sha256, expires_at)),
        })
    }

    pub(crate) fn set_visibility(&self, visibility: Visibility) -> Result<Option<u64>> {
        self.mutation(Command::SetVisibility { visibility })
    }

    fn mutation(&self, command: Command) -> Result<Option<u64>> {
        let RecipientResult::Written { revision } = self.send(command)? else {
            bail!("unexpected recipient mutation result");
        };
        ensure!(revision != Some(0), "invalid recipient revision");
        Ok(revision)
    }

    pub(crate) fn observe(&self, intent_sha256: &str) -> Result<RecordSnapshot> {
        let RecipientResult::Observed { snapshot } = self.send(Command::Observe {
            intent_sha256: intent_sha256.to_owned(),
        })?
        else {
            bail!("unexpected recipient observation result");
        };
        Ok(snapshot)
    }

    pub(crate) fn write_idempotent(
        &self,
        label: &str,
        intent: &str,
        expires_at: u64,
        key: &IdempotencyKey,
    ) -> Result<IdempotentWrite> {
        let RecipientResult::Idempotent { write } = self.send(Command::WriteIdempotent {
            label: label.to_owned(),
            intent: Intent::new(intent, expires_at),
            key: key.clone(),
        })?
        else {
            bail!("unexpected recipient idempotent result");
        };
        if let IdempotentWrite::Applied(commit) | IdempotentWrite::Reused(commit) = &write {
            ensure!(
                commit.mutation
                    == (Mutation {
                        id: RESOURCE_ID.to_owned(),
                        label: label.to_owned()
                    })
                    && commit.revision > 0
                    && valid_digest(&commit.intent_sha256)
                    && (commit.intent_sha256 == intent)
                        == matches!(write, IdempotentWrite::Applied(_)),
                "invalid recipient commit receipt"
            );
        }
        Ok(write)
    }
}

async fn exchange(
    target: SocketAddrV4,
    authorization: &HeaderValue,
    command: Command,
) -> Result<RecipientReply> {
    timeout(CLIENT_TIMEOUT, async {
        let stream = TcpStream::connect(target)
            .await
            .context("connect to recipient")?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let mut connections = JoinSet::new();
        connections.spawn(connection);

        let request = Request::post(PATH)
            .header(header::HOST, target.to_string())
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, authorization.clone())
            .body(Body::from(serde_json::to_vec(&command)?))?;
        let response = client
            .send_request(request)
            .await
            .context("send recipient request")?;
        ensure!(
            response.status() == StatusCode::OK,
            "recipient returned HTTP {}",
            response.status()
        );
        ensure!(
            json_headers(response.headers()),
            "invalid recipient response media type"
        );
        let body = to_bytes(Body::new(response.into_body()), MAX_WIRE_BYTES)
            .await
            .map_err(|_| anyhow!("invalid or oversized recipient response"))?;
        serde_json::from_slice(&body).context("invalid recipient response JSON")
    })
    .await
    .context("recipient HTTP request timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Result<(Service, mpsc::Receiver<Job>)> {
        let (jobs, pending) = mpsc::channel(1);
        Ok((
            Service {
                source_id: "a".repeat(64),
                authorization: bearer(&"b".repeat(64))?,
                jobs,
            },
            pending,
        ))
    }

    fn request(service: &Service, body: impl Into<Body>) -> Result<Request<Body>> {
        Ok(Request::post(PATH)
            .header(header::AUTHORIZATION, service.authorization.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.into())?)
    }

    #[test]
    fn accepts_only_an_explicit_ipv4_loopback_endpoint_and_well_formed_token() {
        assert!(address("127.0.0.1:8123").is_ok());
        for endpoint in [
            "http://127.0.0.1:8123",
            "127.0.0.1:0",
            "127.0.0.2:8123",
            "localhost:8123",
            "[::1]:8123",
        ] {
            assert!(address(endpoint).is_err());
        }
        assert!(bearer("secret").is_err());
        assert!(bearer(&"a".repeat(64)).unwrap().is_sensitive());
    }

    #[tokio::test]
    async fn rejects_invalid_requests_before_the_sql_worker() -> Result<()> {
        let (service, mut pending) = service()?;
        let describe = r#"{"kind":"describe"}"#;
        let mut missing = request(&service, describe)?;
        missing.headers_mut().remove(header::AUTHORIZATION);
        assert_eq!(
            service.handle(missing).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let mut duplicate = request(&service, describe)?;
        duplicate
            .headers_mut()
            .append(header::AUTHORIZATION, service.authorization.clone());
        assert_eq!(
            service.handle(duplicate).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let mut compressed = request(&service, describe)?;
        compressed
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            service.handle(compressed).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let oversize = request(&service, vec![b' '; MAX_WIRE_BYTES + 1])?;
        assert_eq!(
            service.handle(oversize).await.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        for body in [
            r#"{"kind":"describe","unexpected":true}"#,
            r#"{"kind":"write","label":"\u0000"}"#,
            r#"{"kind":"observe","intent_sha256":"short"}"#,
        ] {
            assert_eq!(
                service.handle(request(&service, body)?).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert!(matches!(
            pending.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn authenticated_response_includes_the_bound_source() -> Result<()> {
        let (service, mut pending) = service()?;
        let worker = tokio::spawn(async move {
            let job = pending
                .recv()
                .await
                .context("test did not receive command")?;
            ensure!(
                matches!(job.command, Command::Describe {}),
                "unexpected test command"
            );
            let _ = job.response.send(Ok(RecipientResult::Ready {}));
            Ok::<_, anyhow::Error>(())
        });
        let response = service
            .handle(request(&service, r#"{"kind":"describe"}"#)?)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(json_headers(response.headers()));
        let payload = to_bytes(response.into_body(), MAX_WIRE_BYTES).await?;
        let reply: RecipientReply = serde_json::from_slice(&payload)?;
        assert_eq!(reply.source_id, service.source_id);
        assert!(matches!(reply.result, RecipientResult::Ready {}));
        worker.await??;
        Ok(())
    }
}
