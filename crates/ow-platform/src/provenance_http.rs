//! Receive sealed session journals from an operator-approved runtime boundary.

use std::{
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore};
use zeroize::Zeroizing;

use crate::{
    files::open_regular_file, gate::serve_http, parse_json, provenance::Policy, provenance_store,
    read_text, validate_sha256,
};

const MAX_REQUEST_BYTES: usize = 20 * 1024 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_FILE_BYTES: u64 = 66;

struct Receiver {
    store: PathBuf,
    policy: Policy,
    token_sha256: [u8; 32],
    capacity: Arc<Semaphore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    journal: String,
    checkpoint: String,
    checkpoint_sha256: String,
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn problem(status: StatusCode, message: &'static str) -> Response {
    no_store((status, Json(json!({ "error": message }))).into_response())
}

fn authorized(request: &Request, expected_sha256: &[u8; 32]) -> bool {
    let mut credentials = request.headers().get_all(header::AUTHORIZATION).iter();
    let value = credentials.next().and_then(|value| value.to_str().ok());
    let Some(token) = value.and_then(|value| value.strip_prefix("Bearer ")) else {
        return false;
    };
    if credentials.next().is_some() || validate_sha256(token).is_err() {
        return false;
    }
    let incoming: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    bool::from(incoming.ct_eq(expected_sha256))
}

fn token_hash(path: &Path) -> Result<[u8; 32]> {
    let file = open_regular_file(path, "a regular checkpoint receiver token file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        ensure!(
            file.metadata()?.permissions().mode() & 0o077 == 0,
            "checkpoint receiver token file must be private"
        );
    }
    let mut token = Zeroizing::new(String::new());
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut token)
        .context("read checkpoint receiver token")?;
    ensure!(
        token.len() as u64 <= MAX_TOKEN_FILE_BYTES,
        "checkpoint receiver token file exceeds byte limit"
    );
    let token = token
        .strip_suffix("\r\n")
        .or_else(|| token.strip_suffix('\n'))
        .unwrap_or(&token);
    validate_sha256(token)
        .context("checkpoint receiver token must be 64 lowercase hex characters")?;
    Ok(Sha256::digest(token.as_bytes()).into())
}

async fn accept(State(state): State<Arc<Receiver>>, request: Request) -> Response {
    if !authorized(&request, &state.token_sha256) {
        let mut response = problem(StatusCode::UNAUTHORIZED, "authentication required");
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    let json_content = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !json_content {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        );
    }
    let Ok(capacity) = Arc::clone(&state.capacity).try_acquire_owned() else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "checkpoint receiver busy");
    };
    let body = match tokio::time::timeout(
        BODY_TIMEOUT,
        to_bytes(request.into_body(), MAX_REQUEST_BYTES),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "could not read bounded request body",
            );
        }
        Err(_) => return problem(StatusCode::REQUEST_TIMEOUT, "request body timeout"),
    };
    tokio::task::spawn_blocking(move || {
        let _capacity = capacity;
        let submission = std::str::from_utf8(&body)
            .map_err(anyhow::Error::from)
            .and_then(parse_json::<Submission>);
        drop(body);
        let Ok(submission) = submission else {
            return problem(StatusCode::BAD_REQUEST, "invalid checkpoint submission");
        };
        match provenance_store::accept(
            &state.store,
            &submission.journal,
            &submission.checkpoint,
            &submission.checkpoint_sha256,
            &state.policy,
        ) {
            Ok(journal) => no_store(
                Json(json!({
                    "schema": "openwitness.provenance-receiver-receipt/v1",
                    "run_id": journal.run_id,
                    "artifact_sha256": journal.artifact_sha256,
                    "checkpoint_sha256": journal.checkpoint_sha256,
                    "head_sha256": journal.head_sha256,
                    "policy_sha256": journal.policy_sha256,
                    "entry_count": journal.entry_count,
                }))
                .into_response(),
            ),
            Err(error) if error.downcast_ref::<std::io::Error>().is_some() => problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "checkpoint store unavailable",
            ),
            Err(_) => problem(StatusCode::CONFLICT, "checkpoint could not be accepted"),
        }
    })
    .await
    .unwrap_or_else(|_| {
        problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "checkpoint worker failed",
        )
    })
}

/// Start the authenticated checkpoint receiver on a local address.
pub fn serve(store: &Path, policy: &Path, token_file: &Path, address: SocketAddr) -> Result<()> {
    ensure!(
        address.ip().is_loopback(),
        "checkpoint receiver must listen on loopback"
    );
    let store = store.canonicalize().context("resolve checkpoint store")?;
    provenance_store::validate_root(&store)?;
    let policy: Policy = parse_json(&read_text(policy)?)?;
    policy.validate()?;
    let state = Arc::new(Receiver {
        store,
        policy,
        token_sha256: token_hash(token_file)?,
        capacity: Arc::new(Semaphore::new(1)),
    });
    let application = Router::new()
        .route(
            "/healthz",
            get(|| async { no_store(StatusCode::NO_CONTENT.into_response()) }),
        )
        .route("/v1/checkpoints", post(accept))
        .with_state(state);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            #[cfg(unix)]
            let shutdown = {
                use tokio::signal::unix::{SignalKind, signal};
                let mut terminate = signal(SignalKind::terminate())?;
                let mut interrupt = signal(SignalKind::interrupt())?;
                async move {
                    tokio::select! {
                        _ = terminate.recv() => {},
                        _ = interrupt.recv() => {},
                    }
                }
            };
            #[cfg(not(unix))]
            let shutdown = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            let listener = TcpListener::bind(address).await?;
            eprintln!(
                "openwitness provenance listening on {}",
                listener.local_addr()?
            );
            serve_http(listener, application, shutdown, HEADER_TIMEOUT).await?;
            Ok(())
        })
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::*;

    #[test]
    fn receiver_requires_a_private_bounded_token_file() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let path = file.path();
        let token = "12".repeat(32);
        fs::write(path, format!("{token}\r\n"))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        assert!(
            token_hash(path)
                .unwrap_err()
                .to_string()
                .contains("must be private")
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            token_hash(path)?.as_slice(),
            Sha256::digest(token.as_bytes()).as_slice()
        );
        fs::write(path, format!("{token}\n\n\n"))?;
        assert!(
            token_hash(path)
                .unwrap_err()
                .to_string()
                .contains("exceeds byte limit")
        );
        Ok(())
    }
}
