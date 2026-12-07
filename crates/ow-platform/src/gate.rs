//! The HTTP admission gate shares its decision path with the offline CLI.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    future::Future,
    io::{self, Write},
    marker::PhantomData,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use ow_admission::{
    DecisionStatus, Envelope, EnvelopeSignature, MAX_SIGNATURES, ReasonCode, Subject,
    VerificationBudget,
};
use ow_core::interface::sha256_hex;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::json;
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
};

pub use crate::release::{ReleasePolicy, unix_time};
use crate::{
    files::ReadBudget,
    kubernetes::{
        DenialReason, KubernetesCatalog, KubernetesEvidence, KubernetesRelease,
        KubernetesReleaseFile, MAX_REVIEW_BYTES, Review,
    },
    parse_json,
    suite::{MAX_SCENARIOS, SuitePolicy},
    validate_sha256,
};

const CATALOG_SCHEMA: &str = "openwitness.gate/v1";
const CATALOG_DIGEST_HEADER: &str = "x-openwitness-catalog-sha256";
const MAX_REQUEST_BYTES: usize = 24 * 1024 * 1024;
const MAX_DECISION_BYTES: usize = 1024 * 1024;
const MAX_PARALLEL_REQUESTS: usize = 8;
const MAX_PARALLEL_REVIEWS: usize = 2;
const MAX_CONNECTIONS: usize = 128;
const MAX_HTTP_BUFFER: usize = 32 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IN_FLIGHT_BODY_BYTES: usize = 2 * MAX_REQUEST_BYTES;
const MAX_CATALOG_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CATALOG_SOURCE_FILES: usize = 1536;
const MAX_CATALOG_SUBJECTS: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    schema: String,
    subjects: Vec<ConfiguredSubject>,
    #[serde(default)]
    kubernetes_releases: Vec<KubernetesReleaseFile>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfiguredSubject {
    Single(SingleSubject),
    Suite(SuiteSubject),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleSubject {
    name: String,
    contract: PathBuf,
    policy: PathBuf,
    requirements: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteSubject {
    name: String,
    suite: PathBuf,
}

impl ConfiguredSubject {
    fn name(&self) -> &str {
        match self {
            Self::Single(subject) => &subject.name,
            Self::Suite(subject) => &subject.name,
        }
    }
}

enum SubjectPolicy {
    Single(Box<ReleasePolicy>),
    Suite(SuitePolicy),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateRequest {
    subject: Object<Subject>,
    attestation: Option<RequestEnvelope>,
    scenario_attestations: Option<ScenarioAttestations>,
    expected_catalog_sha256: Option<String>,
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(from = "Object<EnvelopeFields>")]
struct RequestEnvelope(Envelope);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvelopeFields {
    payload_type: String,
    payload: String,
    #[serde(deserialize_with = "read_signatures")]
    signatures: Vec<EnvelopeSignature>,
}

impl From<Object<EnvelopeFields>> for RequestEnvelope {
    fn from(Object(fields): Object<EnvelopeFields>) -> Self {
        Self(Envelope {
            payload_type: fields.payload_type,
            payload: fields.payload,
            signatures: fields.signatures,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureFields {
    #[serde(default)]
    keyid: String,
    sig: String,
}

fn read_signatures<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<EnvelopeSignature>, D::Error> {
    struct SignaturesVisitor;

    impl<'de> Visitor<'de> for SignaturesVisitor {
        type Value = Vec<EnvelopeSignature>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a DSSE signature array")
        }

        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
            let mut signatures = Vec::new();
            while let Some(Object(signature)) = seq.next_element::<Object<SignatureFields>>()? {
                // Keep one marker beyond the limit so verification still returns a denial
                // for a well-formed envelope with too many signatures.
                if signatures.len() <= MAX_SIGNATURES {
                    signatures.push(EnvelopeSignature {
                        keyid: signature.keyid,
                        sig: signature.sig,
                    });
                }
            }
            Ok(signatures)
        }
    }

    deserializer.deserialize_seq(SignaturesVisitor)
}

#[derive(Default)]
struct ScenarioAttestations(BTreeMap<String, Envelope>);

impl<'de> Deserialize<'de> for ScenarioAttestations {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScenariosVisitor;

        impl<'de> Visitor<'de> for ScenariosVisitor {
            type Value = ScenarioAttestations;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of unique scenario IDs to DSSE envelopes")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut attestations = BTreeMap::new();
                while let Some(id) = map.next_key::<String>()? {
                    if attestations.len() == MAX_SCENARIOS {
                        return Err(de::Error::custom("too many supplied scenarios"));
                    }
                    let Entry::Vacant(entry) = attestations.entry(id) else {
                        return Err(de::Error::custom("duplicate scenario ID"));
                    };
                    entry.insert(map.next_value::<RequestEnvelope>()?.0);
                }
                Ok(ScenarioAttestations(attestations))
            }
        }

        deserializer.deserialize_map(ScenariosVisitor)
    }
}

struct GateState {
    active: RwLock<Option<Arc<CatalogSnapshot>>>,
    admit: RequestBudget,
    reviews: RequestBudget,
    metrics: metrics::Metrics,
}

mod metrics;

struct RequestBudget {
    limit: usize,
    timeout: Duration,
    capacity: Arc<Semaphore>,
    body_capacity: Arc<Semaphore>,
}

impl RequestBudget {
    fn new(limit: usize, timeout: Duration, requests: usize, bytes: usize) -> Self {
        Self {
            limit,
            timeout,
            capacity: Arc::new(Semaphore::new(requests)),
            body_capacity: Arc::new(Semaphore::new(bytes)),
        }
    }
}

struct CatalogSnapshot {
    policies: BTreeMap<String, SubjectPolicy>,
    kubernetes: KubernetesCatalog,
    fingerprint: HeaderValue,
    pinned_source: Option<(PathBuf, PathBuf)>,
}

impl GateState {
    fn new(active: CatalogSnapshot) -> Self {
        Self {
            active: RwLock::new(Some(Arc::new(active))),
            admit: RequestBudget::new(
                MAX_REQUEST_BYTES,
                Duration::from_secs(10),
                MAX_PARALLEL_REQUESTS,
                MAX_IN_FLIGHT_BODY_BYTES,
            ),
            reviews: RequestBudget::new(
                MAX_REVIEW_BYTES,
                Duration::from_secs(2),
                MAX_PARALLEL_REVIEWS,
                MAX_PARALLEL_REVIEWS * MAX_REVIEW_BYTES,
            ),
            metrics: metrics::Metrics::default(),
        }
    }

    fn snapshot(&self) -> Option<Arc<CatalogSnapshot>> {
        let current = self.active.read().ok()?.clone()?;
        if let Some((source, resolved)) = &current.pinned_source
            && source.canonicalize().ok().as_ref() != Some(resolved)
        {
            return None;
        }
        Some(current)
    }

    fn still_active(&self, snapshot: &Arc<CatalogSnapshot>) -> bool {
        self.snapshot()
            .is_some_and(|current| Arc::ptr_eq(&current, snapshot))
    }

    #[cfg(unix)]
    async fn reload(&self, path: PathBuf, expected: Option<String>) -> Result<HeaderValue> {
        *self
            .active
            .write()
            .map_err(|_| anyhow::anyhow!("catalog lock poisoned"))? = None;
        let replacement =
            tokio::task::spawn_blocking(move || pinned_catalog(&path, expected.as_deref()))
                .await??;
        let fingerprint = replacement.fingerprint.clone();
        *self
            .active
            .write()
            .map_err(|_| anyhow::anyhow!("catalog lock poisoned"))? = Some(Arc::new(replacement));
        Ok(fingerprint)
    }
}

pub fn catalog_fingerprint(path: &Path) -> Result<String> {
    Ok(read_catalog(path)?.fingerprint.to_str()?.to_owned())
}

fn pinned_catalog(path: &Path, expected: Option<&str>) -> Result<CatalogSnapshot> {
    let Some(expected) = expected else {
        return read_catalog(path);
    };
    validate_sha256(expected)?;
    let resolved = path
        .canonicalize()
        .context("resolve pinned admission catalog")?;
    let mut catalog = read_catalog(&resolved)?;
    ensure!(
        catalog.fingerprint.as_bytes() == expected.as_bytes(),
        "admission catalog fingerprint does not match the deployment pin"
    );
    ensure!(
        path.canonicalize()? == resolved,
        "pinned admission catalog changed while loading"
    );
    catalog.pinned_source = Some((path.to_owned(), resolved));
    Ok(catalog)
}

fn read_catalog(path: &Path) -> Result<CatalogSnapshot> {
    read_catalog_with_budget(
        path,
        &mut ReadBudget::new(MAX_CATALOG_SOURCE_BYTES, MAX_CATALOG_SOURCE_FILES),
    )
}

fn read_catalog_with_budget(path: &Path, budget: &mut ReadBudget) -> Result<CatalogSnapshot> {
    // Resolve a versioned catalog directory once before opening its relative files.
    let path = path.canonicalize().context("resolve admission catalog")?;
    let catalog: Catalog = parse_json(&budget.read_text(&path)?)?;
    ensure!(
        catalog.schema == CATALOG_SCHEMA,
        "invalid admission catalog schema"
    );
    ensure!(
        !catalog.subjects.is_empty(),
        "admission catalog has no subjects"
    );
    ensure!(
        catalog.subjects.len() <= MAX_CATALOG_SUBJECTS,
        "too many admission catalog subjects"
    );
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut policies = BTreeMap::new();
    for subject in catalog.subjects {
        let name = subject.name();
        Subject::validate_name(name).context("invalid subject name in admission catalog")?;
        ensure!(
            !policies.contains_key(name),
            "repeated subject name in admission catalog"
        );
        let policy = match &subject {
            ConfiguredSubject::Single(subject) => ReleasePolicy::from_contents(
                &budget.read_text(&parent.join(&subject.contract))?,
                &budget.read_text(&parent.join(&subject.policy))?,
                &budget.read_text(&parent.join(&subject.requirements))?,
            )
            .map(|policy| SubjectPolicy::Single(Box::new(policy))),
            ConfiguredSubject::Suite(subject) => {
                SuitePolicy::load_with_budget(&parent.join(&subject.suite), Some(budget))
                    .map(SubjectPolicy::Suite)
            }
        }
        .with_context(|| format!("load policy for {name}"))?;
        policies.insert(name.to_owned(), policy);
    }
    let revisions: BTreeMap<_, _> = policies
        .iter()
        .map(|(name, policy)| {
            let revision = match policy {
                SubjectPolicy::Single(policy) => ("single", policy.revision_sha256()),
                SubjectPolicy::Suite(policy) => ("suite", policy.revision_sha256()),
            };
            (name, revision)
        })
        .collect();
    let kubernetes = KubernetesCatalog::load(parent, catalog.kubernetes_releases, budget)?;
    for release in kubernetes.releases() {
        match (policies.get(&release.subject), &release.evidence) {
            (Some(SubjectPolicy::Single(_)), KubernetesEvidence::Single(_)) => {}
            (Some(SubjectPolicy::Suite(policy)), KubernetesEvidence::Suite(attestations)) => {
                policy.validate_attestations(attestations)?;
            }
            _ => anyhow::bail!(
                "Kubernetes release evidence does not match a configured subject policy"
            ),
        }
    }
    let serialized = match kubernetes.revision()? {
        Some(kubernetes_revision) => {
            serde_json::to_vec(&(CATALOG_SCHEMA, revisions, kubernetes_revision))?
        }
        None => serde_json::to_vec(&(CATALOG_SCHEMA, revisions))?,
    };
    let fingerprint = sha256_hex(&serialized);
    Ok(CatalogSnapshot {
        policies,
        kubernetes,
        fingerprint: HeaderValue::from_str(&fingerprint)?,
        pinned_source: None,
    })
}

fn error(code: StatusCode, message: &'static str) -> Response {
    no_store((code, Json(json!({ "error": message }))).into_response())
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Default)]
struct DecisionBody(Vec<u8>);

impl Write for DecisionBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_DECISION_BYTES - self.0.len() {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn reply(status: DecisionStatus, decision: impl Serialize) -> Response {
    let code = match status {
        DecisionStatus::Allow => StatusCode::OK,
        DecisionStatus::Deny => StatusCode::FORBIDDEN,
        DecisionStatus::Review => StatusCode::CONFLICT,
    };
    let mut body = DecisionBody::default();
    match serde_json::to_writer(&mut body, &decision) {
        Ok(()) => (code, [(header::CONTENT_TYPE, "application/json")], body.0).into_response(),
        Err(failure) if failure.io_error_kind() == Some(io::ErrorKind::FileTooLarge) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "admission decision exceeds response size limit",
        ),
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not serialize admission decision",
        ),
    }
}

fn catalog_unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "admission catalog unavailable",
    )
}

fn with_catalog(mut response: Response, snapshot: &CatalogSnapshot) -> Response {
    response
        .headers_mut()
        .insert(CATALOG_DIGEST_HEADER, snapshot.fingerprint.clone());
    no_store(response)
}

async fn readiness(State(state): State<Arc<GateState>>) -> Response {
    match state.snapshot() {
        Some(snapshot) => with_catalog(StatusCode::NO_CONTENT.into_response(), &snapshot),
        None => catalog_unavailable(),
    }
}

async fn request_body(
    budget: &RequestBudget,
    request: Request,
) -> Result<(Bytes, OwnedSemaphorePermit, OwnedSemaphorePermit), Box<Response>> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|header| header.to_str().ok());
    if !content_type.is_some_and(|header| {
        header
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return Err(Box::new(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        )));
    }
    let content_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|header| header.to_str().ok())
        .and_then(|length| length.parse::<u64>().ok())
        .unwrap_or(budget.limit as u64);
    if content_length > budget.limit as u64 {
        return Err(Box::new(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds limit",
        )));
    }
    let Ok(capacity) = Arc::clone(&budget.capacity).try_acquire_owned() else {
        return Err(Box::new(metrics::classified(
            error(StatusCode::SERVICE_UNAVAILABLE, "admission service busy"),
            metrics::Outcome::Busy,
        )));
    };
    let Ok(body_capacity) =
        Arc::clone(&budget.body_capacity).try_acquire_many_owned(content_length as u32)
    else {
        return Err(Box::new(metrics::classified(
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "admission request byte budget is busy",
            ),
            metrics::Outcome::Busy,
        )));
    };
    let body = match tokio::time::timeout(
        budget.timeout,
        to_bytes(request.into_body(), content_length as usize),
    )
    .await
    {
        Err(_) => {
            return Err(Box::new(error(
                StatusCode::REQUEST_TIMEOUT,
                "request body timeout",
            )));
        }
        Ok(Err(_)) => {
            return Err(Box::new(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "could not read bounded request body",
            )));
        }
        Ok(Ok(body)) => body,
    };
    Ok((body, capacity, body_capacity))
}

async fn handle(State(state): State<Arc<GateState>>, request: Request) -> Response {
    let (body, capacity, body_capacity) = match request_body(&state.admit, request).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    tokio::task::spawn_blocking(move || {
        let _capacity = capacity;
        let _body_capacity = body_capacity;
        let input = serde_json::from_slice::<Object<GateRequest>>(&body);
        drop(body);
        let Ok(Object(input)) = input else {
            return error(StatusCode::BAD_REQUEST, "invalid admission request");
        };
        let Some(snapshot) = state.snapshot() else {
            return catalog_unavailable();
        };
        if let Some(expected) = &input.expected_catalog_sha256 {
            if validate_sha256(expected).is_err() {
                return error(StatusCode::BAD_REQUEST, "invalid catalog SHA-256");
            }
            if snapshot.fingerprint.as_bytes() != expected.as_bytes() {
                return with_catalog(
                    error(StatusCode::PRECONDITION_FAILED, "catalog revision mismatch"),
                    &snapshot,
                );
            }
        }
        let subject = input.subject.0;
        let Some(policy) = snapshot.policies.get(&subject.name) else {
            return error(
                StatusCode::NOT_FOUND,
                "subject has no configured admission policy",
            );
        };
        let Ok(now) = unix_time() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "clock unavailable");
        };
        let response = match (policy, input.attestation, input.scenario_attestations) {
            (SubjectPolicy::Single(policy), attestation, None) => policy
                .decide(subject, attestation.as_ref().map(|item| &item.0), now)
                .map(|decision| reply(decision.status, decision)),
            (SubjectPolicy::Suite(policy), None, attestations) => policy
                .decide(subject, &attestations.unwrap_or_default().0, now)
                .map(|decision| reply(decision.status, decision)),
            _ => {
                return error(
                    StatusCode::BAD_REQUEST,
                    "evidence form does not match configured subject policy",
                );
            }
        };
        if !state.still_active(&snapshot) {
            return catalog_unavailable();
        }
        match response {
            Ok(response) => with_catalog(response, &snapshot),
            Err(_) => error(
                StatusCode::BAD_REQUEST,
                "could not evaluate admission request",
            ),
        }
    })
    .await
    .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "admission worker failed"))
}

async fn handle_kubernetes(State(state): State<Arc<GateState>>, request: Request) -> Response {
    let (body, capacity, body_capacity) = match request_body(&state.reviews, request).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    tokio::task::spawn_blocking(move || {
        let _capacity = capacity;
        let _body_capacity = body_capacity;
        let Ok(review) = std::str::from_utf8(&body)
            .map_err(anyhow::Error::from)
            .and_then(Review::parse)
        else {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid Kubernetes AdmissionReview",
            );
        };
        drop(body);
        let Some(snapshot) = state.snapshot() else {
            return catalog_unavailable();
        };
        let Ok(now) = unix_time() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "clock unavailable");
        };
        let mut budget = VerificationBudget::default();
        let result = review
            .pod()
            .map_err(|_| DenialReason::InvalidPodProfile)
            .and_then(|pod| {
                snapshot.kubernetes.verify(&pod, |release| {
                    let Some(policy) = snapshot.policies.get(&release.subject) else {
                        return Err(DenialReason::EvidenceRejected);
                    };
                    decide_kubernetes_release(policy, release, now, &mut budget)
                })
            });
        if !state.still_active(&snapshot) {
            return catalog_unavailable();
        }
        let outcome = if result.is_ok() {
            metrics::Outcome::Allow
        } else {
            metrics::Outcome::Deny
        };
        let response = review.response(result.err());
        metrics::classified(
            with_catalog(Json(response).into_response(), &snapshot),
            outcome,
        )
    })
    .await
    .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "admission worker failed"))
}

fn decide_kubernetes_release(
    policy: &SubjectPolicy,
    release: &KubernetesRelease,
    now: u64,
    budget: &mut VerificationBudget,
) -> Result<(), DenialReason> {
    let (status, budget_exhausted) = match (policy, &release.evidence) {
        (SubjectPolicy::Single(policy), KubernetesEvidence::Single(envelope)) => {
            let decision = policy
                .decide_isolated_oci_with_budget(
                    release.subject.clone(),
                    &release.image,
                    Some(envelope),
                    now,
                    budget,
                )
                .map_err(|_| DenialReason::EvidenceRejected)?;
            (
                decision.status,
                decision
                    .reasons
                    .iter()
                    .any(|reason| reason.code == ReasonCode::VerificationBudgetExceeded),
            )
        }
        (SubjectPolicy::Suite(policy), KubernetesEvidence::Suite(attestations)) => {
            let decision = policy
                .decide_isolated_oci_with_budget(
                    release.subject.clone(),
                    &release.image,
                    attestations,
                    now,
                    budget,
                )
                .map_err(|_| DenialReason::EvidenceRejected)?;
            (
                decision.status,
                decision
                    .scenarios
                    .values()
                    .flat_map(|scenario| &scenario.reasons)
                    .any(|reason| reason.code == ReasonCode::VerificationBudgetExceeded),
            )
        }
        _ => return Err(DenialReason::EvidenceRejected),
    };
    if status == DecisionStatus::Allow {
        Ok(())
    } else if budget_exhausted {
        Err(DenialReason::VerificationBudgetExceeded)
    } else {
        Err(DenialReason::EvidenceRejected)
    }
}

pub fn serve(
    path: &Path,
    address: SocketAddr,
    allow_non_loopback: bool,
    expected: Option<&str>,
) -> Result<()> {
    serve_with_metrics(path, address, allow_non_loopback, expected, false)
}

pub fn serve_with_metrics(
    path: &Path,
    address: SocketAddr,
    allow_non_loopback: bool,
    expected: Option<&str>,
    enable_metrics: bool,
) -> Result<()> {
    ensure!(
        address.ip().is_loopback() || allow_non_loopback,
        "admission service requires --allow-non-loopback for a non-loopback address"
    );
    let state = Arc::new(GateState::new(pinned_catalog(path, expected)?));
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            #[cfg(unix)]
            let shutdown = {
                use tokio::signal::unix::{SignalKind, signal};

                let mut hangup = signal(SignalKind::hangup())?;
                let mut terminate = signal(SignalKind::terminate())?;
                let mut interrupt = signal(SignalKind::interrupt())?;
                let state = Arc::clone(&state);
                let path = path.to_owned();
                let expected = expected.map(str::to_owned);
                tokio::spawn(async move {
                    while hangup.recv().await.is_some() {
                        match state.reload(path.clone(), expected.clone()).await {
                            Ok(revision) => eprintln!("openwitness catalog reloaded {revision:?}"),
                            Err(error) => eprintln!("openwitness catalog reload failed: {error:#}"),
                        }
                    }
                });
                async move {
                    tokio::select! {
                        _ = terminate.recv() => {},
                        _ = interrupt.recv() => {},
                    }
                }
            };
            #[cfg(not(unix))]
            let shutdown = async {
                if let Err(error) = tokio::signal::ctrl_c().await {
                    eprintln!("openwitness shutdown signal unavailable: {error}");
                }
            };
            let listener = TcpListener::bind(address).await?;
            eprintln!("openwitness listening on {}", listener.local_addr()?);
            let mut app = Router::new()
                .route("/v1/admit", post(handle))
                .route("/v1/kubernetes/admission", post(handle_kubernetes));
            if enable_metrics {
                app = app
                    .route_layer(middleware::from_fn_with_state(
                        Arc::clone(&state),
                        metrics::record,
                    ))
                    .route("/metrics", get(metrics::scrape));
            }
            let app = app
                .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
                .route("/readyz", get(readiness))
                .with_state(state);
            serve_http(listener, app, shutdown, HEADER_TIMEOUT)
                .await
                .context("serve admission")
        })
}

pub(crate) async fn serve_http(
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()>,
    header_timeout: Duration,
) -> io::Result<()> {
    let (closing, _) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            stream = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (stream, _) = match stream {
                    Ok(stream) => stream,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
                    Err(error) => return Err(error),
                };
                let mut closing = closing.subscribe();
                let app = TowerToHyperService::new(app.clone());
                connections.spawn(async move {
                    let mut http = http1::Builder::new();
                    http.timer(TokioTimer::new())
                        .header_read_timeout(header_timeout)
                        .max_buf_size(MAX_HTTP_BUFFER);
                    let connection = http.serve_connection(TokioIo::new(stream), app);
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = &mut connection => {},
                        _ = closing.changed() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    let _ = closing.send(true);
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use serde_json::Value;
    use std::fs;

    #[test]
    fn catalog_budget_counts_nested_policies_and_shared_references() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let contract = include_str!("../../../examples/draft/effect-contract.json");
        let (_, public_key) = ow_admission::generate_keypair()?;
        let policy = json!({
            "schema": "openwitness.trust-policy/v1",
            "trusted_issuers": {"fixture": public_key},
            "required_checks": ["draft.private"],
            "max_age_seconds": 60,
        })
        .to_string();
        let requirements = json!({
            "schema": "openwitness.requirements/v1",
            "scenario_sha256": "1".repeat(64),
            "configuration_sha256": "2".repeat(64),
        })
        .to_string();
        let suite = json!({
            "schema": "openwitness.suite/v1",
            "scenarios": [{"id": "draft", "contract": "contract", "policy": "policy",
                           "requirements": "requirements"}],
        })
        .to_string();
        let catalog = json!({
            "schema": "openwitness.gate/v1",
            "subjects": [
                {"name": "example/direct", "contract": "contract", "policy": "policy",
                 "requirements": "requirements"},
                {"name": "example/suite", "suite": "suite"},
            ],
        })
        .to_string();
        for (name, body) in [
            ("contract", contract),
            ("policy", policy.as_str()),
            ("requirements", requirements.as_str()),
            ("suite", suite.as_str()),
            ("catalog", catalog.as_str()),
        ] {
            fs::write(root.join(name), body)?;
        }
        let bytes =
            catalog.len() + suite.len() + 2 * (contract.len() + policy.len() + requirements.len());
        let path = root.join("catalog");
        let exact = read_catalog_with_budget(&path, &mut ReadBudget::new(bytes, 8))?;
        assert_eq!(exact.fingerprint, read_catalog(&path)?.fingerprint);
        assert!(read_catalog_with_budget(&path, &mut ReadBudget::new(bytes - 1, 8)).is_err());
        assert!(read_catalog_with_budget(&path, &mut ReadBudget::new(bytes, 7)).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn kubernetes_admission_reports_stable_denial_reasons() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let write_json = |name, value: &Value| fs::write(root.join(name), value.to_string());
        fs::write(
            root.join("contract.json"),
            include_str!("../../../examples/draft/effect-contract.json"),
        )?;
        let trusted_issuers = (0..17)
            .map(|index| {
                let (_, key) = ow_admission::generate_keypair()?;
                Ok((format!("test-issuer-{index}"), key))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        write_json(
            "policy.json",
            &json!({
                "schema": "openwitness.trust-policy/v1", "trusted_issuers": trusted_issuers,
                "required_checks": ["draft.private"], "max_age_seconds": 60,
            }),
        )?;
        write_json(
            "requirements.json",
            &json!({
                "schema": "openwitness.requirements/v1", "scenario_sha256": "1".repeat(64),
                "configuration_sha256": "2".repeat(64),
            }),
        )?;
        let config = json!({
            "os": "linux", "architecture": "arm64",
            "rootfs": {"type": "layers", "diff_ids": [format!("sha256:{}", "3".repeat(64))]},
        })
        .to_string();
        fs::write(root.join("config.json"), &config)?;
        let manifest = json!({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", sha256_hex(config.as_bytes())), "size": config.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{}", "4".repeat(64)), "size": 1,
            }],
        })
        .to_string();
        fs::write(root.join("manifest.json"), &manifest)?;
        let image = format!(
            "registry.example/fixture@sha256:{}",
            sha256_hex(manifest.as_bytes())
        );
        write_json(
            "rejected.json",
            &json!({
                "payloadType": "application/vnd.in-toto+json", "payload": "e30=",
                "signatures": [{"keyid": "test-issuer-0", "sig": "not-a-signature"}],
            }),
        )?;
        write_json(
            "budget.json",
            &json!({
                "payloadType": "application/vnd.in-toto+json", "payload": "e30=",
                "signatures": vec![json!({"keyid": "", "sig": format!("{}==", "A".repeat(86))}); MAX_SIGNATURES],
            }),
        )?;
        let releases = ["rejected", "budget"].map(|namespace| json!({
            "namespace": namespace, "image": image, "subject": "fixture", "platform": "linux/arm64",
            "manifest": "manifest.json", "config": "config.json", "attestation": format!("{namespace}.json"),
        }));
        write_json(
            "catalog.json",
            &json!({
                "schema": CATALOG_SCHEMA, "kubernetes_releases": releases,
                "subjects": [{"name": "fixture", "contract": "contract.json", "policy": "policy.json",
                    "requirements": "requirements.json"}],
            }),
        )?;
        let state = Arc::new(GateState::new(read_catalog(&root.join("catalog.json"))?));
        for (reference, namespace, arch, reason) in [
            (
                "registry.example/fixture:latest",
                "rejected",
                "arm64",
                "OpenWitnessInvalidPodProfile",
            ),
            (
                image.as_str(),
                "unconfigured",
                "arm64",
                "OpenWitnessImageNotConfigured",
            ),
            (
                image.as_str(),
                "rejected",
                "amd64",
                "OpenWitnessImageNotConfigured",
            ),
            (
                image.as_str(),
                "rejected",
                "arm64",
                "OpenWitnessEvidenceRejected",
            ),
            (
                image.as_str(),
                "budget",
                "arm64",
                "OpenWitnessVerificationBudgetExceeded",
            ),
        ] {
            let review = json!({
                "apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {
                    "uid": "review-uid", "namespace": namespace,
                    "resource": {"group": "", "version": "v1", "resource": "pods"},
                    "operation": "CREATE", "object": {"apiVersion": "v1", "kind": "Pod", "spec": {
                        "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": arch},
                        "containers": [{"image": reference}],
                    }},
                },
            });
            let request = Request::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(review.to_string()))?;
            let response = handle_kubernetes(State(Arc::clone(&state)), request).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = to_bytes(response.into_body(), MAX_DECISION_BYTES).await?;
            let body: Value = serde_json::from_slice(&body)?;
            assert_eq!(body["response"]["uid"], "review-uid");
            assert_eq!(body["response"]["allowed"], false);
            assert_eq!(body["response"]["status"]["code"], 403);
            assert_eq!(body["response"]["status"]["reason"], reason);
            assert!(
                !body["response"]["status"]["message"]
                    .as_str()
                    .unwrap()
                    .contains(reference)
            );
        }
        Ok(())
    }

    #[test]
    fn decisions_are_bounded_before_an_allow_response_is_sent() {
        let exact = reply(DecisionStatus::Allow, "x".repeat(MAX_DECISION_BYTES - 2));
        assert_eq!(exact.status(), StatusCode::OK);
        let excessive = reply(DecisionStatus::Allow, "x".repeat(MAX_DECISION_BYTES - 1));
        assert_eq!(excessive.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(excessive.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn admission_request_rejects_ambiguous_or_non_object_fields() {
        let subject = r#""subject":{"name":"tool","sha256":"unused"}"#;
        let envelope = r#"{"payloadType":"test","payload":"","signatures":[]}"#;
        let ambiguous = [
            format!(r#"{{{subject},{subject}}}"#),
            format!(r#"{{{subject},"attestation":[]}}"#),
            format!(
                r#"{{{subject},"attestation":{{"payloadType":"test","payload":"","payload":"","signatures":[]}}}}"#
            ),
            format!(
                r#"{{{subject},"attestation":{{"payloadType":"test","payload":"","signatures":[{{"sig":"","sig":""}}]}}}}"#
            ),
            format!(
                r#"{{{subject},"scenario_attestations":{{"first":{envelope},"first":{envelope}}}}}"#
            ),
        ];
        for request in ambiguous {
            assert!(serde_json::from_str::<Object<GateRequest>>(&request).is_err());
        }
        assert!(serde_json::from_str::<Object<GateRequest>>(r#"[["tool","unused"]]"#).is_err());
    }

    #[test]
    fn request_decode_matches_the_suite_scenario_limit() {
        let envelope = json!({"payloadType":"test","payload":"","signatures":[]});
        let scenarios: BTreeMap<_, _> = (0..=MAX_SCENARIOS)
            .map(|id| (id.to_string(), &envelope))
            .collect();
        assert!(
            serde_json::from_str::<ScenarioAttestations>(&json!(scenarios).to_string()).is_err()
        );
    }

    #[test]
    fn signature_decode_keeps_at_most_one_overflow_marker() -> Result<()> {
        let request = json!({
            "subject": {"name":"tool", "sha256":"a".repeat(64)},
            "attestation": {
                "payloadType":"application/vnd.in-toto+json",
                "payload":"",
                "signatures":vec![json!({"sig":""}); MAX_SIGNATURES + 5]
            }
        });
        let Object(request) = serde_json::from_str::<Object<GateRequest>>(&request.to_string())?;
        let envelope = request.attestation.unwrap().0;
        assert_eq!(envelope.signatures.len(), MAX_SIGNATURES + 1);
        assert!(envelope.signatures.iter().all(|item| item.keyid.is_empty()));
        Ok(())
    }

    #[test]
    fn network_listener_requires_explicit_opt_in() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let missing_catalog = directory.path().join("missing.json");
        for address in ["0.0.0.0:0", "[::]:0"] {
            let address = address.parse::<SocketAddr>()?;
            let rejected = serve(&missing_catalog, address, false, None).unwrap_err();
            assert!(rejected.to_string().contains("--allow-non-loopback"));
            let opted_in = serve(&missing_catalog, address, true, None).unwrap_err();
            assert!(opted_in.to_string().contains("resolve admission catalog"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn idle_http_connection_expires_and_server_keeps_serving() -> Result<()> {
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, closed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_http(
            listener,
            Router::new().route("/healthz", get(|| async { StatusCode::NO_CONTENT })),
            async {
                let _ = closed.await;
            },
            Duration::from_millis(100),
        ));
        let mut idle = tokio::net::TcpStream::connect(address).await?;
        let mut buffer = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), idle.read_to_end(&mut buffer)).await??;
        let mut health = tokio::net::TcpStream::connect(address).await?;
        tokio::io::AsyncWriteExt::write_all(
            &mut health,
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await?;
        buffer.clear();
        tokio::time::timeout(Duration::from_secs(3), health.read_to_end(&mut buffer)).await??;
        assert!(buffer.starts_with(b"HTTP/1.1 204"));
        let _ = stop.send(());
        server.await??;
        Ok(())
    }

    #[test]
    fn catalog_rejects_a_subject_the_admission_engine_cannot_accept() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = directory.path().join("catalog.json");
        fs::write(
            &catalog,
            json!({
                "schema": CATALOG_SCHEMA,
                "subjects": [{"name": " tool ", "suite": "unused.json"}],
            })
            .to_string(),
        )?;
        let failure = read_catalog(&catalog)
            .err()
            .context("catalog was accepted")?;
        assert!(failure.to_string().contains("invalid subject name"));
        Ok(())
    }

    #[test]
    fn catalog_subject_requires_exactly_one_policy_form() {
        let single = json!({"name":"tool","contract":"c","policy":"p","requirements":"r"});
        let suite = json!({"name":"tool","suite":"s"});
        let mixed =
            json!({"name":"tool","contract":"c","policy":"p","requirements":"r","suite":"s"});
        let broken = json!({"name":"tool","contract":"c","policy":"p"});
        assert!(matches!(
            parse_json::<ConfiguredSubject>(&single.to_string()),
            Ok(ConfiguredSubject::Single(_))
        ));
        assert!(matches!(
            parse_json::<ConfiguredSubject>(&suite.to_string()),
            Ok(ConfiguredSubject::Suite(_))
        ));
        assert!(parse_json::<ConfiguredSubject>(&mixed.to_string()).is_err());
        assert!(parse_json::<ConfiguredSubject>(&broken.to_string()).is_err());
    }

    #[tokio::test]
    async fn catalog_precondition_takes_precedence_for_an_unconfigured_subject() -> Result<()> {
        let pin = "a".repeat(64);
        let active = ReleasePolicy::from_contents(
            include_str!("../../../examples/draft/effect-contract.json"),
            r#"{"schema":"openwitness.trust-policy/v1","trusted_issuers":{},
                "required_checks":["draft.private"],"max_age_seconds":60}"#,
            &json!({
                "schema": "openwitness.requirements/v1",
                "scenario_sha256": "1".repeat(64),
                "configuration_sha256": "2".repeat(64),
            })
            .to_string(),
        )?;
        let state = Arc::new(GateState::new(CatalogSnapshot {
            policies: BTreeMap::from([("present".into(), SubjectPolicy::Single(Box::new(active)))]),
            kubernetes: KubernetesCatalog::default(),
            fingerprint: HeaderValue::from_str(&pin)?,
            pinned_source: None,
        }));
        for (supplied, status) in [
            ("invalid".to_owned(), StatusCode::BAD_REQUEST),
            ("b".repeat(64), StatusCode::PRECONDITION_FAILED),
            (pin.clone(), StatusCode::NOT_FOUND),
        ] {
            let request = Request::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "subject": {"name": "removed", "sha256": "0".repeat(64)},
                        "expected_catalog_sha256": supplied,
                    })
                    .to_string(),
                ))?;
            let response = handle(State(Arc::clone(&state)), request).await;
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if status == StatusCode::PRECONDITION_FAILED {
                assert_eq!(response.headers()[CATALOG_DIGEST_HEADER], pin.as_str());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn gate_binds_evidence_form_to_configured_policy() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path();
        fs::write(
            path.join("contract.json"),
            include_str!("../../../examples/draft/effect-contract.json"),
        )?;
        let (_, public_key) = ow_admission::generate_keypair()?;
        fs::write(
            path.join("policy.json"),
            json!({
                "schema":"openwitness.trust-policy/v1",
                "trusted_issuers":{"ci":public_key},
                "required_checks":["draft.private"],
                "max_age_seconds":60
            })
            .to_string(),
        )?;
        for (file, config_digest) in [
            ("first.json", "1".repeat(64)),
            ("second.json", "2".repeat(64)),
        ] {
            fs::write(
                path.join(file),
                json!({
                    "schema":"openwitness.requirements/v1",
                    "scenario_sha256":"3".repeat(64),
                    "configuration_sha256":config_digest
                })
                .to_string(),
            )?;
        }
        fs::write(
            path.join("suite.json"),
            json!({
                "schema":"openwitness.suite/v1",
                "scenarios":[
                    {"id":"first","contract":"contract.json","policy":"policy.json","requirements":"first.json"},
                    {"id":"second","contract":"contract.json","policy":"policy.json","requirements":"second.json"}
                ]
            })
            .to_string(),
        )?;
        fs::write(
            path.join("catalog.json"),
            json!({
                "schema": CATALOG_SCHEMA,
                "subjects":[
                    {"name":"single","contract":"contract.json","policy":"policy.json","requirements":"first.json"},
                    {"name":"suite","suite":"suite.json"}
                ]
            })
            .to_string(),
        )?;
        let catalog_path = path.join("catalog.json");
        let pin = catalog_fingerprint(&catalog_path)?;
        assert!(pinned_catalog(&catalog_path, Some(&"0".repeat(64))).is_err());
        #[cfg(unix)]
        {
            let projection = path.join("mounted.json");
            std::os::unix::fs::symlink(&catalog_path, &projection)?;
            let pinned = GateState::new(pinned_catalog(&projection, Some(&pin))?);
            assert!(pinned.snapshot().is_some());
            let next = path.join("new.json");
            fs::copy(&catalog_path, &next)?;
            fs::remove_file(&projection)?;
            std::os::unix::fs::symlink(&next, &projection)?;
            assert!(pinned.snapshot().is_none());
        }
        let state = Arc::new(GateState::new(pinned_catalog(&catalog_path, Some(&pin))?));
        let envelope = json!({"payloadType":"invalid","payload":"","signatures":[]});
        let overflow = json!({
            "payloadType":"application/vnd.in-toto+json",
            "payload":"",
            "signatures":vec![json!({"sig":""}); MAX_SIGNATURES + 2]
        });
        for (name, evidence, code, schema) in [
            (
                "single",
                json!({"attestation":null}),
                StatusCode::CONFLICT,
                Some(ow_admission::DECISION_SCHEMA),
            ),
            (
                "single",
                json!({"attestation":overflow}),
                StatusCode::FORBIDDEN,
                Some(ow_admission::DECISION_SCHEMA),
            ),
            (
                "suite",
                json!({}),
                StatusCode::CONFLICT,
                Some("openwitness.suite-decision/v1"),
            ),
            (
                "suite",
                json!({"scenario_attestations":{"first":envelope}}),
                StatusCode::FORBIDDEN,
                Some("openwitness.suite-decision/v1"),
            ),
            (
                "suite",
                json!({"attestation":envelope}),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                "suite",
                json!({"attestation":envelope,"scenario_attestations":{"first":envelope}}),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                "single",
                json!({"scenario_attestations":{}}),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                "suite",
                json!({"scenario_attestations":{"unknown":envelope}}),
                StatusCode::BAD_REQUEST,
                None,
            ),
            ("unknown", json!({}), StatusCode::NOT_FOUND, None),
        ] {
            let mut payload = evidence;
            payload["subject"] = json!({"name":name,"sha256":"a".repeat(64)});
            let request = Request::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))?;
            let response = handle(State(Arc::clone(&state)), request).await;
            assert_eq!(response.status(), code, "{payload}");
            if let Some(schema) = schema {
                let body = to_bytes(response.into_body(), MAX_REQUEST_BYTES).await?;
                let decision: Value = serde_json::from_slice(&body)?;
                assert_eq!(decision["schema"], schema);
            }
        }
        Ok(())
    }
}
