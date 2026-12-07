use std::{
    fmt::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::{GateState, MAX_PARALLEL_REQUESTS, MAX_PARALLEL_REVIEWS, no_store};

#[derive(Clone, Copy)]
enum Route {
    Admit,
    Kubernetes,
}

impl Route {
    const ALL: [Self; 2] = [Self::Admit, Self::Kubernetes];

    fn name(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Kubernetes => "kubernetes_admission",
        }
    }

    fn in_flight(self, state: &GateState) -> usize {
        match self {
            Self::Admit => MAX_PARALLEL_REQUESTS - state.admit.capacity.available_permits(),
            Self::Kubernetes => MAX_PARALLEL_REVIEWS - state.reviews.capacity.available_permits(),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Allow,
    Deny,
    Review,
    Invalid,
    Busy,
    Timeout,
    Unavailable,
}

impl Outcome {
    const ALL: [Self; 7] = [
        Self::Allow,
        Self::Deny,
        Self::Review,
        Self::Invalid,
        Self::Busy,
        Self::Timeout,
        Self::Unavailable,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Review => "review",
            Self::Invalid => "invalid",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
        }
    }

    fn from_response(response: &Response) -> Self {
        if let Some(outcome) = response.extensions().get::<Self>() {
            return *outcome;
        }
        match response.status() {
            StatusCode::OK => Self::Allow,
            StatusCode::FORBIDDEN => Self::Deny,
            StatusCode::CONFLICT => Self::Review,
            StatusCode::REQUEST_TIMEOUT => Self::Timeout,
            status if status.is_client_error() => Self::Invalid,
            _ => Self::Unavailable,
        }
    }
}

const BUCKET_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 1000, 2500, 10000];

#[derive(Default, Clone, Copy)]
struct RouteStats {
    outcomes: [u64; Outcome::ALL.len()],
    buckets: [u64; BUCKET_MS.len()],
    count: u64,
    sum_micros: u64,
}

impl RouteStats {
    fn observe(&mut self, outcome: Outcome, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.outcomes[outcome as usize] = self.outcomes[outcome as usize].saturating_add(1);
        self.count = self.count.saturating_add(1);
        self.sum_micros = self.sum_micros.saturating_add(micros);
        for (limit, total) in BUCKET_MS.iter().zip(&mut self.buckets) {
            if micros <= limit * 1000 {
                *total = total.saturating_add(1);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Metrics {
    stats: Mutex<[RouteStats; Route::ALL.len()]>,
}

pub(super) fn classified(mut response: Response, outcome: Outcome) -> Response {
    response.extensions_mut().insert(outcome);
    response
}

pub(super) async fn record(
    State(state): State<Arc<GateState>>,
    request: Request,
    next: Next,
) -> Response {
    let route = match request.uri().path() {
        "/v1/admit" => Route::Admit,
        "/v1/kubernetes/admission" => Route::Kubernetes,
        _ => return next.run(request).await,
    };
    let start = Instant::now();
    let response = next.run(request).await;
    if let Ok(mut stats) = state.metrics.stats.lock() {
        stats[route as usize].observe(Outcome::from_response(&response), start.elapsed());
    }
    response
}

pub(super) async fn scrape(State(state): State<Arc<GateState>>) -> Response {
    let Ok(stats) = state.metrics.stats.lock().map(|stats| *stats) else {
        return no_store(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let mut output = String::new();
    let _ = write_metrics(&mut output, &state, &stats);
    no_store(
        (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            output,
        )
            .into_response(),
    )
}

fn write_metrics(
    output: &mut String,
    state: &GateState,
    stats: &[RouteStats; 2],
) -> std::fmt::Result {
    writeln!(
        output,
        "# HELP openwitness_gate_requests_total Completed admission HTTP requests."
    )?;
    writeln!(output, "# TYPE openwitness_gate_requests_total counter")?;
    for route in Route::ALL {
        for outcome in Outcome::ALL {
            writeln!(
                output,
                "openwitness_gate_requests_total{{route=\"{}\",outcome=\"{}\"}} {}",
                route.name(),
                outcome.name(),
                stats[route as usize].outcomes[outcome as usize],
            )?;
        }
    }
    writeln!(
        output,
        "# HELP openwitness_gate_request_duration_seconds Admission request handling latency."
    )?;
    writeln!(
        output,
        "# TYPE openwitness_gate_request_duration_seconds histogram"
    )?;
    for route in Route::ALL {
        let stats = stats[route as usize];
        let name = route.name();
        for (limit, count) in BUCKET_MS.iter().zip(stats.buckets) {
            let seconds = *limit as f64 / 1000.0;
            writeln!(
                output,
                "openwitness_gate_request_duration_seconds_bucket{{route=\"{name}\",le=\"{seconds}\"}} {count}"
            )?;
        }
        writeln!(
            output,
            "openwitness_gate_request_duration_seconds_bucket{{route=\"{name}\",le=\"+Inf\"}} {}",
            stats.count
        )?;
        writeln!(
            output,
            "openwitness_gate_request_duration_seconds_sum{{route=\"{name}\"}} {}",
            stats.sum_micros as f64 / 1_000_000.0
        )?;
        writeln!(
            output,
            "openwitness_gate_request_duration_seconds_count{{route=\"{name}\"}} {}",
            stats.count
        )?;
    }
    writeln!(
        output,
        "# HELP openwitness_gate_in_flight_requests Occupied admission body or verification slots."
    )?;
    writeln!(output, "# TYPE openwitness_gate_in_flight_requests gauge")?;
    for route in Route::ALL {
        writeln!(
            output,
            "openwitness_gate_in_flight_requests{{route=\"{}\"}} {}",
            route.name(),
            route.in_flight(state)
        )?;
    }
    writeln!(
        output,
        "# HELP openwitness_gate_catalog_ready Whether a catalog is active."
    )?;
    writeln!(output, "# TYPE openwitness_gate_catalog_ready gauge")?;
    writeln!(
        output,
        "openwitness_gate_catalog_ready {}",
        u8::from(state.snapshot().is_some())
    )
}
