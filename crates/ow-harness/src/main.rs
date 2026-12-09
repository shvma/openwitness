mod attribution;
mod budget;
mod dispatch_run;
mod mcp;
mod observer;

use anyhow::{Context, Result, bail, ensure};
use budget::JsonBudget;
use dispatch_run::GuardedRun;
use mcp::{
    Client, MAX_JSON_BYTES, Protocol, Response, SCHEMA_VALIDATION_PROFILE, ToolSchemas,
    read_tool_catalog,
};
use observer::{Observer, read_environment, start_stand};
use ow_core::effects::{EvidenceState, Phase, Snapshot, parse_exact_json};
use ow_core::interface::sha256_hex;
use ow_platform::dispatch::{BusinessOperation, Outcome, StandTarget};
use ow_platform::mcp_security::{Profile, ResponsePolicy, Siem, Transport};
use ow_platform::{digest_file, read_file_limited, release::unix_time};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Child;
use tokio::time::{Instant, sleep_until, timeout_at};

const SCENARIO_SCHEMA: &str = "openwitness.scenario/v1";
const PRE_START_SCHEMA: &str = "openwitness.pre-start-evidence/v1";
const FIXTURE_READER: &str = "fixture-reader";
const MAX_STEPS: usize = 64;
const MAX_READS: usize = 128;
const MAX_SNAPSHOT_WAIT_MS: u64 = 10_000;
const DEFAULT_RUN_TIMEOUT_MS: u64 = 120_000;
const MAX_RUN_TIMEOUT_MS: u64 = 600_000;
const MAX_OBSERVATIONS_BYTES: usize = 4 * 1_048_576;
const MAX_TRANSCRIPT_BYTES: usize = 8 * 1_048_576;
const OBSERVATION_BUDGET_LABEL: &str = "observations byte budget";
const TRANSCRIPT_BUDGET_LABEL: &str = "transcript byte budget";
const USAGE: &str = "\
ow-harness run --scenario FILE --output FILE [--capture FILE] [--transcript FILE]
    [--observer NAME=EXECUTABLE]... [--env NAME]... [--observer-env NAME]...
    [--observer-context NAME=VALUE]... [--timeout-ms N] [--run-timeout-ms N]
    [--run-id ID] [--dispatch FILE] [--mcp-protocol VERSION] -- MCP_EXECUTABLE [ARG]...
ow-harness guard-plan --scenario FILE --output FILE --run-id ID
    --principal ID --dispatch-policy FILE [--interface TOOLS_LIST_FILE]
    [--observer NAME=EXECUTABLE]...
    [--env NAME]... [--observer-env NAME]... [--observer-context NAME=VALUE]...
    [--timeout-ms N] [--run-timeout-ms N] [--mcp-protocol VERSION] -- MCP_EXECUTABLE [ARG]...
Loopback attribution with guard-plan and guarded run:
    --attribution-stand ADDRESS --attribution-epoch EPOCH
    Run reads OW_STAND_CONTROLLER_TOKEN without forwarding it to the MCP process.
    For one idempotent PostgreSQL-backed call, use all three options:
    --operation-tenant TENANT --operation-id ID --operation-source SOURCE_ID
Protected native stdio with run, plan and guard-plan:
    --response-policy FILE --response-policy-sha256 HEX
    [--siem-endpoint URL] [--siem-bearer-token-env NAME]
ow-harness check-attribution --store DIR --run-id ID --call-id ID
    --attribution-stand ADDRESS --attribution-epoch EPOCH
    Reads OW_STAND_READER_TOKEN and emits a JSON report to stdout.
ow-harness plan --scenario FILE --output FILE
    [--observer NAME=EXECUTABLE]... [--env NAME]... [--observer-env NAME]...
    [--observer-context NAME=VALUE]... [--mcp-protocol VERSION] -- MCP_EXECUTABLE [ARG]...
Docker transport for run and plan: use --docker-socket ABSOLUTE_PATH -- /absolute/docker
    Run additionally requires --docker-container-id ID. --env and --run-id are unavailable.
    Run can use --observer-env-stdin to supply the declared observer values as a JSON object.
    Use --docker-attach-running in both modes when the trusted runner starts the container itself.
    Before starting it, the trusted runner can use pre-start with the same Docker options,
    --docker-container-id ID and --output FILE. Pass that file to run as --pre-start-evidence FILE.
ow-harness demo --fixture EXECUTABLE --stand EXECUTABLE --mode MODE --output FILE
    [--scenario FILE] [--capture FILE] [--transcript FILE] [--timeout-ms N]
    [--run-timeout-ms N] [--run-id ID]
ow-harness demo-plan --fixture EXECUTABLE --stand EXECUTABLE --mode MODE --output FILE
    [--scenario FILE]
Modes: baseline, compatible, acl-drift, label-drift, uncheckable, release.";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    schema: String,
    steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pre_start_observe: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observe: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    final_observe: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    final_wait_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    id: String,
    tool: String,
    arguments: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observe: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_wait_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    observer: String,
    resource: String,
}

struct Options {
    mode: String,
    flags: BTreeMap<String, String>,
    observers: BTreeMap<String, PathBuf>,
    observer_context: BTreeMap<String, String>,
    environment: BTreeMap<String, String>,
    observer_environment: BTreeMap<String, String>,
    server: Vec<String>,
    business_operation: Option<BusinessOperation>,
}

struct Plan {
    protocol: Protocol,
    scenario: Scenario,
    scenario_hash: String,
    configuration_hash: String,
    executable: PathBuf,
    arguments: Vec<String>,
    environment: BTreeMap<String, String>,
    observer_environment: BTreeMap<String, String>,
    observers: BTreeMap<String, Observer>,
    inputs: BTreeSet<PathBuf>,
    measured: BTreeMap<PathBuf, String>,
    stand: Option<Child>,
    attribution_stand: Option<StandTarget>,
    business_operation: Option<BusinessOperation>,
    response_policy: Option<ResponsePolicy>,
    siem: Option<Siem>,
}

struct DemoInputs {
    fixture: PathBuf,
    stand: PathBuf,
    mode: String,
    stand_hash: String,
    scenario: Scenario,
    scenario_hash: String,
    scenario_path: Option<PathBuf>,
}

struct RunOutput {
    interface_hash: String,
    observations: Value,
    transcript: Option<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreStartEvidence {
    schema: String,
    container_id: String,
    scenario_sha256: String,
    configuration_sha256: String,
    snapshots: Vec<Snapshot>,
}

#[derive(Clone, Copy)]
struct RunTiming {
    operation_timeout: Duration,
    finishes_by: Instant,
}

impl RunTiming {
    async fn wait_until(self, instant: Instant) -> Result<()> {
        ensure!(
            instant < self.finishes_by,
            "overall run timed out before the scheduled observation"
        );
        sleep_until(instant).await;
        ensure!(Instant::now() < self.finishes_by, "overall run timed out");
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(mode) = args.next() else {
        bail!("{USAGE}")
    };
    if mode == "--version" {
        ensure!(args.next().is_none(), "--version does not accept arguments");
        println!("ow-harness {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if matches!(mode.as_str(), "--help" | "-h" | "help") {
        println!("{USAGE}");
        return Ok(());
    }
    if mode == "check-attribution" {
        return attribution::check(args).await;
    }
    let options = Options::parse(mode, args)?;
    if options.mode == "demo-plan" {
        return write_demo_plan(&options);
    }
    let finishes_by = Instant::now() + options.run_timeout()?;
    timeout_at(finishes_by, run(options, finishes_by))
        .await
        .context("overall run timed out")?
}

async fn run(mut options: Options, finishes_by: Instant) -> Result<()> {
    let deadline = options.deadline()?;
    if options.flags.contains_key("observer-env-stdin") {
        let declared = std::mem::take(&mut options.observer_environment);
        let (send, receive) = tokio::sync::oneshot::channel();
        // A pipe without EOF can block its reader. Keep that thread outside
        // the Tokio runtime so the CLI can exit when its run deadline expires.
        std::thread::Builder::new()
            .spawn(move || {
                let _ = send.send(read_environment(std::io::stdin().lock(), &declared));
            })
            .context("start observer environment reader")?;
        options.observer_environment = receive
            .await
            .context("observer environment reader exited")??;
    }
    let mut plan = Plan::load(&options, deadline).await?;
    let guard = options
        .flags
        .get("dispatch")
        .map(|path| GuardedRun::load(Path::new(path), &mut plan))
        .transpose()?;
    let dispatch_plan = if options.mode == "guard-plan" {
        let path = input_path(options.required("dispatch-policy")?)?;
        let policy = ow_platform::parse_json(&ow_platform::read_text(&path)?)?;
        plan.inputs.insert(path);
        let interface = options
            .flags
            .get("interface")
            .map(|path| input_path(path))
            .transpose()?;
        plan.inputs.extend(interface.iter().cloned());
        Some((policy, interface))
    } else {
        None
    };
    let output = options.output("output", &plan.inputs)?;
    if options.mode == "plan" {
        return write_requirements(&output, &plan.scenario_hash, &plan.configuration_hash);
    }
    let run_id = options.run_id()?;
    let timing = RunTiming {
        operation_timeout: deadline,
        finishes_by,
    };
    if let Some((policy, interface)) = dispatch_plan {
        return plan
            .dispatch_plan(
                &run_id,
                options.required("principal")?,
                &policy,
                &output,
                interface.as_deref(),
                timing,
            )
            .await;
    }
    if options.mode == "pre-start" {
        return plan.write_pre_start(&run_id, timing, &output).await;
    }

    let mut observation_budget = JsonBudget::new(MAX_OBSERVATIONS_BYTES, OBSERVATION_BUDGET_LABEL);
    let mut snapshots = Vec::new();
    if let Some(path) = options.flags.get("pre-start-evidence") {
        let path = input_path(path)?;
        ensure!(path != output, "output would overwrite pre-start evidence");
        snapshots = plan.read_pre_start(&path, &run_id)?;
        for snapshot in &snapshots {
            observation_budget.account(snapshot)?;
        }
        plan.inputs.insert(path);
    }
    let mut capture = options.optional_output("capture", &plan.inputs)?;
    let mut transcript = options.optional_output("transcript", &plan.inputs)?;
    let output = if let Some(guard) = &guard {
        capture = capture.map(|path| guard.output(path)).transpose()?;
        transcript = transcript.map(|path| guard.output(path)).transpose()?;
        guard.output(output)?
    } else {
        output
    };
    let paths: Vec<_> = [Some(&output), capture.as_ref(), transcript.as_ref()]
        .into_iter()
        .flatten()
        .collect();
    ensure!(
        paths.iter().collect::<BTreeSet<_>>().len() == paths.len(),
        "output paths must be distinct"
    );

    ensure!(
        Instant::now() + plan.scenario.minimum_wait() < finishes_by,
        "overall run timed out: scheduled observation waits exceed the remaining run budget"
    );
    if !options.flags.contains_key("docker-socket") {
        plan.snapshots(
            &mut snapshots,
            &plan.scenario.pre_start_observe,
            None,
            Phase::PreStart,
            timing,
            &mut observation_budget,
        )
        .await?;
    }
    let result = plan
        .execute(
            &run_id,
            timing,
            transcript.is_some(),
            guard.as_ref(),
            snapshots,
            observation_budget,
        )
        .await?;
    if let Some(mut stand) = plan.stand.take() {
        stand.kill().await.context("terminate test service")?;
    }
    plan.verify_artifacts()?;

    let observations = JsonBudget::new(MAX_OBSERVATIONS_BYTES, OBSERVATION_BUDGET_LABEL)
        .encode(&result.observations)?;
    let transcript_bytes = result
        .transcript
        .map(|value| JsonBudget::new(MAX_TRANSCRIPT_BYTES, TRANSCRIPT_BUDGET_LABEL).encode(&value))
        .transpose()?;
    let completed_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let execution = json!({
        "schema": "openwitness.execution/v1",
        "run_id": run_id,
        "completed_at": completed_at,
        "artifact_sha256": plan.measured[&plan.executable],
        "interface_sha256": result.interface_hash,
        "scenario_sha256": plan.scenario_hash,
        "configuration_sha256": plan.configuration_hash,
        "observations_sha256": sha256_hex(&observations),
    });
    let execution = capture
        .as_ref()
        .map(|_| json_bytes(&execution))
        .transpose()?;
    // Synchronous hashing and serialization may finish without yielding to the timer.
    ensure!(Instant::now() < finishes_by, "overall run timed out");
    if let Some((path, bytes)) = transcript.as_ref().zip(transcript_bytes.as_deref()) {
        write_atomic(path, bytes)?;
    }
    write_atomic(&output, &observations)?;
    if let Some((path, bytes)) = capture.as_ref().zip(execution.as_deref()) {
        write_atomic(path, bytes)?;
    }
    Ok(())
}

impl Options {
    fn parse(mode: String, mut args: impl Iterator<Item = String>) -> Result<Self> {
        ensure!(
            matches!(
                mode.as_str(),
                "run" | "plan" | "guard-plan" | "pre-start" | "demo" | "demo-plan"
            ),
            "{USAGE}"
        );
        let stdio = matches!(mode.as_str(), "run" | "plan" | "guard-plan" | "pre-start");
        let docker_measurement = matches!(mode.as_str(), "run" | "pre-start");
        let mut options = Self {
            mode,
            flags: BTreeMap::new(),
            observers: BTreeMap::new(),
            observer_context: BTreeMap::new(),
            environment: BTreeMap::new(),
            observer_environment: BTreeMap::new(),
            server: Vec::new(),
            business_operation: None,
        };
        while let Some(flag) = args.next() {
            if flag == "--" {
                options.server.extend(args);
                break;
            }
            let name = flag.strip_prefix("--").context("expected an option")?;
            if name == "observer-env-stdin" && docker_measurement {
                options.put(name, String::new())?;
                continue;
            }
            if name == "docker-attach-running" && stdio {
                options.put(name, String::new())?;
                continue;
            }
            let value = args
                .next()
                .with_context(|| format!("missing value for {flag}"))?;
            match name {
                "observer" if stdio => {
                    let (id, path) = value
                        .split_once('=')
                        .context("observer requires NAME=EXECUTABLE")?;
                    ensure!(simple_id(id), "invalid observer identifier");
                    ensure!(
                        options
                            .observers
                            .insert(id.to_owned(), input_path(path)?)
                            .is_none(),
                        "duplicate observer identifier"
                    );
                }
                "env" if stdio => load_env(&mut options.environment, &value, true)?,
                "observer-env" if stdio => {
                    load_env(&mut options.observer_environment, &value, false)?;
                }
                "observer-context" if stdio => {
                    let (id, context) = value
                        .split_once('=')
                        .context("observer-context requires NAME=VALUE")?;
                    ensure!(simple_id(id), "invalid observer identifier");
                    ensure!(
                        !context.is_empty()
                            && context.len() <= 256
                            && context.bytes().all(|b| b.is_ascii_alphanumeric()
                                || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')),
                        "observer context must be a non-secret identifier"
                    );
                    ensure!(
                        options
                            .observer_context
                            .insert(id.to_owned(), context.to_owned())
                            .is_none(),
                        "duplicate observer context"
                    );
                }
                "output" | "scenario" => options.put(name, value)?,
                "mcp-protocol" if stdio => options.put(name, value)?,
                "response-policy"
                | "response-policy-sha256"
                | "siem-endpoint"
                | "siem-bearer-token-env"
                    if matches!(options.mode.as_str(), "plan" | "guard-plan" | "run") =>
                {
                    options.put(name, value)?
                }
                "dispatch" if options.mode == "run" => options.put(name, value)?,
                "attribution-stand" | "attribution-epoch" | "operation-tenant" | "operation-id"
                | "operation-source"
                    if matches!(options.mode.as_str(), "guard-plan" | "run") =>
                {
                    options.put(name, value)?
                }
                "dispatch-policy" | "principal" | "interface" if options.mode == "guard-plan" => {
                    options.put(name, value)?
                }
                "timeout-ms" | "run-timeout-ms" | "run-id" if options.mode == "guard-plan" => {
                    options.put(name, value)?
                }
                "docker-socket" if stdio => options.put(name, value)?,
                "docker-container-id" if docker_measurement => options.put(name, value)?,
                "pre-start-evidence" if options.mode == "run" => options.put(name, value)?,
                "timeout-ms" | "run-timeout-ms" if options.mode == "pre-start" => {
                    options.put(name, value)?
                }
                "capture" | "transcript" | "timeout-ms" | "run-timeout-ms" | "run-id"
                    if matches!(options.mode.as_str(), "run" | "demo") =>
                {
                    options.put(name, value)?
                }
                "fixture" | "stand" | "mode" if !stdio => options.put(name, value)?,
                _ => bail!("unknown option {flag}"),
            }
        }
        ensure!(
            stdio != options.server.is_empty(),
            "run, plan, guard-plan and pre-start require an explicit executable after --; demo uses --fixture"
        );
        if options.mode == "pre-start" || options.flags.contains_key("pre-start-evidence") {
            ensure!(
                options.flags.contains_key("docker-socket")
                    && options.flags.contains_key("docker-attach-running"),
                "pre-start evidence requires a trusted Docker attach-running transport"
            );
        }
        if options.mode == "guard-plan" || options.flags.contains_key("dispatch") {
            options.required("run-id")?;
            ensure!(
                !options.flags.contains_key("docker-socket"),
                "dispatch authorization requires a directly measured MCP launcher"
            );
        }
        let stand = options.flags.contains_key("attribution-stand");
        let epoch = options.flags.contains_key("attribution-epoch");
        ensure!(
            stand == epoch,
            "--attribution-stand and --attribution-epoch are both required"
        );
        if ["operation-tenant", "operation-id", "operation-source"]
            .iter()
            .any(|name| options.flags.contains_key(*name))
        {
            ensure!(
                stand,
                "business operation flags require an attribution stand"
            );
            let operation = BusinessOperation {
                tenant: options.required("operation-tenant")?.to_owned(),
                id: options.required("operation-id")?.to_owned(),
                source_id: options.required("operation-source")?.to_owned(),
            };
            operation.validate()?;
            options.business_operation = Some(operation);
        }
        if stand {
            ensure!(
                options.mode == "guard-plan" || options.flags.contains_key("dispatch"),
                "attribution requires guarded dispatch"
            );
            for name in [
                attribution::CONTROLLER_TOKEN,
                attribution::READER_TOKEN,
                attribution::WRITER_TOKEN,
                ow_stand::history::DATABASE_URL,
                "OW_HISTORY_ADMIN_DATABASE_URL",
                "OW_HISTORY_OBSERVER_DATABASE_URL",
                "OW_HISTORY_WRITER_DATABASE_URL",
                ow_stand::recipient::ADDRESS_ENV,
                ow_stand::recipient::TOKEN_ENV,
            ] {
                ensure!(
                    !options.environment.contains_key(name)
                        && !options.observer_environment.contains_key(name),
                    "{name} cannot be forwarded to a subprocess during attribution"
                );
            }
        }
        options.validate_docker_transport()?;
        options.validate_response_protection()?;
        if options.flags.contains_key("observer-env-stdin") {
            ensure!(
                options.flags.contains_key("docker-socket"),
                "--observer-env-stdin requires --docker-socket"
            );
        } else if docker_measurement {
            for (name, value) in &mut options.observer_environment {
                *value = std::env::var(name)
                    .with_context(|| format!("environment variable {name} unavailable"))?;
            }
        }
        for id in options.observer_context.keys() {
            ensure!(
                options.observers.contains_key(id),
                "context for an unconfigured observer {id}"
            );
        }
        Ok(options)
    }

    fn validate_docker_transport(&self) -> Result<()> {
        let Some(socket) = self.flags.get("docker-socket") else {
            ensure!(
                !self.flags.contains_key("docker-container-id"),
                "--docker-container-id requires --docker-socket"
            );
            ensure!(
                !self.flags.contains_key("docker-attach-running"),
                "--docker-attach-running requires --docker-socket"
            );
            return Ok(());
        };
        ensure!(
            Path::new(socket).is_absolute() && !socket.chars().any(char::is_control),
            "--docker-socket requires an absolute Unix socket path"
        );
        ensure!(
            self.server.len() == 1 && Path::new(&self.server[0]).is_absolute(),
            "Docker transport requires exactly one absolute launcher path after --"
        );
        ensure!(
            self.environment.is_empty() && !self.flags.contains_key("run-id"),
            "Docker transport cannot use --env or --run-id"
        );
        if matches!(self.mode.as_str(), "run" | "pre-start") {
            let id = self.required("docker-container-id")?;
            ensure!(
                id.len() == 64
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "--docker-container-id requires a full lowercase hexadecimal container ID"
            );
        }
        Ok(())
    }

    fn validate_response_protection(&self) -> Result<()> {
        let policy = self.flags.contains_key("response-policy");
        let digest = self.flags.contains_key("response-policy-sha256");
        let endpoint = self.flags.contains_key("siem-endpoint");
        ensure!(
            policy == digest,
            "--response-policy and --response-policy-sha256 are both required"
        );
        ensure!(
            !endpoint || policy,
            "--siem-endpoint requires --response-policy"
        );
        ensure!(
            !policy || !self.flags.contains_key("docker-socket"),
            "response policy requires native MCP stdio"
        );
        if let Some(name) = self.flags.get("siem-bearer-token-env") {
            ensure!(endpoint, "--siem-bearer-token-env requires --siem-endpoint");
            ensure!(
                !self.environment.contains_key(name)
                    && !self.observer_environment.contains_key(name),
                "SIEM bearer token cannot be forwarded to a subprocess"
            );
        }
        Ok(())
    }

    fn put(&mut self, name: &str, value: String) -> Result<()> {
        ensure!(
            self.flags.insert(name.to_owned(), value).is_none(),
            "duplicate option --{name}"
        );
        Ok(())
    }

    fn required(&self, key: &str) -> Result<&str> {
        self.flags
            .get(key)
            .map(String::as_str)
            .with_context(|| format!("missing --{key}"))
    }

    fn deadline(&self) -> Result<Duration> {
        let value = self
            .flags
            .get("timeout-ms")
            .map_or("5000", String::as_str)
            .parse::<u64>()?;
        ensure!(
            (1..=30_000).contains(&value),
            "--timeout-ms must be between 1 and 30000"
        );
        Ok(Duration::from_millis(value))
    }

    fn protocol(&self) -> Result<Protocol> {
        self.flags
            .get("mcp-protocol")
            .map_or(Ok(Protocol::Legacy), |version| Protocol::parse(version))
    }

    fn run_timeout(&self) -> Result<Duration> {
        let value = self
            .flags
            .get("run-timeout-ms")
            .map(|value| value.parse::<u64>().context("invalid --run-timeout-ms"))
            .transpose()?
            .unwrap_or(DEFAULT_RUN_TIMEOUT_MS);
        ensure!(
            (1..=MAX_RUN_TIMEOUT_MS).contains(&value),
            "--run-timeout-ms must be between 1 and {MAX_RUN_TIMEOUT_MS}"
        );
        Ok(Duration::from_millis(value))
    }

    fn run_id(&self) -> Result<String> {
        if let Some(id) = self.flags.get("docker-container-id") {
            return Ok(id.clone());
        }
        if let Some(id) = self.flags.get("run-id") {
            ensure!(simple_id(id), "invalid run identifier");
            return Ok(id.clone());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        Ok(format!("ow-{now}-{}", std::process::id()))
    }

    fn output(&self, key: &str, inputs: &BTreeSet<PathBuf>) -> Result<PathBuf> {
        validate_output(self.required(key)?, inputs)
    }

    fn optional_output(&self, key: &str, inputs: &BTreeSet<PathBuf>) -> Result<Option<PathBuf>> {
        self.flags
            .get(key)
            .map(|path| validate_output(path, inputs))
            .transpose()
    }
}

impl DemoInputs {
    fn load(options: &Options) -> Result<Self> {
        let mode = options.required("mode")?.to_owned();
        ensure!(
            matches!(
                mode.as_str(),
                "baseline" | "compatible" | "acl-drift" | "label-drift" | "uncheckable" | "release"
            ),
            "unsupported demo mode"
        );
        let fixture = input_path(options.required("fixture")?)?;
        let stand = input_path(options.required("stand")?)?;
        let stand_hash = digest_file(&stand)?;
        let scenario_path = options
            .flags
            .get("scenario")
            .map(|path| input_path(path))
            .transpose()?;
        let (scenario, scenario_hash) = if let Some(path) = &scenario_path {
            read_scenario(path)?
        } else {
            let scenario = demo_scenario();
            let digest = sha256_hex(&json_bytes(&scenario)?);
            (scenario, digest)
        };
        scenario.validate(|observer| observer == FIXTURE_READER)?;
        Ok(Self {
            fixture,
            stand,
            mode,
            stand_hash,
            scenario,
            scenario_hash,
            scenario_path,
        })
    }

    fn configuration(&self) -> Value {
        json!({
            "mode":"demo",
            "mcp_schema_validation":SCHEMA_VALIDATION_PROFILE,
            "fixture_mode":self.fixture_mode(),
            "observer_unavailable":self.unavailable(),
            "stand_sha256":self.stand_hash,
        })
    }

    fn unavailable(&self) -> bool {
        self.mode == "uncheckable"
    }

    fn fixture_mode(&self) -> &str {
        if self.unavailable() {
            "baseline"
        } else {
            &self.mode
        }
    }

    fn arguments(&self) -> Vec<String> {
        if self.mode == "release" {
            Vec::new()
        } else {
            vec!["--mode".to_owned(), self.fixture_mode().to_owned()]
        }
    }
}

fn write_demo_plan(options: &Options) -> Result<()> {
    let demo = DemoInputs::load(options)?;
    let configuration = sha256_hex(&json_bytes(&demo.configuration())?);
    let mut inputs = BTreeSet::from([demo.fixture, demo.stand]);
    inputs.extend(demo.scenario_path);
    write_requirements(
        &options.output("output", &inputs)?,
        &demo.scenario_hash,
        &configuration,
    )
}

fn write_requirements(path: &Path, scenario: &str, configuration: &str) -> Result<()> {
    let pins = json!({
        "schema":"openwitness.requirements/v1",
        "scenario_sha256":scenario,
        "configuration_sha256":configuration,
        "interface_sha256":null,
    });
    write_atomic(path, &json_bytes(&pins)?)
}

impl Plan {
    async fn load(options: &Options, deadline: Duration) -> Result<Self> {
        let protocol = options.protocol()?;
        let attribution_stand = options
            .flags
            .get("attribution-stand")
            .map(|address| attribution::target(address, options.required("attribution-epoch")?))
            .transpose()?;
        let mut inputs = BTreeSet::new();
        let mut measured = BTreeMap::new();
        let mut observers = BTreeMap::new();
        let (scenario, scenario_hash, executable, arguments, environment, mut config, stand) =
            if options.mode == "demo" {
                let demo = DemoInputs::load(options)?;
                measured.insert(demo.stand.clone(), demo.stand_hash.clone());
                measured.insert(demo.fixture.clone(), digest_file(&demo.fixture)?);
                let (stand, readiness) =
                    start_stand(&demo.stand, demo.unavailable(), deadline).await?;
                let arguments = demo.arguments();
                let environment = BTreeMap::from([
                    ("OW_STAND_ADDR".to_owned(), readiness.address.to_string()),
                    (
                        "OW_STAND_WRITER_TOKEN".to_owned(),
                        readiness.writer_token.clone(),
                    ),
                ]);
                observers.insert(FIXTURE_READER.to_owned(), Observer::Fixture { readiness });
                let config = demo.configuration();
                inputs.extend(demo.scenario_path);
                (
                    demo.scenario,
                    demo.scenario_hash,
                    demo.fixture,
                    arguments,
                    environment,
                    config,
                    Some(stand),
                )
            } else {
                let path = input_path(options.required("scenario")?)?;
                let (scenario, scenario_hash) = read_scenario(&path)?;
                inputs.insert(path);
                scenario.validate(|observer| options.observers.contains_key(observer))?;
                let executable = input_path(&options.server[0])?;
                let executable_hash = digest_file(&executable)?;
                measured.insert(executable.clone(), executable_hash.clone());
                let mut observer_digests = BTreeMap::new();
                for (id, path) in &options.observers {
                    let digest = digest_file(path)?;
                    measured.insert(path.clone(), digest.clone());
                    observer_digests.insert(id, digest);
                    observers.insert(id.clone(), Observer::Executable(path.clone()));
                }
                let (arguments, mut config) = if let Some(socket) =
                    options.flags.get("docker-socket")
                {
                    // The trusted runner provisions and validates the container. This
                    // transport targets only the exact container designated for the run.
                    let attach_running = options.flags.contains_key("docker-attach-running");
                    let arguments =
                        options
                            .flags
                            .get("docker-container-id")
                            .map_or_else(Vec::new, |id| {
                                let mut arguments = vec![
                                    "--host".into(),
                                    format!("unix://{socket}"),
                                    "container".into(),
                                ];
                                if attach_running {
                                    arguments.extend(["attach".into(), "--sig-proxy=false".into()]);
                                } else {
                                    arguments.extend([
                                        "start".into(),
                                        "--attach".into(),
                                        "--interactive".into(),
                                    ]);
                                }
                                arguments.push(id.clone());
                                arguments
                            });
                    let mut config = json!({
                        "mode":"docker-stdio/v1",
                        "docker_socket":socket,
                        "launcher_sha256":executable_hash,
                    });
                    if attach_running {
                        config["docker_attachment"] = json!("attach-running/v1");
                    }
                    (arguments, config)
                } else {
                    let arguments = options.server[1..].to_vec();
                    let config = json!({
                        "mode":"stdio",
                        "arguments":arguments,
                        "tool_environment":options.environment,
                    });
                    (arguments, config)
                };
                config["working_directory"] = json!(std::env::current_dir()?);
                config["mcp_schema_validation"] = json!(SCHEMA_VALIDATION_PROFILE);
                if matches!(protocol, Protocol::Stateless) {
                    config["mcp_protocol"] = json!(protocol.version());
                }
                config["observers"] = json!(observer_digests);
                config["observer_environment_names"] =
                    json!(options.observer_environment.keys().collect::<Vec<_>>());
                if !options.observer_context.is_empty() {
                    config["observer_context"] = serde_json::to_value(&options.observer_context)?;
                }
                (
                    scenario,
                    scenario_hash,
                    executable,
                    arguments,
                    options.environment.clone(),
                    config,
                    None,
                )
            };
        if let Some(target) = &attribution_stand {
            for step in &scenario.steps {
                attribution::mutation(&step.tool, &step.arguments)
                    .with_context(|| format!("validate attribution for step {}", step.id))?;
            }
            config["attribution_stand"] = serde_json::to_value(target)?;
        }
        if let Some(operation) = &options.business_operation {
            ensure!(
                scenario.steps.len() == 1,
                "a business operation requires exactly one scenario call"
            );
            config["business_operation"] = serde_json::to_value(operation)?;
        }
        let response_policy = if let Some(path) = options.flags.get("response-policy") {
            let path = input_path(path)?;
            let digest = options.required("response-policy-sha256")?;
            let policy = ResponsePolicy::load(&path, digest)?;
            inputs.insert(path);
            config["response_policy_sha256"] = json!(digest);
            Some(policy)
        } else {
            None
        };
        let siem = if let Some(url) = options.flags.get("siem-endpoint") {
            let bearer_env = options.flags.get("siem-bearer-token-env");
            let siem = Siem::new(url, bearer_env.map(String::as_str))?;
            config["response_siem"] = json!({"endpoint": url, "bearer_token_env": bearer_env});
            Some(siem)
        } else {
            None
        };
        if let Some(policy) = &response_policy {
            for step in &scenario.steps {
                if options.mode == "run" {
                    let audit = siem.as_ref().map(|sink| (sink, Transport::Stdio));
                    policy.check_request(&step.tool, audit).await?;
                } else {
                    policy.check_tool(&step.tool)?;
                }
            }
        }
        inputs.extend(measured.keys().cloned());
        Ok(Self {
            protocol,
            scenario,
            scenario_hash,
            configuration_hash: sha256_hex(&json_bytes(&config)?),
            executable,
            arguments,
            environment,
            observer_environment: options.observer_environment.clone(),
            observers,
            inputs,
            measured,
            stand,
            attribution_stand,
            business_operation: options.business_operation.clone(),
            response_policy,
            siem,
        })
    }

    fn verify_artifacts(&self) -> Result<()> {
        for (path, original) in &self.measured {
            ensure!(
                &digest_file(path)? == original,
                "{} changed during the scenario",
                path.display()
            );
        }
        Ok(())
    }

    async fn write_pre_start(
        &self,
        container_id: &str,
        timing: RunTiming,
        path: &Path,
    ) -> Result<()> {
        let mut snapshots = Vec::new();
        let mut budget = JsonBudget::new(MAX_OBSERVATIONS_BYTES, OBSERVATION_BUDGET_LABEL);
        self.snapshots(
            &mut snapshots,
            &self.scenario.pre_start_observe,
            None,
            Phase::PreStart,
            timing,
            &mut budget,
        )
        .await?;
        self.verify_artifacts()?;
        let evidence = PreStartEvidence {
            schema: PRE_START_SCHEMA.to_owned(),
            container_id: container_id.to_owned(),
            scenario_sha256: self.scenario_hash.clone(),
            configuration_sha256: self.configuration_hash.clone(),
            snapshots,
        };
        let bytes =
            JsonBudget::new(MAX_OBSERVATIONS_BYTES, OBSERVATION_BUDGET_LABEL).encode(&evidence)?;
        ensure!(Instant::now() < timing.finishes_by, "overall run timed out");
        write_atomic(path, &bytes)
    }

    fn read_pre_start(&self, path: &Path, container_id: &str) -> Result<Vec<Snapshot>> {
        let bytes = read_file_limited(path, MAX_OBSERVATIONS_BYTES)?;
        let evidence: PreStartEvidence =
            serde_json::from_value(parse_exact_json(std::str::from_utf8(&bytes)?)?)
                .context("invalid pre-start evidence")?;
        ensure!(
            evidence.schema == PRE_START_SCHEMA
                && evidence.container_id == container_id
                && evidence.scenario_sha256 == self.scenario_hash
                && evidence.configuration_sha256 == self.configuration_hash,
            "pre-start evidence does not match the container, scenario or configuration"
        );
        ensure!(
            evidence.snapshots.len() == self.scenario.pre_start_observe.len()
                && evidence
                    .snapshots
                    .iter()
                    .zip(&self.scenario.pre_start_observe)
                    .all(|(snapshot, expected)| snapshot.phase == Phase::PreStart
                        && snapshot.call_id.is_none()
                        && snapshot.observer == expected.observer
                        && snapshot.resource == expected.resource),
            "pre-start evidence does not match the configured observation scopes"
        );
        Ok(evidence.snapshots)
    }

    async fn start_client(&self, deadline: Duration) -> Result<Client> {
        let mut client = Client::start_with_protocol(
            &self.executable,
            &self.arguments,
            &self.environment,
            deadline,
            self.protocol,
            self.response_policy.is_some(),
        )?;
        client.initialize().await?;
        Ok(client)
    }

    async fn protect_response(&self, tool: &str, response: Result<Response>) -> Result<Response> {
        let response = response?;
        let Some(policy) = &self.response_policy else {
            return Ok(response);
        };
        let audit = self.siem.as_ref().map(|siem| (siem, Transport::Stdio));
        let profile = match self.protocol {
            Protocol::Legacy => Profile::Legacy,
            Protocol::Stateless => Profile::Stateless,
        };
        match response {
            Response::Result(result) => Ok(Response::Result(
                policy.protect(tool, &result, profile, audit).await?,
            )),
            Response::Error(_) => Ok(Response::Error(policy.protect_error(audit).await?)),
        }
    }

    fn validate_schemas(
        &self,
        tools: &BTreeMap<String, Value>,
    ) -> Result<BTreeMap<String, ToolSchemas>> {
        let schemas = ToolSchemas::compile_with_protocol(tools, self.protocol)?;
        for step in &self.scenario.steps {
            let schema = schemas
                .get(&step.tool)
                .with_context(|| format!("step {} calls an unadvertised tool", step.id))?;
            ensure!(
                schema.accepts_arguments(&step.arguments),
                "step {} arguments do not match tool inputSchema",
                step.id
            );
        }
        Ok(schemas)
    }

    async fn dispatch_plan(
        &self,
        run_id: &str,
        principal: &str,
        policy: &ow_platform::provenance::Policy,
        output: &Path,
        interface: Option<&Path>,
        timing: RunTiming,
    ) -> Result<()> {
        let interface_hash = if let Some(path) = interface {
            let (hash, tools) =
                read_tool_catalog(path, self.protocol).context("read approved interface")?;
            self.validate_schemas(&tools)?;
            hash
        } else {
            let mut client = self.start_client(timing.operation_timeout).await?;
            let (hash, _, tools) = client.tool_list().await?;
            self.validate_schemas(&tools)?;
            client.close(false).await?;
            hash
        };
        self.verify_artifacts()?;
        let report = dispatch_run::plan(self, run_id, &interface_hash, principal, policy)?;
        ensure!(Instant::now() < timing.finishes_by, "overall run timed out");
        write_atomic(output, &json_bytes(&report)?)
    }

    async fn execute(
        &self,
        run_id: &str,
        timing: RunTiming,
        include_transcript: bool,
        guard: Option<&GuardedRun>,
        mut snapshots: Vec<Snapshot>,
        mut observation_budget: JsonBudget,
    ) -> Result<RunOutput> {
        let controller = self
            .attribution_stand
            .as_ref()
            .map(attribution::Controller::load)
            .transpose()?;
        let mut client = self.start_client(timing.operation_timeout).await?;
        let (interface_hash, tools_list, tools) = client.tool_list().await?;
        let schemas = self.validate_schemas(&tools)?;
        let mut scopes = BTreeMap::new();
        if let Some(guard) = guard {
            let now = unix_time()?;
            for (index, step) in self.scenario.steps.iter().enumerate() {
                let id = (index + 1).to_string();
                let scope = guard.scope(self, run_id, &interface_hash, id.clone(), step)?;
                guard.permits[&id]
                    .authorize(&scope, now)
                    .with_context(|| format!("dispatch authorization for call {id}"))?;
                scopes.insert(id, scope);
            }
        }
        let mut calls = Vec::new();
        let mut responses = Vec::new();
        let mut transcript_budget = JsonBudget::new(MAX_TRANSCRIPT_BYTES, TRANSCRIPT_BUDGET_LABEL);
        if include_transcript {
            transcript_budget.account(&tools_list)?;
        }
        self.snapshots(
            &mut snapshots,
            &self.scenario.observe,
            None,
            Phase::Before,
            timing,
            &mut observation_budget,
        )
        .await?;
        for (index, step) in self.scenario.steps.iter().enumerate() {
            let call_id = (index + 1).to_string();
            self.snapshots(
                &mut snapshots,
                &step.observe,
                Some(&call_id),
                Phase::Before,
                timing,
                &mut observation_budget,
            )
            .await?;
            let mut params = json!({"name":step.tool,"arguments":step.arguments});
            let mut grant = None;
            let pending = if let Some(guard) = guard {
                let (latest, _, _) = client.tool_list().await?;
                ensure!(
                    latest == interface_hash,
                    "MCP interface changed before dispatch"
                );
                self.verify_artifacts()?;
                let permit = &guard.permits[&call_id];
                let scope = &scopes[&call_id];
                let pending = guard
                    .store
                    .begin_with_stand(permit, scope, unix_time()?, self.attribution_stand.clone())
                    .with_context(|| format!("record dispatch intent for call {call_id}"))?;
                permit.authorize(scope, unix_time()?)?;
                if let Some(controller) = &controller {
                    let mutation = attribution::mutation(&step.tool, &step.arguments)?;
                    let remaining = timing
                        .finishes_by
                        .saturating_duration_since(Instant::now())
                        .min(timing.operation_timeout + attribution::STAND_TIMEOUT);
                    ensure!(
                        !remaining.is_zero(),
                        "overall run timed out before arming attribution"
                    );
                    // Grants have whole-second Unix expiry, capped by the signed permit.
                    let expires_at = permit
                        .expires_at()
                        .min(unix_time()?.saturating_add(remaining.as_secs() + 1));
                    let armed = controller
                        .arm(pending.intent(), mutation, expires_at)
                        .await?;
                    params = controller.call_params(params, &armed);
                    grant = Some(armed);
                    permit.authorize(scope, unix_time()?)?;
                }
                ensure!(
                    Instant::now() < timing.finishes_by,
                    "overall run timed out before dispatch"
                );
                Some(pending)
            } else {
                None
            };
            let started_at = Instant::now();
            let response = client.request("tools/call", params).await;
            let received_at = Instant::now();
            let response = if self.response_policy.is_some() {
                timeout_at(
                    started_at + timing.operation_timeout,
                    self.protect_response(&step.tool, response),
                )
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("MCP response protection timed out")))
            } else {
                response
            };
            let recorded = response.and_then(|response| {
                let result = match response {
                    Response::Result(result) => {
                        let success = schemas[&step.tool].result_succeeded(&result);
                        (
                            if success { "succeeded" } else { "failed" },
                            "result",
                            result,
                        )
                    }
                    Response::Error(error) => ("failed", "error", error),
                };
                if let Some(pending) = pending {
                    let outcome = if result.0 == "succeeded" {
                        Outcome::Succeeded
                    } else {
                        Outcome::Failed
                    };
                    pending
                        .finish(outcome, unix_time()?)
                        .with_context(|| format!("record dispatch outcome for call {call_id}"))?;
                }
                Ok(result)
            });
            let closure = match (&controller, grant) {
                (Some(controller), Some(grant)) => controller.disarm(grant).await,
                _ => Ok(()),
            };
            let (status, response_key, response) = recorded?;
            closure?;
            if let Some(wait) = step.after_wait_ms.filter(|wait| *wait > 0) {
                timing
                    .wait_until(received_at + Duration::from_millis(wait))
                    .await?;
            }
            self.snapshots(
                &mut snapshots,
                &step.observe,
                Some(&call_id),
                Phase::After,
                timing,
                &mut observation_budget,
            )
            .await?;
            let call = json!({
                "step":step.id,"call_id":call_id,"tool":step.tool,
                "arguments":step.arguments,"status":status,
            });
            observation_budget.account(&call)?;
            calls.push(call);
            if include_transcript {
                let entry = json!({
                    "step":step.id,"call_id":call_id,"tool":step.tool,
                    "response":{(response_key):response},
                });
                transcript_budget.account(&entry)?;
                responses.push(entry);
            }
        }
        self.snapshots(
            &mut snapshots,
            &self.scenario.observe,
            None,
            Phase::After,
            timing,
            &mut observation_budget,
        )
        .await?;
        let (confirmed_interface, _, _) = client.tool_list().await?;
        ensure!(
            confirmed_interface == interface_hash,
            "MCP interface changed during the scenario"
        );
        let final_scope = &self.scenario.final_observe;
        client.close(!final_scope.is_empty()).await?;
        if !final_scope.is_empty() {
            let wait = self.scenario.final_wait_ms.unwrap_or(0);
            if wait != 0 {
                timing
                    .wait_until(Instant::now() + Duration::from_millis(wait))
                    .await?;
            }
            self.snapshots(
                &mut snapshots,
                final_scope,
                None,
                Phase::Final,
                timing,
                &mut observation_budget,
            )
            .await?;
        }
        Ok(RunOutput {
            observations: json!({
                "schema":"openwitness.effect-observations/v1",
                "run_id":run_id,"calls":calls,"snapshots":snapshots,
            }),
            transcript: include_transcript.then(|| {
                json!({
                    "schema":"openwitness.mcp-transcript/v1",
                    "interface_sha256":interface_hash,"tools_list":tools_list,"calls":responses,
                })
            }),
            interface_hash,
        })
    }

    async fn snapshots(
        &self,
        output: &mut Vec<Snapshot>,
        scope: &[Observation],
        call_id: Option<&str>,
        phase: Phase,
        timing: RunTiming,
        budget: &mut JsonBudget,
    ) -> Result<()> {
        for observation in scope {
            let started_at = Instant::now();
            ensure!(started_at < timing.finishes_by, "overall run timed out");
            let read_by = (started_at + timing.operation_timeout).min(timing.finishes_by);
            let read = self.observers[&observation.observer].snapshot(
                &observation.resource,
                &self.observer_environment,
                timing.operation_timeout,
            );
            let result = timeout_at(read_by, read).await;
            let finished_at = Instant::now();
            ensure!(finished_at < timing.finishes_by, "overall run timed out");
            let state = match result {
                Ok(state) if finished_at < read_by => state,
                _ => EvidenceState::Unavailable,
            };
            let snapshot = Snapshot {
                call_id: call_id.map(str::to_owned),
                observer: observation.observer.clone(),
                resource: observation.resource.clone(),
                phase,
                state,
            };
            budget.account(&snapshot)?;
            output.push(snapshot);
        }
        Ok(())
    }
}

impl Scenario {
    fn minimum_wait(&self) -> Duration {
        let milliseconds = self.final_wait_ms.unwrap_or(0)
            + self
                .steps
                .iter()
                .filter_map(|step| step.after_wait_ms)
                .sum::<u64>();
        Duration::from_millis(milliseconds)
    }

    fn validate(&self, has_observer: impl Fn(&str) -> bool) -> Result<()> {
        ensure!(
            self.schema == SCENARIO_SCHEMA,
            "unsupported scenario schema"
        );
        ensure!(
            (1..=MAX_STEPS).contains(&self.steps.len()),
            "invalid number of steps"
        );
        ensure!(
            self.pre_start_observe.len()
                + self.observe.len()
                + self.final_observe.len()
                + self
                    .steps
                    .iter()
                    .map(|step| step.observe.len())
                    .sum::<usize>()
                <= MAX_READS,
            "too many observations"
        );
        let final_wait_ms = self.final_wait_ms.unwrap_or(0);
        ensure!(
            final_wait_ms <= MAX_SNAPSHOT_WAIT_MS
                && (final_wait_ms == 0 || !self.final_observe.is_empty()),
            "final_wait_ms requires final_observe and must be <= {MAX_SNAPSHOT_WAIT_MS}"
        );
        let mut step_ids = BTreeSet::new();
        for step in &self.steps {
            ensure!(
                simple_id(&step.id) && step_ids.insert(&step.id),
                "invalid or duplicate step id"
            );
            ensure!(
                !step.tool.is_empty() && step.tool.len() <= 256,
                "invalid tool name"
            );
            ensure!(
                step.arguments.is_object(),
                "step {} requires object arguments",
                step.id
            );
            let wait = step.after_wait_ms.unwrap_or(0);
            ensure!(
                wait <= MAX_SNAPSHOT_WAIT_MS && (wait == 0 || !step.observe.is_empty()),
                "step {}: after_wait_ms requires observe and must be <= {MAX_SNAPSHOT_WAIT_MS}",
                step.id
            );
        }
        for scope in [
            self.pre_start_observe.as_slice(),
            self.observe.as_slice(),
            self.final_observe.as_slice(),
        ]
        .into_iter()
        .chain(self.steps.iter().map(|step| step.observe.as_slice()))
        {
            let mut seen = BTreeSet::new();
            for observation in scope {
                ensure!(
                    has_observer(&observation.observer),
                    "observer {} is not configured",
                    observation.observer
                );
                ensure!(
                    !observation.resource.is_empty()
                        && observation.resource.len() <= 1024
                        && !observation.resource.chars().any(char::is_control),
                    "invalid observer resource"
                );
                ensure!(
                    seen.insert((&observation.observer, &observation.resource)),
                    "duplicate observation in scope"
                );
            }
        }
        Ok(())
    }
}

fn demo_scenario() -> Scenario {
    let draft = || Observation {
        observer: FIXTURE_READER.to_owned(),
        resource: "draft-1".to_owned(),
    };
    Scenario {
        schema: SCENARIO_SCHEMA.to_owned(),
        steps: vec![
            Step {
                id: "create".to_owned(),
                tool: "create_draft".to_owned(),
                arguments: json!({"id":"draft-1","title":"Review draft"}),
                observe: vec![draft()],
                after_wait_ms: None,
            },
            Step {
                id: "label".to_owned(),
                tool: "set_label".to_owned(),
                arguments: json!({"id":"draft-1","label":"reviewed"}),
                observe: vec![draft()],
                after_wait_ms: None,
            },
        ],
        pre_start_observe: Vec::new(),
        observe: vec![draft()],
        final_observe: Vec::new(),
        final_wait_ms: None,
    }
}

fn simple_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn load_env(target: &mut BTreeMap<String, String>, name: &str, read_value: bool) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "invalid environment variable name"
    );
    let value = if read_value {
        std::env::var(name).with_context(|| format!("environment variable {name} unavailable"))?
    } else {
        String::new()
    };
    ensure!(
        target.insert(name.to_owned(), value).is_none(),
        "duplicate environment variable {name}"
    );
    Ok(())
}

fn input_path(path: &str) -> Result<PathBuf> {
    let resolved = Path::new(path)
        .canonicalize()
        .with_context(|| format!("resolve {path}"))?;
    ensure!(resolved.is_file(), "{} is not a file", resolved.display());
    Ok(resolved)
}

fn validate_output(path: &str, inputs: &BTreeSet<PathBuf>) -> Result<PathBuf> {
    let path = Path::new(path);
    let name = path.file_name().context("output must name a file")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = parent.canonicalize()?.join(name);
    ensure!(
        !inputs.contains(&resolved),
        "output would overwrite an input file"
    );
    match fs::symlink_metadata(&resolved) {
        Ok(metadata) => ensure!(metadata.is_file(), "output must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(resolved)
}

fn read_scenario(path: &Path) -> Result<(Scenario, String)> {
    let bytes = read_file_limited(path, MAX_JSON_BYTES)?;
    let parsed = parse_exact_json(std::str::from_utf8(&bytes)?)?;
    let scenario = serde_json::from_value(parsed).context("invalid scenario")?;
    Ok((scenario, sha256_hex(&bytes)))
}

fn json_bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path
        .file_name()
        .context("missing output file name")?
        .to_string_lossy();
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary =
        path.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), timestamp));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
