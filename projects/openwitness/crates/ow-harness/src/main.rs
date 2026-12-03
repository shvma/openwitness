mod budget;
mod mcp;
mod observer;

use anyhow::{Context, Result, bail, ensure};
use budget::JsonBudget;
use mcp::{Client, MAX_JSON_BYTES, Response, SCHEMA_VALIDATION_PROFILE, ToolSchemas};
use observer::{Observer, read_environment, start_stand};
use ow_core::effects::parse_exact_json;
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Child;
use tokio::time::{Instant, sleep_until, timeout_at};

const SCENARIO_SCHEMA: &str = "openwitness.scenario/v1";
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
    [--run-id ID] -- MCP_EXECUTABLE [ARG]...
ow-harness plan --scenario FILE --output FILE
    [--observer NAME=EXECUTABLE]... [--env NAME]... [--observer-env NAME]...
    [--observer-context NAME=VALUE]... -- MCP_EXECUTABLE [ARG]...
Docker transport for run and plan: use --docker-socket ABSOLUTE_PATH -- /absolute/docker
    Run additionally requires --docker-container-id ID. --env and --run-id are unavailable.
    Run can use --observer-env-stdin to supply the declared observer values as a JSON object.
    Use --docker-attach-running in both modes when the trusted runner starts the container itself.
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
}

struct Plan {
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
    let options = Options::parse(mode, args)?;
    if options.mode == "demo-plan" {
        return write_demo_plan(&options);
    }
    let finishes_by = Instant::now() + options.run_timeout()?;
    timeout_at(finishes_by, run(options, finishes_by))
        .await
        .context("overall run timed out")?
}

async fn run(options: Options, finishes_by: Instant) -> Result<()> {
    let deadline = options.deadline()?;
    let mut plan = Plan::load(&options, deadline).await?;
    let output = options.output("output", &plan.inputs)?;
    if options.mode == "plan" {
        return write_requirements(&output, &plan.scenario_hash, &plan.configuration_hash);
    }
    let run_id = options.run_id()?;
    let capture = options.optional_output("capture", &plan.inputs)?;
    let transcript = options.optional_output("transcript", &plan.inputs)?;
    let paths: Vec<_> = [Some(&output), capture.as_ref(), transcript.as_ref()]
        .into_iter()
        .flatten()
        .collect();
    ensure!(
        paths.iter().collect::<BTreeSet<_>>().len() == paths.len(),
        "output paths must be distinct"
    );

    let timing = RunTiming {
        operation_timeout: deadline,
        finishes_by,
    };
    ensure!(
        Instant::now() + plan.scenario.minimum_wait() < finishes_by,
        "overall run timed out: scheduled observation waits exceed the remaining run budget"
    );
    let result = plan.execute(&run_id, timing, transcript.is_some()).await?;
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
            matches!(mode.as_str(), "run" | "plan" | "demo" | "demo-plan"),
            "{USAGE}"
        );
        let stdio = matches!(mode.as_str(), "run" | "plan");
        let mut observer_env_stdin = false;
        let mut options = Self {
            mode,
            flags: BTreeMap::new(),
            observers: BTreeMap::new(),
            observer_context: BTreeMap::new(),
            environment: BTreeMap::new(),
            observer_environment: BTreeMap::new(),
            server: Vec::new(),
        };
        while let Some(flag) = args.next() {
            if flag == "--" {
                options.server.extend(args);
                break;
            }
            let name = flag.strip_prefix("--").context("expected an option")?;
            if name == "observer-env-stdin" && options.mode == "run" {
                ensure!(!observer_env_stdin, "duplicate option --observer-env-stdin");
                observer_env_stdin = true;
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
                "docker-socket" if stdio => options.put(name, value)?,
                "docker-container-id" if options.mode == "run" => options.put(name, value)?,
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
            "run and plan require an explicit MCP executable after --; demo uses --fixture"
        );
        options.validate_docker_transport()?;
        if observer_env_stdin {
            ensure!(
                options.flags.contains_key("docker-socket"),
                "--observer-env-stdin requires --docker-socket"
            );
            options.observer_environment =
                read_environment(std::io::stdin().lock(), &options.observer_environment)?;
        } else if options.mode == "run" {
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
        if self.mode == "run" {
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
        let stand_hash = file_hash(&stand)?;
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
        let mut inputs = BTreeSet::new();
        let mut measured = BTreeMap::new();
        let mut observers = BTreeMap::new();
        let (scenario, scenario_hash, executable, arguments, environment, config, stand) =
            if options.mode == "demo" {
                let demo = DemoInputs::load(options)?;
                measured.insert(demo.stand.clone(), demo.stand_hash.clone());
                measured.insert(demo.fixture.clone(), file_hash(&demo.fixture)?);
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
                let executable_hash = file_hash(&executable)?;
                measured.insert(executable.clone(), executable_hash.clone());
                let mut observer_digests = BTreeMap::new();
                for (id, path) in &options.observers {
                    let digest = file_hash(path)?;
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
        inputs.extend(measured.keys().cloned());
        Ok(Self {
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
        })
    }

    fn verify_artifacts(&self) -> Result<()> {
        for (path, original) in &self.measured {
            ensure!(
                &file_hash(path)? == original,
                "{} changed during the scenario",
                path.display()
            );
        }
        Ok(())
    }

    async fn execute(
        &self,
        run_id: &str,
        timing: RunTiming,
        include_transcript: bool,
    ) -> Result<RunOutput> {
        let mut client = Client::start(
            &self.executable,
            &self.arguments,
            &self.environment,
            timing.operation_timeout,
        )?;
        client.initialize().await?;
        let (interface_hash, tools_list, tools) = client.tool_list().await?;
        let schemas = ToolSchemas::compile(&tools)?;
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
        let mut calls = Vec::new();
        let mut responses = Vec::new();
        let mut snapshots = Vec::new();
        let mut observation_budget =
            JsonBudget::new(MAX_OBSERVATIONS_BYTES, OBSERVATION_BUDGET_LABEL);
        let mut transcript_budget = JsonBudget::new(MAX_TRANSCRIPT_BYTES, TRANSCRIPT_BUDGET_LABEL);
        if include_transcript {
            transcript_budget.account(&tools_list)?;
        }
        self.snapshots(
            &mut snapshots,
            &self.scenario.observe,
            None,
            "before",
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
                "before",
                timing,
                &mut observation_budget,
            )
            .await?;
            let response = client
                .request(
                    "tools/call",
                    json!({"name":step.tool,"arguments":step.arguments}),
                )
                .await?;
            let received_at = Instant::now();
            let (status, response_key, response) = match response {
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
            if let Some(wait) = step.after_wait_ms.filter(|wait| *wait > 0) {
                timing
                    .wait_until(received_at + Duration::from_millis(wait))
                    .await?;
            }
            self.snapshots(
                &mut snapshots,
                &step.observe,
                Some(&call_id),
                "after",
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
            "after",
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
                "final",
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
        output: &mut Vec<Value>,
        scope: &[Observation],
        call_id: Option<&str>,
        phase: &str,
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
                _ => json!({"status":"unavailable"}),
            };
            let mut snapshot = json!({
                "observer":observation.observer,"resource":observation.resource,
                "phase":phase,"state":state,
            });
            if let Some(id) = call_id {
                snapshot["call_id"] = json!(id);
            }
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
            self.observe.len()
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
        for scope in [self.observe.as_slice(), self.final_observe.as_slice()]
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

fn limited_file(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_JSON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_JSON_BYTES, "scenario is too large");
    Ok(bytes)
}

fn read_scenario(path: &Path) -> Result<(Scenario, String)> {
    let bytes = limited_file(path)?;
    let parsed = parse_exact_json(std::str::from_utf8(&bytes)?)?;
    let scenario = serde_json::from_value(parsed).context("invalid scenario")?;
    Ok((scenario, sha256_hex(&bytes)))
}

fn file_hash(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a file",
        path.display()
    );
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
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
