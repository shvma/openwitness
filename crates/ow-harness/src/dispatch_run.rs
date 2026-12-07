use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ow_platform::dispatch::{self, Scope, Store, VerifiedPermit};
use ow_platform::{arguments_sha256, output_outside, parse_json, provenance::Policy, read_text};
use serde::{Deserialize, Serialize};

use crate::{Plan, Step};

const CONFIG_SCHEMA: &str = "openwitness.dispatch-config/v1";
const PLAN_SCHEMA: &str = "openwitness.dispatch-plan/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    principal: String,
    policy: PathBuf,
    policy_sha256: String,
    store: PathBuf,
    permits: BTreeMap<String, PermitFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermitFile {
    path: PathBuf,
    sha256: String,
}

pub(crate) struct GuardedRun {
    principal: String,
    policy_sha256: String,
    store_path: PathBuf,
    pub(crate) store: Store,
    pub(crate) permits: BTreeMap<String, VerifiedPermit>,
}

#[derive(Serialize)]
pub(crate) struct DispatchPlan {
    schema: &'static str,
    scopes: Vec<Scope>,
}

impl GuardedRun {
    pub(crate) fn load(path: &Path, plan: &mut Plan) -> Result<Self> {
        let path = resolved_input(path, &mut plan.inputs)?;
        let parent = path
            .parent()
            .context("dispatch configuration has no parent")?;
        let config: Config = parse_json(&read_text(&path)?)?;
        ensure!(
            config.schema == CONFIG_SCHEMA,
            "invalid dispatch configuration schema"
        );
        ensure!(
            config.permits.len() == plan.scenario.steps.len(),
            "dispatch requires exactly one permit for each scenario call"
        );
        let policy_path = resolved_input(&parent.join(config.policy), &mut plan.inputs)?;
        let policy: Policy = parse_json(&read_text(&policy_path)?)?;
        ensure!(
            dispatch::policy_sha256(&policy)? == config.policy_sha256,
            "dispatch policy fingerprint differs from the operator pin"
        );
        let store_path = parent.join(config.store);
        let store = Store::open(&store_path)?;
        let mut permits = BTreeMap::new();
        for index in 1..=plan.scenario.steps.len() {
            let id = index.to_string();
            let permit = config
                .permits
                .get(&id)
                .with_context(|| format!("missing dispatch permit for call {id}"))?;
            let permit_path = resolved_input(&parent.join(&permit.path), &mut plan.inputs)?;
            let verified = dispatch::authenticate(
                &read_text(&permit_path)?,
                &permit.sha256,
                &policy,
                &config.policy_sha256,
            )
            .with_context(|| format!("authenticate dispatch permit for call {id}"))?;
            permits.insert(id, verified);
        }
        Ok(Self {
            principal: config.principal,
            policy_sha256: config.policy_sha256,
            store_path,
            store,
            permits,
        })
    }

    pub(crate) fn output(&self, path: PathBuf) -> Result<PathBuf> {
        output_outside(&path, &self.store_path).context("protect dispatch store")
    }

    pub(crate) fn scope(
        &self,
        plan: &Plan,
        run_id: &str,
        interface_sha256: &str,
        call_id: String,
        step: &Step,
    ) -> Result<Scope> {
        scope(
            plan,
            run_id,
            interface_sha256,
            &self.principal,
            &self.policy_sha256,
            call_id,
            step,
        )
    }
}

fn resolved_input(path: &Path, inputs: &mut BTreeSet<PathBuf>) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    inputs.insert(path.clone());
    Ok(path)
}

pub(crate) fn plan(
    plan: &Plan,
    run_id: &str,
    interface_sha256: &str,
    principal: &str,
    policy: &Policy,
) -> Result<DispatchPlan> {
    let policy = dispatch::policy_sha256(policy)?;
    let scopes = plan
        .scenario
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            scope(
                plan,
                run_id,
                interface_sha256,
                principal,
                &policy,
                (index + 1).to_string(),
                step,
            )
        })
        .collect::<Result<_>>()?;
    Ok(DispatchPlan {
        schema: PLAN_SCHEMA,
        scopes,
    })
}

fn scope(
    plan: &Plan,
    run_id: &str,
    interface_sha256: &str,
    principal: &str,
    policy_sha256: &str,
    call_id: String,
    step: &Step,
) -> Result<Scope> {
    Ok(Scope {
        principal: principal.to_owned(),
        run_id: run_id.to_owned(),
        artifact_sha256: plan.measured[&plan.executable].clone(),
        scenario_sha256: plan.scenario_hash.clone(),
        configuration_sha256: plan.configuration_hash.clone(),
        interface_sha256: interface_sha256.to_owned(),
        call_id,
        tool: step.tool.clone(),
        arguments_sha256: arguments_sha256(&step.arguments)?,
        policy_sha256: policy_sha256.to_owned(),
        business_operation: plan.business_operation.clone(),
    })
}
