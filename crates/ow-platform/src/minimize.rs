//! Keep only the observation fields needed to recompute a signed effect claim.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, ensure};
use ow_core::effects::{
    Call, CallStatus, CheckReason, Contract, EvidenceState, OBSERVATIONS_SCHEMA, Observations, Op,
    Phase, Snapshot, evaluate_effects,
};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Execution;

const SCHEMA: &str = "openwitness.minimized-evidence/v1";
// JSON decoding already bounds the depth of every captured value.
const MAX_POINTER_DEPTH: usize = 128;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MinimizedEvidence {
    schema: String,
    execution: Execution,
    calls: Vec<MinimizedCall>,
    snapshots: Vec<Snapshot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MinimizedCall {
    step: String,
    call_id: String,
    tool: String,
    arguments_sha256: String,
    status: CallStatus,
}

/// Hash the project’s stable JSON representation of an argument value.
pub fn arguments_sha256(arguments: &Value) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(arguments)?))
}

/// Build a compact signed payload from a capture whose original bytes have already been validated.
pub fn minimized_evidence(
    execution: Execution,
    original: &Observations,
    contract: &Contract,
) -> Result<Value> {
    let full_report = evaluate_effects(contract, original)?;
    ensure!(
        !full_report
            .checks
            .iter()
            .any(|check| check.reason == CheckReason::ScenarioMismatch),
        "minimized evidence must cover the exact contract steps"
    );
    let calls = original
        .calls
        .iter()
        .zip(&contract.steps)
        .map(|(call, step)| {
            Ok(MinimizedCall {
                step: call.step.clone(),
                call_id: call.call_id.clone(),
                tool: call.tool.clone(),
                // The verifier has already matched arguments structurally. Hash the
                // contract form, including when equal values serialize differently.
                arguments_sha256: arguments_sha256(&step.arguments)?,
                status: call.status,
            })
        })
        .collect::<Result<_>>()?;
    let compact = MinimizedEvidence {
        schema: SCHEMA.to_owned(),
        execution,
        calls,
        snapshots: select_snapshots(contract, original),
    };
    let restored = compact.observations(contract)?;
    ensure!(
        evaluate_effects(contract, &restored)? == full_report,
        "minimization changed the effect report"
    );
    Ok(serde_json::to_value(compact)?)
}

pub(crate) fn restore(
    payload: &Value,
    contract: &Contract,
    artifact_sha256: &str,
) -> Result<(Execution, Observations)> {
    let compact: MinimizedEvidence = serde_json::from_value(payload.clone())?;
    ensure!(
        compact.schema == SCHEMA,
        "unsupported minimized evidence schema"
    );
    compact.execution.validate_artifact(artifact_sha256)?;
    let observations = compact.observations(contract)?;
    Ok((compact.execution, observations))
}

impl MinimizedEvidence {
    fn observations(&self, contract: &Contract) -> Result<Observations> {
        ensure!(
            self.calls.len() == contract.steps.len(),
            "minimized evidence must cover the exact contract steps"
        );
        let calls = self
            .calls
            .iter()
            .zip(&contract.steps)
            .map(|(observed, expected)| {
                ensure!(
                    observed.step == expected.id
                        && observed.tool == expected.tool
                        && observed.arguments_sha256 == arguments_sha256(&expected.arguments)?,
                    "minimized evidence does not match contract step {:?}",
                    expected.id
                );
                Ok(Call {
                    step: observed.step.clone(),
                    call_id: observed.call_id.clone(),
                    tool: observed.tool.clone(),
                    arguments: expected.arguments.clone(),
                    status: observed.status,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Observations {
            schema: OBSERVATIONS_SCHEMA.to_owned(),
            run_id: self.execution.run_id.clone(),
            calls,
            snapshots: self.snapshots.clone(),
        })
    }
}

type Scope<'a> = (&'a str, &'a str, Option<&'a str>, Phase);

fn select_snapshots(contract: &Contract, observations: &Observations) -> Vec<Snapshot> {
    let mut scopes: HashMap<Scope<'_>, Selection> = HashMap::new();
    for check in &contract.checks {
        let mut include = |phase| {
            scopes
                .entry((
                    &check.observer,
                    &check.resource,
                    check.step.as_deref(),
                    phase,
                ))
                .or_default()
                .insert(&check.pointer);
        };
        include(check.outcome_phase());
        if check.op == Op::Unchanged {
            include(check.baseline_phase());
        }
    }
    let steps: HashMap<_, _> = observations
        .calls
        .iter()
        .map(|call| (call.call_id.as_str(), call.step.as_str()))
        .collect();
    observations
        .snapshots
        .iter()
        .filter_map(|source| {
            let step = source
                .call_id
                .as_deref()
                .and_then(|id| steps.get(id))
                .copied();
            let selection = scopes.get(&(
                source.observer.as_str(),
                source.resource.as_str(),
                step,
                source.phase,
            ))?;
            let state = match &source.state {
                EvidenceState::Observed { value } => EvidenceState::Observed {
                    value: selection.project(value),
                },
                EvidenceState::Unavailable => EvidenceState::Unavailable,
            };
            Some(Snapshot {
                call_id: source.call_id.clone(),
                observer: source.observer.clone(),
                resource: source.resource.clone(),
                phase: source.phase,
                state,
            })
        })
        .collect()
}

#[derive(Default)]
struct Selection {
    whole_value: bool,
    children: BTreeMap<String, Selection>,
}

impl Selection {
    fn insert(&mut self, pointer: &str) {
        let mut node = self;
        if let Some(path) = pointer.strip_prefix('/') {
            for (depth, token) in path.split('/').enumerate() {
                if node.whole_value || depth == MAX_POINTER_DEPTH {
                    return;
                }
                let property = token.replace("~1", "/").replace("~0", "~");
                node = node.children.entry(property).or_default();
            }
        }
        node.whole_value = true;
    }

    fn project(&self, source: &Value) -> Value {
        if self.whole_value {
            return source.clone();
        }
        match source {
            Value::Object(map) => Value::Object(
                self.children
                    .iter()
                    .filter_map(|(key, selection)| {
                        map.get(key)
                            .map(|value| (key.clone(), selection.project(value)))
                    })
                    .collect(),
            ),
            Value::Array(items) => {
                let mut projected = Vec::new();
                for (key, selection) in &self.children {
                    if key.is_empty()
                        || (key.starts_with('0') && key.len() > 1)
                        || !key.bytes().all(|byte| byte.is_ascii_digit())
                    {
                        continue;
                    }
                    if let Ok(index) = key.parse::<usize>()
                        && let Some(value) = items.get(index)
                    {
                        if projected.len() <= index {
                            projected.resize(index + 1, Value::Null);
                        }
                        projected[index] = selection.project(value);
                    }
                }
                Value::Array(projected)
            }
            // A scalar where a container was expected still produces the same shape error.
            _ => Value::Null,
        }
    }
}
