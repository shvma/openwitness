//! Correlate records supplied by the operator using explicit identifiers.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use ow_core::effects::{Contract, Observations, Report, evaluate};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const BINDINGS_SCHEMA: &str = "openwitness.trace-bindings/v1";
const APPA_SCHEMA: &str = "openwitness.appa-decision/v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub schema: String,
    pub run_id: String,
    pub calls: Vec<CallBinding>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallBinding {
    pub call_id: String,
    pub appa_decision_id: Option<String>,
    pub appa_replay: Option<ReplayKey>,
    #[serde(default)]
    pub openshell_request_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayKey {
    pub file: String,
    pub line: u64,
    pub tool: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppaDecision {
    schema: String,
    decision_id: String,
    run_id: String,
    call_id: String,
    tool: String,
    decision: String,
    policy_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppaEvidence {
    pub decision_id: String,
    pub decision: String,
    pub policy_sha256: String,
    pub record_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReplayEvidence {
    pub key: ReplayKey,
    pub got: Option<String>,
    pub outcome: String,
    pub record_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct OpenshellEvidence {
    pub correlation_uid: String,
    pub class_uid: u64,
    pub activity_id: Option<u64>,
    pub status_id: Option<u64>,
    pub event_kind: Option<String>,
    pub record_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct CallTrace {
    pub call_id: String,
    pub step: String,
    pub tool: String,
    pub appa: Option<AppaEvidence>,
    pub appa_replay: Option<ReplayEvidence>,
    pub openshell: Vec<OpenshellEvidence>,
    pub missing_links: Vec<MissingLink>,
}

#[derive(Debug, Serialize)]
pub struct MissingLink {
    pub source: &'static str,
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct IncidentReport {
    pub schema: &'static str,
    pub run_id: String,
    pub calls: Vec<CallTrace>,
    pub effects: Report,
}

fn json_lines<'a>(
    source: &'a str,
    name: &'a str,
) -> impl Iterator<Item = Result<(&'a str, Value)>> {
    source
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(move |(index, line)| {
            let parsed =
                crate::parse_json(line).with_context(|| format!("{name}: line {}", index + 1))?;
            Ok((line, parsed))
        })
}

fn openshell_index(input: &str) -> Result<BTreeMap<String, Vec<OpenshellEvidence>>> {
    let mut indexed: BTreeMap<String, Vec<OpenshellEvidence>> = BTreeMap::new();
    for record in json_lines(input, "OpenShell OCSF") {
        let (line, value) = record?;
        let class_uid = value
            .get("class_uid")
            .and_then(Value::as_u64)
            .context("OpenShell OCSF record has no numeric class_uid")?;
        let Some(uid) = value.pointer("/metadata/correlation_uid") else {
            continue;
        };
        let correlation_uid = uid
            .as_str()
            .filter(|id| !id.is_empty())
            .context("invalid OpenShell metadata.correlation_uid")?;
        let events = indexed.entry(correlation_uid.to_owned()).or_default();
        events.push(OpenshellEvidence {
            correlation_uid: correlation_uid.to_owned(),
            class_uid,
            activity_id: value.get("activity_id").and_then(Value::as_u64),
            status_id: value.get("status_id").and_then(Value::as_u64),
            event_kind: value
                .pointer("/unmapped/http_event_kind")
                .and_then(Value::as_str)
                .map(str::to_owned),
            record_sha256: sha256_hex(line.as_bytes()),
        });
    }
    Ok(indexed)
}

fn appa_index(input: &str) -> Result<BTreeMap<String, (AppaDecision, String)>> {
    let mut indexed = BTreeMap::new();
    for record in json_lines(input, "OpenAPPA") {
        let (line, value) = record?;
        let decision: AppaDecision =
            serde_json::from_value(value).context("invalid OpenAPPA bridge record")?;
        ensure!(
            decision.schema == APPA_SCHEMA
                && !decision.decision_id.is_empty()
                && !decision.call_id.is_empty()
                && !decision.run_id.is_empty()
                && !decision.tool.is_empty()
                && !decision.decision.is_empty(),
            "invalid OpenAPPA bridge identity or schema"
        );
        crate::validate_sha256(&decision.policy_sha256)?;
        let id = decision.decision_id.clone();
        ensure!(
            indexed
                .insert(id.clone(), (decision, sha256_hex(line.as_bytes())))
                .is_none(),
            "duplicate OpenAPPA decision {id}"
        );
    }
    Ok(indexed)
}

fn replay_index(input: &str) -> Result<BTreeMap<ReplayKey, ReplayEvidence>> {
    let mut indexed = BTreeMap::new();
    for record in json_lines(input, "OpenAPPA replay") {
        let (raw, value) = record?;
        if value.get("summary").is_some() {
            continue;
        }
        let location = value
            .get("line")
            .context("OpenAPPA replay record missing line")?;
        let outcome = value
            .get("outcome")
            .and_then(Value::as_str)
            .context("missing replay outcome")?;
        if location.is_null() && outcome == "cannot_run" {
            continue;
        }
        let key = ReplayKey {
            file: value
                .get("file")
                .and_then(Value::as_str)
                .context("missing replay file")?
                .to_owned(),
            line: location
                .as_u64()
                .filter(|line| *line != 0)
                .context("invalid replay line")?,
            tool: value
                .get("tool")
                .and_then(Value::as_str)
                .context("missing replay tool")?
                .to_owned(),
        };
        let got = match value.get("got").context("missing replay decision")? {
            Value::Null => None,
            value => Some(
                value
                    .as_str()
                    .context("invalid replay decision")?
                    .to_owned(),
            ),
        };
        let evidence = ReplayEvidence {
            key: key.clone(),
            got,
            outcome: outcome.to_owned(),
            record_sha256: sha256_hex(raw.as_bytes()),
        };
        ensure!(
            indexed.insert(key.clone(), evidence).is_none(),
            "duplicate OpenAPPA replay key {key:?}"
        );
    }
    Ok(indexed)
}

pub fn correlate(
    contract: &Contract,
    observations: &Observations,
    bindings: &Bindings,
    openshell: Option<&str>,
    appa: Option<&str>,
    appa_replay: Option<&str>,
) -> Result<IncidentReport> {
    ensure!(
        bindings.schema == BINDINGS_SCHEMA,
        "invalid trace bindings schema"
    );
    ensure!(
        bindings.run_id == observations.run_id,
        "trace bindings belong to a different run"
    );
    let effects = evaluate(contract, observations)?;
    let openshell = openshell_index(openshell.unwrap_or_default())?;
    let appa = appa_index(appa.unwrap_or_default())?;
    let replay = replay_index(appa_replay.unwrap_or_default())?;

    let mut by_call = BTreeMap::new();
    let mut open_ids = BTreeSet::new();
    let mut appa_ids = BTreeSet::new();
    let mut replay_ids = BTreeSet::new();
    for binding in &bindings.calls {
        ensure!(
            by_call.insert(&binding.call_id, binding).is_none(),
            "duplicate binding for call {}",
            binding.call_id
        );
        for id in &binding.openshell_request_ids {
            ensure!(
                !id.is_empty() && open_ids.insert(id),
                "empty or reused OpenShell request ID {id}"
            );
        }
        if let Some(id) = &binding.appa_decision_id {
            ensure!(
                !id.is_empty() && appa_ids.insert(id),
                "empty or reused OpenAPPA ID {id}"
            );
        }
        if let Some(key) = &binding.appa_replay {
            ensure!(
                key.line != 0
                    && !key.file.is_empty()
                    && !key.tool.is_empty()
                    && replay_ids.insert(key),
                "invalid or reused OpenAPPA replay key {key:?}"
            );
        }
    }

    let mut rows = Vec::new();
    let mut observed_calls = BTreeSet::new();
    for call in &observations.calls {
        ensure!(
            observed_calls.insert(&call.call_id),
            "duplicate observed call {}",
            call.call_id
        );
        let mut row = CallTrace {
            call_id: call.call_id.clone(),
            step: call.step.clone(),
            tool: call.tool.clone(),
            appa: None,
            appa_replay: None,
            openshell: Vec::new(),
            missing_links: Vec::new(),
        };
        if let Some(binding) = by_call.remove(&call.call_id) {
            if let Some(id) = &binding.appa_decision_id {
                match appa.get(id) {
                    Some((record, hash))
                        if record.tool == call.tool
                            && record.call_id == call.call_id
                            && record.run_id == observations.run_id =>
                    {
                        row.appa = Some(AppaEvidence {
                            decision_id: record.decision_id.clone(),
                            decision: record.decision.clone(),
                            policy_sha256: record.policy_sha256.clone(),
                            record_sha256: hash.clone(),
                        });
                    }
                    Some(_) => anyhow::bail!("OpenAPPA record {id} belongs to a different call"),
                    None => row.missing_links.push(MissingLink {
                        source: "appa",
                        id: id.clone(),
                    }),
                }
            }
            if let Some(key) = &binding.appa_replay {
                let replay_tool = key
                    .tool
                    .strip_prefix("mcp/")
                    .and_then(|name| name.rsplit_once('/'))
                    .filter(|(server, _)| !server.is_empty())
                    .map_or(key.tool.as_str(), |(_, tool)| tool);
                ensure!(
                    replay_tool == call.tool,
                    "replay refers to a different tool"
                );
                match replay.get(key) {
                    Some(record) => row.appa_replay = Some(record.clone()),
                    None => row.missing_links.push(MissingLink {
                        source: "appa_replay",
                        id: format!("{}:{}:{}", key.file, key.line, key.tool),
                    }),
                }
            }
            for id in &binding.openshell_request_ids {
                match openshell.get(id) {
                    Some(records) => row.openshell.extend_from_slice(records),
                    None => row.missing_links.push(MissingLink {
                        source: "openshell",
                        id: id.clone(),
                    }),
                }
            }
        }
        rows.push(row);
    }
    ensure!(
        by_call.is_empty(),
        "trace binds a call missing from observations"
    );
    Ok(IncidentReport {
        schema: "openwitness.incident/v1",
        run_id: observations.run_id.clone(),
        calls: rows,
        effects,
    })
}
