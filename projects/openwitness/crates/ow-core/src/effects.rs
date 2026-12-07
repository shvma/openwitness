//! Deterministic verification of declared effects against external observations.
//!
//! The caller establishes trust in the producer and its configured observers before
//! admitting an artifact. These types bind snapshots to a scenario and evaluate only
//! the stated checks. A matching observer ID alone does not authenticate a source.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::interface::parse_strict;

pub const CONTRACT_SCHEMA: &str = "openwitness.effect-contract/v1";
pub const OBSERVATIONS_SCHEMA: &str = "openwitness.effect-observations/v1";
pub const REPORT_SCHEMA: &str = "openwitness.effect-report/v1";
const MAX_REPORT_DETAILS_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub schema: String,
    pub steps: Vec<Step>,
    pub checks: Vec<Check>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub id: String,
    pub tool: String,
    pub arguments: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub observer: String,
    pub resource: String,
    pub pointer: String,
    pub op: Op,
    /// Selects the baseline for `unchanged`. `pre_start` is available only at run scope.
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub before_phase: Option<Phase>,
    /// Selects the comparison snapshot. `final` is available only at run scope.
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub after_phase: Option<Phase>,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected: Option<Value>,
}

impl Check {
    pub fn baseline_phase(&self) -> Phase {
        self.before_phase.unwrap_or(Phase::Before)
    }

    pub fn outcome_phase(&self) -> Phase {
        self.after_phase.unwrap_or(Phase::After)
    }
}

fn present_value<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Equal,
    NotEqual,
    Exists,
    Absent,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observations {
    pub schema: String,
    pub run_id: String,
    pub calls: Vec<Call>,
    pub snapshots: Vec<Snapshot>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub step: String,
    pub call_id: String,
    pub tool: String,
    pub arguments: Value,
    pub status: CallStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    pub observer: String,
    pub resource: String,
    pub phase: Phase,
    pub state: EvidenceState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    PreStart,
    Before,
    After,
    Final,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceState {
    Observed { value: Value },
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Consistent,
    Drift,
    Uncheckable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: String,
    pub run_id: String,
    pub verdict: Verdict,
    pub scenario_errors: Vec<String>,
    pub checks: Vec<CheckReport>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReport {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    pub observer: String,
    pub resource: String,
    pub pointer: String,
    pub op: Op,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub before_phase: Option<Phase>,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub after_phase: Option<Phase>,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub before: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub after: Option<Value>,
    pub verdict: Verdict,
    pub reason: CheckReason,
}

/// Evaluated checks without duplicating the selected observation values.
#[derive(Debug, PartialEq)]
pub struct EffectEvaluation<'a> {
    run_id: &'a str,
    pub verdict: Verdict,
    pub checks: Vec<CheckEvaluation<'a>>,
    scenario_errors: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub struct CheckEvaluation<'a> {
    pub id: &'a str,
    pub verdict: Verdict,
    pub reason: CheckReason,
    call_id: Option<&'a str>,
    before: Option<&'a Value>,
    after: Option<&'a Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckReason {
    ConditionMet,
    ConditionViolated,
    ScenarioMismatch,
    CallFailed,
    SnapshotMissing,
    SnapshotUnavailable,
    SnapshotAmbiguous,
    StateShapeMismatch,
}

impl Contract {
    pub fn parse(text: &str) -> Result<Self> {
        let contract: Self = serde_json::from_value(parse_exact_json(text)?)?;
        contract.validate()?;
        Ok(contract)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == CONTRACT_SCHEMA,
            "unsupported effect contract schema"
        );
        ensure!(
            !self.steps.is_empty(),
            "effect contract requires at least one step"
        );
        ensure!(
            !self.checks.is_empty(),
            "effect contract requires at least one check"
        );

        let mut steps = HashSet::new();
        for step in &self.steps {
            validate_label(&step.id, "step ID")?;
            validate_label(&step.tool, "tool name")?;
            ensure!(
                steps.insert(step.id.as_str()),
                "duplicate step ID {:?}",
                step.id
            );
            ensure!(
                step.arguments.is_object(),
                "arguments for step {:?} must be an object",
                step.id
            );
        }

        let mut checks = HashSet::new();
        for check in &self.checks {
            validate_label(&check.id, "check ID")?;
            validate_label(&check.observer, "observer ID")?;
            validate_label(&check.resource, "resource ID")?;
            ensure!(
                checks.insert(check.id.as_str()),
                "duplicate check ID {:?}",
                check.id
            );
            if let Some(step) = &check.step {
                ensure!(
                    steps.contains(step.as_str()),
                    "unknown step {:?} in check {:?}",
                    step,
                    check.id
                );
            }
            ensure!(
                check.before_phase.is_none() || check.op == Op::Unchanged,
                "check {:?}: before_phase is only valid for unchanged",
                check.id
            );
            ensure!(
                matches!(check.baseline_phase(), Phase::Before | Phase::PreStart),
                "check {:?}: before_phase must be before or pre_start",
                check.id
            );
            ensure!(
                check.baseline_phase() != Phase::PreStart || check.step.is_none(),
                "check {:?}: pre_start observations require run scope",
                check.id
            );
            ensure!(
                matches!(check.outcome_phase(), Phase::After | Phase::Final),
                "check {:?}: after_phase must be after or final",
                check.id
            );
            ensure!(
                check.outcome_phase() != Phase::Final || check.step.is_none(),
                "check {:?}: final observations require run scope",
                check.id
            );
            validate_pointer(&check.pointer)?;
            ensure!(
                matches!(check.op, Op::Equal | Op::NotEqual) == check.expected.is_some(),
                "check {:?}: only equal and not_equal require expected",
                check.id
            );
        }
        Ok(())
    }
}

impl Observations {
    pub fn parse(text: &str) -> Result<Self> {
        let observations: Self = serde_json::from_value(parse_exact_json(text)?)?;
        observations.validate()?;
        Ok(observations)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == OBSERVATIONS_SCHEMA,
            "unsupported effect observations schema"
        );
        validate_label(&self.run_id, "run ID")?;

        let mut call_ids = HashSet::new();
        for call in &self.calls {
            validate_label(&call.step, "step ID")?;
            validate_label(&call.call_id, "call ID")?;
            validate_label(&call.tool, "tool name")?;
            ensure!(
                call_ids.insert(call.call_id.as_str()),
                "duplicate call ID {:?}",
                call.call_id
            );
            ensure!(
                call.arguments.is_object(),
                "arguments for call {:?} must be an object",
                call.call_id
            );
        }
        for snapshot in &self.snapshots {
            validate_label(&snapshot.observer, "observer ID")?;
            validate_label(&snapshot.resource, "resource ID")?;
            ensure!(
                snapshot.phase != Phase::Final || snapshot.call_id.is_none(),
                "final snapshot for {:?} requires run scope",
                snapshot.resource
            );
            ensure!(
                snapshot.phase != Phase::PreStart || snapshot.call_id.is_none(),
                "pre_start snapshot for {:?} requires run scope",
                snapshot.resource
            );
            if let Some(call_id) = &snapshot.call_id {
                ensure!(
                    call_ids.contains(call_id.as_str()),
                    "snapshot references unknown call ID {:?}",
                    call_id
                );
            }
        }
        Ok(())
    }
}

/// Parse JSON without duplicate keys or silent rounding of numeric values.
/// Capture producers should use this before copying arguments or observed state
/// into a structured observation.
pub fn parse_exact_json(text: &str) -> Result<Value> {
    let value = parse_strict(text).map_err(|e| anyhow!(e))?;
    // A number that silently rounds during parsing could make different tool
    // arguments or observed states compare equal. Check the original tokens
    // before deserializing the validated JSON into contract types.
    let mut bytes = text.bytes().enumerate().peekable();
    while let Some((start, byte)) = bytes.next() {
        match byte {
            b'"' => {
                while let Some((_, byte)) = bytes.next() {
                    match byte {
                        b'"' => break,
                        b'\\' => {
                            bytes.next();
                        }
                        _ => {}
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                while bytes
                    .next_if(|(_, byte)| {
                        matches!(byte, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                    })
                    .is_some()
                {}
                let end = bytes.peek().map_or(text.len(), |(index, _)| *index);
                let number = &text[start..end];
                if number.parse::<u64>().is_ok() || number.parse::<i64>().is_ok() {
                    continue;
                }
                let parsed: serde_json::Number = serde_json::from_str(number)?;
                let original = decimal_value(number);
                ensure!(
                    original.is_some() && original == decimal_value(&parsed.to_string()),
                    "JSON number at byte {start} loses precision"
                );
            }
            _ => {}
        }
    }
    Ok(value)
}

/// Compare decimal values independent of exponent notation and redundant zeros.
fn decimal_value(number: &str) -> Option<(bool, String, i64)> {
    let (negative, unsigned) = match number.strip_prefix('-') {
        Some(unsigned) => (true, unsigned),
        None => (false, number),
    };
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let without_trailing_zeros = digits.trim_end_matches('0');
    let significant = without_trailing_zeros.trim_start_matches('0');
    if significant.is_empty() {
        return Some((false, String::new(), 0));
    }
    let exponent = exponent
        .parse::<i64>()
        .ok()?
        .checked_sub(i64::try_from(fraction.len()).ok()?)?
        .checked_add(i64::try_from(digits.len() - without_trailing_zeros.len()).ok()?)?;
    Some((negative, significant.into(), exponent))
}

fn validate_label(label: &str, kind: &str) -> Result<()> {
    ensure!(
        !label.is_empty() && label.trim() == label && !label.chars().any(char::is_control),
        "invalid {kind} {label:?}"
    );
    Ok(())
}

fn validate_pointer(pointer: &str) -> Result<()> {
    ensure!(
        pointer.is_empty() || pointer.starts_with('/'),
        "invalid JSON pointer {pointer:?}"
    );
    let mut bytes = pointer.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'~' {
            ensure!(
                matches!(bytes.next(), Some(b'0' | b'1')),
                "invalid JSON pointer escape in {pointer:?}"
            );
        }
    }
    Ok(())
}

/// A missing key or out-of-range index is a known absence. An incompatible parent
/// type or invalid array index leaves the selected value uncheckable.
fn resolve<'a>(document: &'a Value, pointer: &str) -> Result<Option<&'a Value>, CheckReason> {
    let mut current = document;
    if let Some(tokens) = pointer.strip_prefix('/') {
        for token in tokens.split('/') {
            let key = token.replace("~1", "/").replace("~0", "~");
            let member = match current {
                Value::Object(object) => object.get(&key),
                Value::Array(array) => {
                    if key.is_empty()
                        || (key.starts_with('0') && key.len() > 1)
                        || !key.bytes().all(|byte| byte.is_ascii_digit())
                    {
                        return Err(CheckReason::StateShapeMismatch);
                    }
                    key.parse::<usize>().ok().and_then(|index| array.get(index))
                }
                _ => return Err(CheckReason::StateShapeMismatch),
            };
            let Some(member) = member else {
                return Ok(None);
            };
            current = member;
        }
    }
    Ok(Some(current))
}

type SnapshotKey<'a> = (Option<&'a str>, &'a str, &'a str, Phase);

struct SnapshotIndex<'a>(HashMap<SnapshotKey<'a>, Option<&'a EvidenceState>>);

impl<'a> SnapshotIndex<'a> {
    fn new(snapshots: &'a [Snapshot]) -> Self {
        let mut index = HashMap::new();
        for snapshot in snapshots {
            let key = (
                snapshot.call_id.as_deref(),
                snapshot.observer.as_str(),
                snapshot.resource.as_str(),
                snapshot.phase,
            );
            index
                .entry(key)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(&snapshot.state));
        }
        Self(index)
    }

    fn read(
        &self,
        check: &Check,
        call_id: Option<&str>,
        phase: Phase,
    ) -> Result<Option<&'a Value>, CheckReason> {
        let key = (
            call_id,
            check.observer.as_str(),
            check.resource.as_str(),
            phase,
        );
        match self.0.get(&key) {
            Some(Some(EvidenceState::Observed { value })) => resolve(value, &check.pointer),
            Some(Some(EvidenceState::Unavailable)) => Err(CheckReason::SnapshotUnavailable),
            Some(None) => Err(CheckReason::SnapshotAmbiguous),
            None => Err(CheckReason::SnapshotMissing),
        }
    }
}

fn validate_sequence(steps: &[Step], calls: &[Call]) -> Vec<String> {
    let mut errors = Vec::new();
    if steps.len() != calls.len() {
        errors.push(format!(
            "expected {} calls, observed {}",
            steps.len(),
            calls.len()
        ));
    }
    for (step, call) in steps.iter().zip(calls) {
        if step.id != call.step || step.tool != call.tool || step.arguments != call.arguments {
            errors.push(format!(
                "call {:?} does not match step {:?} (ID, tool or arguments)",
                call.call_id, step.id
            ));
        }
    }
    errors
}

fn evaluate_check<'a>(
    check: &'a Check,
    call: Option<&'a Call>,
    scope_error: Option<CheckReason>,
    snapshots: &SnapshotIndex<'a>,
) -> CheckEvaluation<'a> {
    let call_id = call.map(|call| call.call_id.as_str());
    let mut result = CheckEvaluation {
        id: &check.id,
        call_id,
        before: None,
        after: None,
        verdict: Verdict::Uncheckable,
        reason: CheckReason::ScenarioMismatch,
    };
    if scope_error == Some(CheckReason::ScenarioMismatch) {
        return result;
    }

    let after = match snapshots.read(check, call_id, check.outcome_phase()) {
        Ok(value) => value,
        Err(reason) => {
            result.reason = scope_error.unwrap_or(reason);
            return result;
        }
    };
    result.after = after;
    let condition_met = match check.op {
        Op::Equal => after.is_some() && after == check.expected.as_ref(),
        Op::NotEqual => after.is_some() && after != check.expected.as_ref(),
        Op::Exists => after.is_some(),
        Op::Absent => after.is_none(),
        Op::Unchanged => match snapshots.read(check, call_id, check.baseline_phase()) {
            Ok(before) => {
                result.before = before;
                before == after
            }
            Err(reason) => {
                result.reason = scope_error.unwrap_or(reason);
                return result;
            }
        },
    };
    // An execution error cannot establish compliance. Its independently observed
    // state can still establish a violation when the scenario matched.
    (result.verdict, result.reason) = match (condition_met, scope_error) {
        (false, _) => (Verdict::Drift, CheckReason::ConditionViolated),
        (true, Some(reason)) => (Verdict::Uncheckable, reason),
        (true, None) => (Verdict::Consistent, CheckReason::ConditionMet),
    };
    result
}

/// Evaluate the contract with borrowed snapshot selections. Use this when only
/// verdicts are needed or when comparing evaluations of the same contract.
pub fn evaluate_effects<'a>(
    contract: &'a Contract,
    observations: &'a Observations,
) -> Result<EffectEvaluation<'a>> {
    contract.validate()?;
    observations.validate()?;

    let mut scenario_errors = validate_sequence(&contract.steps, &observations.calls);
    let sequence_matches = scenario_errors.is_empty();
    let calls: HashMap<_, _> = observations
        .calls
        .iter()
        .map(|call| (call.step.as_str(), call))
        .collect();
    for call in &observations.calls {
        if call.status == CallStatus::Failed {
            scenario_errors.push(format!("call {:?} failed", call.call_id));
        }
    }
    let snapshots = SnapshotIndex::new(&observations.snapshots);
    let checks: Vec<_> = contract
        .checks
        .iter()
        .map(|check| {
            let call = if sequence_matches {
                check.step.as_deref().map(|step| calls[step])
            } else {
                None
            };
            let scope_error = if !sequence_matches {
                Some(CheckReason::ScenarioMismatch)
            } else if call.is_some_and(|call| call.status == CallStatus::Failed)
                || (call.is_none() && !scenario_errors.is_empty())
            {
                Some(CheckReason::CallFailed)
            } else {
                None
            };
            evaluate_check(check, call, scope_error, &snapshots)
        })
        .collect();

    let verdict = if checks.iter().any(|check| check.verdict == Verdict::Drift) {
        Verdict::Drift
    } else if !scenario_errors.is_empty()
        || checks
            .iter()
            .any(|check| check.verdict == Verdict::Uncheckable)
    {
        Verdict::Uncheckable
    } else {
        Verdict::Consistent
    };
    Ok(EffectEvaluation {
        run_id: &observations.run_id,
        verdict,
        scenario_errors,
        checks,
    })
}

/// Evaluate exactly the contract's scenario and named observations. Missing or
/// ambiguous evidence cannot pass a check. A demonstrated violation remains a
/// violation when another independently bound check is uncheckable.
pub fn evaluate(contract: &Contract, observations: &Observations) -> Result<Report> {
    let evaluation = evaluate_effects(contract, observations)?;
    let mut budget = ReportBudget(MAX_REPORT_DETAILS_BYTES);
    let checks = contract
        .checks
        .iter()
        .zip(evaluation.checks)
        .map(|(check, result)| {
            // Count the data before taking ownership. Several checks may select
            // the same snapshot, so the input bytes alone do not bound this report.
            serde_json::to_writer(
                &mut budget,
                &(
                    result.id,
                    &check.step,
                    result.call_id,
                    &check.observer,
                    &check.resource,
                    &check.pointer,
                    &check.expected,
                    result.before,
                    result.after,
                ),
            )
            .map_err(|error| anyhow!("effect report detail exceeds its byte budget: {error}"))?;
            Ok(CheckReport {
                id: result.id.to_owned(),
                step: check.step.clone(),
                call_id: result.call_id.map(str::to_owned),
                observer: check.observer.clone(),
                resource: check.resource.clone(),
                pointer: check.pointer.clone(),
                op: check.op,
                before_phase: check.before_phase,
                after_phase: check.after_phase,
                expected: check.expected.clone(),
                before: result.before.cloned(),
                after: result.after.cloned(),
                verdict: result.verdict,
                reason: result.reason,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Report {
        schema: REPORT_SCHEMA.to_owned(),
        run_id: evaluation.run_id.to_owned(),
        verdict: evaluation.verdict,
        scenario_errors: evaluation.scenario_errors,
        checks,
    })
}

struct ReportBudget(usize);

impl Write for ReportBudget {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repeated_checks_borrow_the_same_selected_values() -> Result<()> {
        let contract = Contract::parse(
            r#"{
                "schema": "openwitness.effect-contract/v1",
                "steps": [{"id": "inspect", "tool": "inspect", "arguments": {}}],
                "checks": [
                    {"id": "exists", "observer": "reader", "resource": "draft", "pointer": "/acl", "op": "exists"},
                    {"id": "unchanged", "observer": "reader", "resource": "draft", "pointer": "/acl", "op": "unchanged"}
                ]
            }"#,
        )?;
        let observations = Observations::parse(
            r#"{
                "schema": "openwitness.effect-observations/v1",
                "run_id": "measurement",
                "calls": [{"step": "inspect", "call_id": "1", "tool": "inspect", "arguments": {}, "status": "succeeded"}],
                "snapshots": [
                    {"observer": "reader", "resource": "draft", "phase": "before", "state": {"status": "observed", "value": {"acl": ["private"]}}},
                    {"observer": "reader", "resource": "draft", "phase": "after", "state": {"status": "observed", "value": {"acl": ["private"]}}}
                ]
            }"#,
        )?;
        let EvidenceState::Observed { value: after } = &observations.snapshots[1].state else {
            panic!("expected an observed state");
        };
        let evaluation = evaluate_effects(&contract, &observations)?;
        assert_eq!(evaluation.verdict, Verdict::Consistent);
        for check in &evaluation.checks {
            assert!(std::ptr::eq(check.after.unwrap(), &after["acl"]));
        }
        let report = evaluate(&contract, &observations)?;
        assert_eq!(report.verdict, evaluation.verdict);
        assert_eq!(report.checks[1].before, Some(json!(["private"])));
        assert_eq!(report.checks[1].after, Some(json!(["private"])));
        Ok(())
    }
}
