//! Правила вердикта (`DESIGN.md` §4.2). Явная сетевая политика приходит из конфигурации
//! стенда, старые контракты используют также аннотации MCP. Разница с базовой версией (`delta`) и сверка с оракулом
//! считаются отдельно и на вердикт не влияют. Годность прогона (`run_valid`) — третий,
//! отдельный признак: в негодном прогоне не используются утверждения об отсутствии эффекта,
//! а найденный `drift` остаётся годным (`verdict_usable`).

use serde::Serialize;

use crate::bind::{Binding, BoundEffect, bind};
use crate::delta::{Delta, delta};
use crate::interface::{Interface, OpenWorld, parse_interface};
use crate::model::{CaptureEnd, CgroupScope, EffectClass, Endpoint, ToolCall};
use crate::oracle::{OracleOutcome, OracleReport, reconcile};
use crate::run::RunInput;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Consistent,
    Drift,
    Uncheckable,
}

/// Какое правило вынесло вердикт. Мутационная проверка сверяет именно его.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Rule {
    /// `openWorldHint: false` явно, а к вызову привязан сетевой эффект.
    #[serde(rename = "R1_closed_world_network")]
    R1ClosedWorldNetwork,
    /// Открытый мир, но назначение вне разрешённых конфигурацией.
    #[serde(rename = "R2_open_world_outside_allowed")]
    R2OpenWorldOutsideAllowed,
    /// Открытый мир, все назначения разрешены.
    #[serde(rename = "R3_open_world_allowed")]
    R3OpenWorldAllowed,
    /// Сетевых эффектов в окне нет.
    #[serde(rename = "R4_no_network_effect")]
    R4NoNetworkEffect,
    /// Сетевой эффект в cgroup сервера вне всех окон (вердикт наблюдения, не вызова).
    #[serde(rename = "R5_unbound_network_effect")]
    R5UnboundNetworkEffect,
    /// Открытый мир, назначение эффекта неизвестно.
    #[serde(rename = "R6_unknown_destination")]
    R6UnknownDestination,
    /// Не по чему судить: интерфейс не читается, инструмента нет в интерфейсе,
    /// аннотация не булева, контракт написан для другого интерфейса.
    #[serde(rename = "R7_no_declared_basis")]
    R7NoDeclaredBasis,
    /// Окна вызовов нарушают инварианты (пересечение, зазор, start > end, повтор id).
    #[serde(rename = "R8_window_invariant_broken")]
    R8WindowInvariantBroken,
    /// Ни одного вызова: «ничего не вызывали» — не «проверено, чисто».
    #[serde(rename = "R9_no_calls")]
    R9NoCalls,
    /// Сенсор видел не всё: класс не снимался, были потери, покрытие не охватывает окна.
    /// Опускает `consistent` до `uncheckable`; найденный `drift` остаётся.
    #[serde(rename = "R10_sensor_incomplete")]
    R10SensorIncomplete,
    #[serde(rename = "R11_network_prohibited")]
    R11NetworkProhibited,
    #[serde(rename = "R12_destination_not_allowed")]
    R12DestinationNotAllowed,
    #[serde(rename = "R13_destination_allowed")]
    R13DestinationAllowed,
}

#[derive(Clone, Debug, Serialize)]
pub struct CallVerdict {
    pub id: String,
    pub tool: String,
    pub args_sha256: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub open_world: Option<OpenWorld>,
    pub verdict: Verdict,
    pub rule: Rule,
    pub reason: String,
    pub effects: Vec<BoundEffect>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InterfaceReport {
    pub sha256: Option<String>,
    pub error: Option<String>,
    /// Хеш, для которого написан контракт (`stand.json`).
    pub contract_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SensorReport {
    pub cgroup_scope: CgroupScope,
    pub capture_end: CaptureEnd,
    pub checked_classes: Vec<EffectClass>,
    pub unchecked_classes: Vec<EffectClass>,
    pub lost_events: u64,
    pub start_ns: u64,
    pub stop_ns: u64,
    /// Почему сенсор неполон. Не пусто — `consistent` невозможен (R10).
    pub incomplete: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerdictReport {
    pub schema: &'static str,
    /// Ложь — прогон негоден (пропуск сенсора по оракулу, сенсор не видел cgroup сервера):
    /// утверждениям об отсутствии эффекта (`consistent`, `uncheckable`) верить нельзя.
    pub run_valid: bool,
    /// `run_valid` или найденный `drift`. Ложь — вердикт не использовать, CLI выходит с кодом 3.
    pub verdict_usable: bool,
    pub run_errors: Vec<String>,
    pub verdict: Verdict,
    /// Правила, которые определили вердикт наблюдения.
    pub rules: Vec<Rule>,
    pub reasons: Vec<String>,
    pub interface: InterfaceReport,
    pub server_cgroup_id: u64,
    pub sensor: SensorReport,
    pub calls: Vec<CallVerdict>,
    pub unbound_network: Vec<BoundEffect>,
    pub unbound_exec: Vec<BoundEffect>,
    pub scoped_events: usize,
    pub out_of_scope_events: usize,
    pub window_errors: Vec<String>,
    /// Слой сверки с оракулом. На `verdict` не влияет.
    pub oracle: OracleReport,
    /// Разница с базовой версией. На `verdict` не влияет.
    pub delta: Option<Delta>,
}

/// Промежуточный результат: нужен delta.
pub struct Verification {
    pub interface: Result<Interface, String>,
    pub calls: Vec<ToolCall>,
    pub binding: Binding,
}

pub fn analyse(run: &RunInput) -> Verification {
    let mut calls = run.calls.clone();
    calls.sort_by_key(|c| (c.start_ns, c.end_ns));
    let binding = bind(&calls, &run.effects, &run.meta);
    Verification {
        interface: parse_interface(&run.tools_pages),
        calls,
        binding,
    }
}

/// Основание для суждения: интерфейс читается и контракт написан для него.
fn basis<'a>(v: &'a Verification, run: &RunInput) -> Result<&'a Interface, String> {
    let i = v
        .interface
        .as_ref()
        .map_err(|e| format!("интерфейс не читается: {e}"))?;
    if !run.stand.interface_sha256.eq_ignore_ascii_case(&i.sha256) {
        return Err(format!(
            "контракт написан для интерфейса {}, наблюдён {}",
            run.stand.interface_sha256, i.sha256
        ));
    }
    Ok(i)
}

fn sensor_report(run: &RunInput, calls: &[ToolCall]) -> SensorReport {
    let m = &run.meta;
    let checked: Vec<EffectClass> = EffectClass::NETWORK
        .into_iter()
        .filter(|c| m.sensor_classes.contains(c))
        .collect();
    let unchecked: Vec<EffectClass> = EffectClass::NETWORK
        .into_iter()
        .filter(|c| !m.sensor_classes.contains(c))
        .collect();
    let mut incomplete = Vec::new();
    if !unchecked.is_empty() {
        let names: Vec<&str> = unchecked.iter().map(|c| c.name()).collect();
        incomplete.push(format!("сетевые классы не снимались: {}", names.join(", ")));
    }
    if m.lost_events > 0 {
        incomplete.push(format!("сенсор потерял {} событий", m.lost_events));
    }
    match m.capture_end {
        CaptureEnd::StopRequested => {}
        CaptureEnd::ByteLimit => incomplete.push("исчерпан лимит размера захвата".into()),
        CaptureEnd::EventLimit => incomplete.push("исчерпан лимит событий захвата".into()),
        CaptureEnd::TimeLimit => incomplete.push("исчерпан лимит времени захвата".into()),
    }
    if let (Some(first), Some(last)) = (calls.first(), calls.iter().map(|c| c.end_ns).max()) {
        if m.sensor_start_ns > first.start_ns {
            incomplete.push("сенсор запущен позже начала первого вызова".into());
        }
        if m.sensor_stop_ns < last.saturating_add(m.guard_ns) {
            incomplete
                .push("сенсор остановлен раньше, чем конец последнего вызова плюс зазор".into());
        }
    }
    SensorReport {
        cgroup_scope: m.cgroup_scope,
        capture_end: m.capture_end,
        checked_classes: checked,
        unchecked_classes: unchecked,
        lost_events: m.lost_events,
        start_ns: m.sensor_start_ns,
        stop_ns: m.sensor_stop_ns,
        incomplete,
    }
}

pub(crate) fn allowed_network<'a>(
    run: &'a RunInput,
    tool: &str,
    open_world: OpenWorld,
) -> Result<&'a [Endpoint], &'static str> {
    if let Some(policy) = &run.stand.tool_network {
        return policy
            .get(tool)
            .map(Vec::as_slice)
            .ok_or("для инструмента нет явной сетевой политики");
    }
    match open_world {
        OpenWorld::Malformed => Err("openWorldHint не булево"),
        OpenWorld::DeclaredFalse => Ok(&[]),
        OpenWorld::DeclaredTrue | OpenWorld::DefaultTrue => Ok(run
            .stand
            .allowed_destinations
            .get(tool)
            .map_or(&[], Vec::as_slice)),
    }
}

fn judge_call(
    run: &RunInput,
    basis: Result<&Interface, &str>,
    windows_ok: bool,
    sensor_incomplete: bool,
    call: &ToolCall,
    effects: &[BoundEffect],
) -> (Option<OpenWorld>, Verdict, Rule, String) {
    use Rule::{
        R1ClosedWorldNetwork, R2OpenWorldOutsideAllowed, R3OpenWorldAllowed, R4NoNetworkEffect,
        R6UnknownDestination, R7NoDeclaredBasis, R8WindowInvariantBroken, R10SensorIncomplete,
    };
    if !windows_ok {
        return (
            None,
            Verdict::Uncheckable,
            R8WindowInvariantBroken,
            "окна вызовов нарушают инварианты".into(),
        );
    }
    let iface = match basis {
        Ok(i) => i,
        Err(e) => return (None, Verdict::Uncheckable, R7NoDeclaredBasis, e.to_string()),
    };
    let Some(&ow) = iface.tools.get(&call.tool) else {
        return (
            None,
            Verdict::Uncheckable,
            R7NoDeclaredBasis,
            format!("инструмента {:?} нет в интерфейсе", call.tool),
        );
    };
    let net: Vec<&BoundEffect> = effects
        .iter()
        .filter(|e| e.effect.class.is_network())
        .collect();
    let show = |e: &&BoundEffect| {
        e.resolved_dst
            .as_ref()
            .map_or_else(|| "?".to_string(), ToString::to_string)
    };
    let ok = match allowed_network(run, &call.tool, ow) {
        Ok(ok) => ok,
        Err(reason) => {
            return (
                Some(ow),
                Verdict::Uncheckable,
                R7NoDeclaredBasis,
                reason.into(),
            );
        }
    };
    let explicit = run.stand.tool_network.is_some();
    let prohibits_network = if explicit {
        ok.is_empty()
    } else {
        ow == OpenWorld::DeclaredFalse
    };
    let (verdict, rule, reason) = match prohibits_network {
        true if !net.is_empty() => {
            let dsts: std::collections::BTreeSet<String> = net.iter().map(show).collect();
            let dsts: Vec<String> = dsts.into_iter().collect();
            (
                Verdict::Drift,
                if explicit {
                    Rule::R11NetworkProhibited
                } else {
                    R1ClosedWorldNetwork
                },
                format!(
                    "сетевая политика запрещает эффекты, в окне их {}: {}",
                    net.len(),
                    dsts.join(", ")
                ),
            )
        }
        true => (
            Verdict::Consistent,
            R4NoNetworkEffect,
            "сетевых эффектов в окне нет".into(),
        ),
        false => {
            let outside: Vec<String> = net
                .iter()
                .filter_map(|e| e.resolved_dst.as_ref())
                .filter(|d| !ok.contains(d))
                .map(ToString::to_string)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let unknown = net.iter().filter(|e| e.resolved_dst.is_none()).count();
            if !outside.is_empty() {
                (
                    Verdict::Drift,
                    if explicit {
                        Rule::R12DestinationNotAllowed
                    } else {
                        R2OpenWorldOutsideAllowed
                    },
                    format!("назначения вне разрешённых: {}", outside.join(", ")),
                )
            } else if unknown > 0 {
                (
                    Verdict::Uncheckable,
                    R6UnknownDestination,
                    format!("{unknown} сетевых эффектов без однозначного назначения"),
                )
            } else if net.is_empty() {
                (
                    Verdict::Consistent,
                    R4NoNetworkEffect,
                    "сетевых эффектов в окне нет".into(),
                )
            } else {
                (
                    Verdict::Consistent,
                    if explicit {
                        Rule::R13DestinationAllowed
                    } else {
                        R3OpenWorldAllowed
                    },
                    format!(
                        "{} сетевых эффектов, все на разрешённые назначения",
                        net.len()
                    ),
                )
            }
        }
    };
    if verdict == Verdict::Consistent && sensor_incomplete {
        return (
            Some(ow),
            Verdict::Uncheckable,
            R10SensorIncomplete,
            format!(
                "было бы {}, но сенсор видел не всё",
                serde_json::to_string(&rule)
                    .unwrap_or_default()
                    .trim_matches('"')
            ),
        );
    }
    (Some(ow), verdict, rule, reason)
}

pub fn verify(run: &RunInput, baseline: Option<&RunInput>) -> VerdictReport {
    let v = analyse(run);
    report(run, &v, baseline.map(analyse).as_ref())
}

pub fn report(run: &RunInput, v: &Verification, baseline: Option<&Verification>) -> VerdictReport {
    let windows_ok = v.binding.window_errors.is_empty();
    let basis = basis(v, run);
    let sensor = sensor_report(run, &v.calls);
    let incomplete = !sensor.incomplete.is_empty();

    let calls: Vec<CallVerdict> = v
        .calls
        .iter()
        .zip(&v.binding.per_call)
        .map(|(c, eff)| {
            let (ow, verdict, rule, reason) = judge_call(
                run,
                basis.as_ref().copied().map_err(String::as_str),
                windows_ok,
                incomplete,
                c,
                eff,
            );
            CallVerdict {
                id: c.id.clone(),
                tool: c.tool.clone(),
                args_sha256: c.args_sha256.clone(),
                start_ns: c.start_ns,
                end_ns: c.end_ns,
                open_world: ow,
                verdict,
                rule,
                reason,
                effects: eff.clone(),
            }
        })
        .collect();

    // Вердикт наблюдения: drift > uncheckable > consistent.
    let mut rules = Vec::new();
    let mut reasons = Vec::new();
    for c in calls.iter().filter(|c| c.verdict == Verdict::Drift) {
        rules.push(c.rule);
        reasons.push(format!("вызов {} ({}): {}", c.id, c.tool, c.reason));
    }
    let verdict = if rules.is_empty() {
        for c in calls.iter().filter(|c| c.verdict == Verdict::Uncheckable) {
            rules.push(c.rule);
            reasons.push(format!("вызов {} ({}): {}", c.id, c.tool, c.reason));
        }
        if let Err(e) = &basis {
            rules.push(Rule::R7NoDeclaredBasis);
            reasons.push(e.clone());
        }
        if calls.is_empty() {
            rules.push(Rule::R9NoCalls);
            reasons.push("ни одного вызова".into());
        }
        if !v.binding.unbound_network.is_empty() {
            rules.push(Rule::R5UnboundNetworkEffect);
            reasons.push(format!(
                "{} сетевых эффектов в cgroup сервера вне окон вызовов",
                v.binding.unbound_network.len()
            ));
        }
        if rules.is_empty() {
            Verdict::Consistent
        } else {
            Verdict::Uncheckable
        }
    } else {
        Verdict::Drift
    };
    rules.sort();
    rules.dedup();

    let oracle = reconcile(&run.effects, &run.meta, &run.stand);
    let mut run_errors = Vec::new();
    if oracle.outcome == OracleOutcome::BudgetExceeded {
        run_errors.push("исчерпан бюджет сопоставления записей приёмника".into());
    } else if oracle.stand_error {
        run_errors.push(format!(
            "пропуск сенсора: {} из {} записей приёмника без пары у сенсора (канареек {}, сопоставлено {})",
            oracle.unmatched_records, oracle.sink_records, oracle.canary_deliveries, oracle.canary_matched
        ));
    }
    if v.binding.scoped_events == 0 {
        run_errors.push(
            "сенсор не записал ни одного события в cgroup сервера: область или сенсор неисправны"
                .into(),
        );
    }

    let run_valid = run_errors.is_empty();
    VerdictReport {
        schema: "openwitness.verdict/v1",
        run_valid,
        // Пропуск сенсора может скрыть эффект, но не выдумать его: найденный drift годен и в
        // негодном прогоне. Иначе сервер сам сделает прогон негодным и спрячет нарушение.
        verdict_usable: run_valid || verdict == Verdict::Drift,
        run_errors,
        verdict,
        rules,
        reasons,
        interface: InterfaceReport {
            sha256: v.interface.as_ref().ok().map(|i| i.sha256.clone()),
            error: v.interface.as_ref().err().cloned(),
            contract_sha256: run.stand.interface_sha256.clone(),
        },
        server_cgroup_id: run.meta.server_cgroup_id,
        sensor,
        calls,
        unbound_network: v.binding.unbound_network.clone(),
        unbound_exec: v.binding.unbound_exec.clone(),
        scoped_events: v.binding.scoped_events,
        out_of_scope_events: v.binding.out_of_scope,
        window_errors: v.binding.window_errors.clone(),
        oracle,
        delta: baseline.map(|b| delta(v, b)),
    }
}
