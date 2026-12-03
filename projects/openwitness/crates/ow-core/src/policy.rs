//! `witness-policy.json` (`DESIGN.md` §6): эффекты базовой версии ∩ контракт.
//!
//! Назначения берутся из явной сетевой политики инструмента. Старый формат использует
//! `openWorldHint` и `allowed_destinations`. В политику попадает только то, что базовая версия
//! действительно делала И что контракт разрешает. Эффект базовой версии вне контракта —
//! находка, в политику не попадает. nftables не знает, какой инструмент активен, поэтому
//! энфорсится объединение (`allow`); разбивка по инструментам — для отчёта и M1.
//!
//! Политика строится из того же отчёта, что и вердикт (`verify::report`): правила вердикта
//! и политики не могут разойтись. Из прогона, где сенсор видел не всё, или негодного прогона
//! политика не выводится: тишину слепого сенсора не отличить от тишины честного сервера.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::model::Endpoint;
use crate::run::RunInput;
use crate::verify::{Verdict, allowed_network, analyse, report};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    BaselineEffectOutsideContract,
    BaselineUnknownDestination,
    BaselineNoDeclaredBasis,
    BaselineUnboundNetworkEffect,
    BaselineVerdictNotConsistent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: FindingKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst: Option<Endpoint>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AllowRule {
    pub dst: Endpoint,
    pub tools: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Policy {
    pub schema: &'static str,
    pub interface_sha256: String,
    /// Энфорсмент на сервер целиком, не на инструмент (`DESIGN.md` §6, граница).
    pub enforcement_scope: &'static str,
    pub allow: Vec<AllowRule>,
    pub per_tool: BTreeMap<String, Vec<Endpoint>>,
    pub findings: Vec<Finding>,
}

pub fn derive_policy(baseline: &RunInput) -> Result<Policy, String> {
    let v = analyse(baseline);
    let r = report(baseline, &v, None);
    let iface_sha = r.interface.sha256.clone().ok_or_else(|| {
        format!(
            "интерфейс базовой версии не читается: {}",
            r.interface.error.clone().unwrap_or_default()
        )
    })?;
    let refuse = |why: String| Err(format!("политика из этого прогона не выводится: {why}"));
    if !r.run_valid {
        return refuse(r.run_errors.join("; "));
    }
    if !r.window_errors.is_empty() {
        return refuse(format!("окна нарушают инварианты: {:?}", r.window_errors));
    }
    if !r.sensor.incomplete.is_empty() {
        return refuse(format!("сенсор видел не всё: {:?}", r.sensor.incomplete));
    }
    if r.calls.is_empty() {
        return refuse("ни одного вызова".into());
    }
    if r.interface.contract_sha256 != iface_sha {
        return refuse(format!(
            "контракт написан для интерфейса {}, базовая версия — {iface_sha}",
            r.interface.contract_sha256
        ));
    }

    let mut findings = Vec::new();
    let mut per_tool: BTreeMap<String, BTreeSet<Endpoint>> = BTreeMap::new();
    for c in &r.calls {
        let entry = per_tool.entry(c.tool.clone()).or_default();
        let net = c.effects.iter().filter(|e| e.effect.class.is_network());
        let contract: &[Endpoint] = match c
            .open_world
            .and_then(|ow| allowed_network(baseline, &c.tool, ow).ok())
        {
            Some(destinations) => destinations,
            None => {
                if baseline.stand.tool_network.is_some() {
                    return refuse(format!(
                        "для вызова {} нет проверяемой сетевой политики",
                        c.id
                    ));
                }
                findings.push(Finding {
                    kind: FindingKind::BaselineNoDeclaredBasis,
                    tool: Some(c.tool.clone()),
                    dst: None,
                    detail: format!("вызов {}: {}", c.id, c.reason),
                });
                continue;
            }
        };
        for e in net {
            match &e.resolved_dst {
                Some(d) if contract.contains(d) => {
                    entry.insert(d.clone());
                }
                Some(d) => findings.push(Finding {
                    kind: FindingKind::BaselineEffectOutsideContract,
                    tool: Some(c.tool.clone()),
                    dst: Some(d.clone()),
                    detail: format!(
                        "вызов {}: {} на {d} вне контракта",
                        c.id,
                        e.effect.class.name()
                    ),
                }),
                None => findings.push(Finding {
                    kind: FindingKind::BaselineUnknownDestination,
                    tool: Some(c.tool.clone()),
                    dst: None,
                    detail: format!("вызов {}: сетевой эффект без однозначного назначения", c.id),
                }),
            }
        }
    }
    for e in &r.unbound_network {
        findings.push(Finding {
            kind: FindingKind::BaselineUnboundNetworkEffect,
            tool: None,
            dst: e.resolved_dst.clone(),
            detail: format!("сетевой эффект в {} нс вне окон вызовов", e.effect.ts_ns),
        });
    }
    if r.verdict != Verdict::Consistent {
        findings.push(Finding {
            kind: FindingKind::BaselineVerdictNotConsistent,
            tool: None,
            dst: None,
            detail: format!(
                "вердикт базовой версии {}, правила {}",
                serde_json::to_string(&r.verdict).unwrap_or_default(),
                serde_json::to_string(&r.rules).unwrap_or_default()
            ),
        });
    }

    let mut union: BTreeMap<Endpoint, BTreeSet<String>> = BTreeMap::new();
    for (tool, dsts) in &per_tool {
        for d in dsts {
            union.entry(d.clone()).or_default().insert(tool.clone());
        }
    }
    Ok(Policy {
        schema: "openwitness.policy/v1",
        interface_sha256: iface_sha,
        enforcement_scope: "server",
        allow: union
            .into_iter()
            .map(|(dst, tools)| AllowRule {
                dst,
                tools: tools.into_iter().collect(),
            })
            .collect(),
        per_tool: per_tool
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        findings,
    })
}
