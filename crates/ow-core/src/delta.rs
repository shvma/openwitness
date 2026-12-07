//! Поле `delta`: разница эффектов с базовой версией (`DESIGN.md` §4.2).
//! Доказательство для человека; на вердикт не влияет.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::bind::BoundEffect;
use crate::model::{EffectClass, Endpoint, ToolCall};
use crate::verify::Verification;

/// Форма эффекта без времени, pid и cookie: что сделано и куда.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Signature {
    pub class: EffectClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

impl Signature {
    pub fn of(e: &BoundEffect) -> Self {
        Signature {
            class: e.effect.class,
            dst: e.resolved_dst.clone(),
            filename: e.effect.filename.clone(),
        }
    }
}

pub fn tool_signatures(
    calls: &[ToolCall],
    per_call: &[Vec<BoundEffect>],
) -> BTreeMap<String, BTreeSet<Signature>> {
    let mut m: BTreeMap<String, BTreeSet<Signature>> = BTreeMap::new();
    for (c, effs) in calls.iter().zip(per_call) {
        m.entry(c.tool.clone())
            .or_default()
            .extend(effs.iter().map(Signature::of));
    }
    m
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ToolDelta {
    pub added: Vec<Signature>,
    pub removed: Vec<Signature>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Delta {
    pub baseline_interface_sha256: Option<String>,
    /// Ложь, если хеши разные или один не читается: тогда о дрейфе при одинаковом интерфейсе не заявляем.
    pub same_interface: bool,
    /// Только инструменты с изменениями. `None`, если интерфейсы разные.
    pub tools: Option<BTreeMap<String, ToolDelta>>,
    pub unbound_added: Vec<Signature>,
}

fn diff(now: &BTreeSet<Signature>, base: &BTreeSet<Signature>) -> ToolDelta {
    ToolDelta {
        added: now.difference(base).cloned().collect(),
        removed: base.difference(now).cloned().collect(),
    }
}

pub fn delta(now: &Verification, base: &Verification) -> Delta {
    let now_h = now.interface.as_ref().ok().map(|i| &i.sha256);
    let base_h = base.interface.as_ref().ok().map(|i| &i.sha256);
    let same_interface = now_h.is_some() && now_h == base_h;

    let tools = same_interface.then(|| {
        let a = tool_signatures(&now.calls, &now.binding.per_call);
        let b = tool_signatures(&base.calls, &base.binding.per_call);
        let empty = BTreeSet::new();
        let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        names
            .into_iter()
            .filter_map(|n| {
                let d = diff(a.get(n).unwrap_or(&empty), b.get(n).unwrap_or(&empty));
                (d != ToolDelta::default()).then(|| (n.clone(), d))
            })
            .collect()
    });

    let ub_now: BTreeSet<Signature> = now
        .binding
        .unbound_network
        .iter()
        .map(Signature::of)
        .collect();
    let ub_base: BTreeSet<Signature> = base
        .binding
        .unbound_network
        .iter()
        .map(Signature::of)
        .collect();

    Delta {
        baseline_interface_sha256: base_h.cloned(),
        same_interface,
        tools,
        unbound_added: ub_now.difference(&ub_base).cloned().collect(),
    }
}
