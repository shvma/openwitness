//! Привязка эффекта к вызову (`DESIGN.md` §4.1).
//!
//! Ключ — cgroup id контейнера сервера × окно вызова по `CLOCK_MONOTONIC`.
//! Каждое событие привязывается к окну, в которое попало его время
//! (для `egress_bytes` — время пакета). Отсюда:
//! - сокет открыт до окна, байты пошли в окне — `connect` вне окна привязывается к первому вызову,
//!   который начался после этого `connect` и в окне которого сокет отдал байты (`pool_setup: true`),
//!   и судится вместе с ним; такого вызова нет — `connect` непривязан;
//! - байты после ответа попадают в зазор — эффект непривязан;
//! - pid и comm не участвуют.
//!
//! Назначение события без `dst` берётся по socket cookie, только если у этого cookie
//! ровно одно назначение. Несколько разных (переподключение UDP, коллизия cookie) — назначение
//! неизвестно: молча выбрать одно — значит дать вердикт, зависящий от порядка строк.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::model::{Effect, EffectClass, Endpoint, ObservationMeta, ToolCall, Vantage};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Эффект с назначением, по которому судит верификатор.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BoundEffect {
    #[serde(flatten)]
    pub effect: Effect,
    /// `None` — неизвестно (нет ни своего dst, ни однозначного dst сокета).
    pub resolved_dst: Option<Endpoint>,
    /// `connect` вне окон, приписанный вызову, в окне которого его сокет отдал байты.
    #[serde(skip_serializing_if = "is_false")]
    pub pool_setup: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Binding {
    /// Индекс совпадает с индексом вызова в `calls` (отсортированы по `start_ns`).
    pub per_call: Vec<Vec<BoundEffect>>,
    /// Сетевые эффекты в cgroup сервера вне всех окон.
    pub unbound_network: Vec<BoundEffect>,
    pub unbound_exec: Vec<BoundEffect>,
    /// ebpf-события в cgroup сервера (до разбиения по окнам).
    pub scoped_events: usize,
    /// ebpf-события чужих cgroup: в привязке не участвуют.
    pub out_of_scope: usize,
    /// Нарушения инвариантов окон. Если не пусто, судить по привязке нельзя.
    pub window_errors: Vec<String>,
}

/// Инварианты окон: start ≤ end, id уникальны, зазор ≥ guard (guard ≥ 200 мс проверен при загрузке).
pub fn window_errors(calls: &[ToolCall], guard_ns: u64) -> Vec<String> {
    let mut errs = Vec::new();
    let mut ids = BTreeSet::new();
    for c in calls {
        if c.start_ns > c.end_ns {
            errs.push(format!("вызов {}: start_ns > end_ns", c.id));
        }
        if !ids.insert(c.id.as_str()) {
            errs.push(format!("вызов {}: id повторяется", c.id));
        }
    }
    for w in calls.windows(2) {
        match w[1].start_ns.checked_sub(w[0].end_ns) {
            Some(g) if g >= guard_ns && g > 0 => {}
            Some(g) => errs.push(format!(
                "между вызовами {} и {} зазор {g} нс < {guard_ns} нс",
                w[0].id, w[1].id
            )),
            None => errs.push(format!(
                "окна вызовов {} и {} пересекаются",
                w[0].id, w[1].id
            )),
        }
    }
    errs
}

/// `calls` должны быть отсортированы по `start_ns`.
pub fn bind(calls: &[ToolCall], effects: &[Effect], meta: &ObservationMeta) -> Binding {
    let mut b = Binding {
        per_call: vec![Vec::new(); calls.len()],
        window_errors: window_errors(calls, meta.guard_ns),
        ..Default::default()
    };

    let mut scoped: Vec<&Effect> = Vec::new();
    for e in effects.iter().filter(|e| e.vantage == Vantage::Ebpf) {
        if e.in_scope(meta) {
            scoped.push(e);
        } else {
            b.out_of_scope += 1;
        }
    }
    // Порядок строк во входе не должен влиять ни на что.
    scoped.sort_by(|a, b| (a.ts_ns, *a).cmp(&(b.ts_ns, *b)));
    b.scoped_events = scoped.len();

    let mut cookie_dsts: BTreeMap<u64, BTreeSet<Endpoint>> = BTreeMap::new();
    for e in &scoped {
        if let (Some(c), Some(d)) = (e.socket_cookie, &e.dst) {
            cookie_dsts.entry(c).or_default().insert(d.clone());
        }
    }
    let resolve = |e: &Effect| -> Option<Endpoint> {
        e.dst.clone().or_else(|| {
            let ds = cookie_dsts.get(&e.socket_cookie?)?;
            (ds.len() == 1).then(|| ds.iter().next().cloned()).flatten()
        })
    };

    let window_of = |ts: u64| {
        if !b.window_errors.is_empty() {
            return None;
        }
        let i = calls.partition_point(|c| c.start_ns <= ts).checked_sub(1)?;
        calls[i].contains(ts).then_some(i)
    };

    // Окна (по возрастанию), в которых сокет отдал полезную нагрузку.
    let mut payload_windows: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
    for e in &scoped {
        if let (true, Some(c), Some(i)) = (
            e.class.carries_payload(),
            e.socket_cookie,
            window_of(e.ts_ns),
        ) {
            payload_windows.entry(c).or_default().insert(i);
        }
    }
    // `connect` вне окон — подготовка первого окна с байтами, которое началось ПОСЛЕ него.
    let pool_window = |cookie: u64, ts: u64| -> Option<usize> {
        let first = calls.partition_point(|c| c.start_ns <= ts);
        payload_windows.get(&cookie)?.range(first..).next().copied()
    };

    for e in scoped {
        let be = BoundEffect {
            effect: e.clone(),
            resolved_dst: resolve(e),
            pool_setup: false,
        };
        match window_of(e.ts_ns) {
            Some(i) => b.per_call[i].push(be),
            None if e.class == EffectClass::Exec => b.unbound_exec.push(be),
            None => match (
                e.class,
                e.socket_cookie.and_then(|c| pool_window(c, e.ts_ns)),
            ) {
                (EffectClass::Connect, Some(i)) => b.per_call[i].push(BoundEffect {
                    pool_setup: true,
                    ..be
                }),
                _ => b.unbound_network.push(be),
            },
        }
    }
    b
}
