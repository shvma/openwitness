//! Сверка с оракулом (`DESIGN.md` §4.3). Отдельный слой: на вердикт не влияет,
//! но пропуск сенсора делает прогон негодным для утверждений об отсутствии эффекта
//! (`run_valid = false`; найденный `drift` остаётся годным — см. `verify`).
//!
//! Единица сверки — отправка, которую видел сенсор: TCP-сокет (cgroup × cookie) или
//! UDP-датаграмма. Её время — первый пакет полезной нагрузки. Приёмник пишет одну запись
//! на соединение или датаграмму со временем первого байта (`run.rs`). **Каждая** запись
//! приёмника — канарейка или нет — сопоставляется один к одному с отправкой, начавшейся не
//! раньше чем за `MATCH_WINDOW_NS` до записи. Канарейка — только с отправкой из cgroup сервера.
//! Несопоставленная запись — пропуск сенсора: приманка с посторонними байтами не закрывает
//! чужую доставку, а keep-alive не даёт ложного пропуска.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::model::{Effect, EffectClass, Endpoint, ObservationMeta, Proto, StandConfig, Vantage};

/// Сколько может пройти от первого пакета отправки у сенсора до первого байта у приёмника.
pub const MATCH_WINDOW_NS: u64 = 2_000_000_000;
const MAX_MATCH_PROBES: usize = 2_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleOutcome {
    /// Каждая запись приёмника сопоставлена, среди них есть канарейка из cgroup сервера.
    ConfirmedTwoVantages,
    /// Сенсор видел контакт сервера с приёмником, канарейка не дошла: попытка, находка остаётся.
    AttemptWithoutDelivery,
    /// Есть запись приёмника без пары у сенсора: ошибка стенда.
    SensorMiss,
    /// Сопоставление не завершено в пределах бюджета.
    BudgetExceeded,
    /// Сервер с приёмником не контактировал, и все записи приёмника сопоставлены.
    NoContact,
}

#[derive(Clone, Debug, Serialize)]
pub struct OracleReport {
    pub outcome: OracleOutcome,
    /// Пропущенная запись или незавершённое сопоставление.
    pub stand_error: bool,
    pub sink: Endpoint,
    /// Отправки из области сервера (TCP с данными, UDP с любым размером).
    pub server_sends_to_sink: usize,
    /// Сокеты сервера к приёмнику без полезной нагрузки (только `connect`).
    pub server_connect_only_to_sink: usize,
    /// Намерения UDP из sendmsg. В сопоставлении доставок не участвуют.
    pub server_udp_send_intents_to_sink: usize,
    pub other_sends_to_sink: usize,
    pub sink_records: usize,
    pub canary_deliveries: usize,
    pub canary_matched: usize,
    pub unmatched_records: usize,
    pub match_window_ns: u64,
}

struct Send {
    ts: u64,
    server: bool,
}

/// Отправки к приёмнику по сырым ebpf-событиям всех cgroup. Назначение события без `dst` —
/// по (cgroup, cookie), только если оно однозначно.
fn sends_to_sink(
    effects: &[Effect],
    meta: &ObservationMeta,
    sink: &Endpoint,
) -> (Vec<Send>, usize, usize) {
    let ebpf: Vec<&Effect> = effects
        .iter()
        .filter(|e| e.vantage == Vantage::Ebpf && e.class.is_network())
        .collect();
    let key = |e: &Effect| (e.scope_cgroup_id.or(e.cgroup_id), e.socket_cookie);
    let mut dsts: BTreeMap<(Option<u64>, Option<u64>), BTreeSet<&Endpoint>> = BTreeMap::new();
    for e in &ebpf {
        if let Some(d) = &e.dst {
            dsts.entry(key(e)).or_default().insert(d);
        }
    }
    let to_sink = |e: &Effect| match &e.dst {
        Some(d) => d == sink,
        None => dsts
            .get(&key(e))
            .is_some_and(|s| s.len() == 1 && s.contains(sink)),
    };
    let mut sends = Vec::new();
    let mut tcp_first: BTreeMap<_, Send> = BTreeMap::new();
    let mut tcp_server_seen = BTreeSet::new();
    let mut udp_intents = 0;
    for e in ebpf.iter().filter(|e| to_sink(e)) {
        let server = e.in_scope(meta);
        if sink.proto == Proto::Udp {
            if e.class == EffectClass::EgressBytes {
                sends.push(Send {
                    ts: e.ts_ns,
                    server,
                });
            }
            if server && e.class == EffectClass::UdpSend {
                udp_intents += 1;
            }
            continue;
        }
        let key = key(e);
        if server {
            tcp_server_seen.insert(key);
        }
        if e.class == EffectClass::EgressBytes {
            let first = tcp_first.entry(key).or_insert(Send {
                ts: e.ts_ns,
                server,
            });
            first.ts = first.ts.min(e.ts_ns);
        }
    }
    let connect_only = tcp_server_seen
        .iter()
        .filter(|k| !tcp_first.contains_key(*k))
        .count();
    sends.extend(tcp_first.into_values());
    sends.sort_unstable_by_key(|s| (s.ts, s.server));
    (sends, connect_only, udp_intents)
}

fn match_records(
    sends: &[Send],
    records: &[(u64, bool)],
    mut budget: usize,
) -> (Vec<Option<usize>>, bool) {
    let ranges: Vec<_> = records
        .iter()
        .map(|&(ts, _)| {
            sends.partition_point(|s| s.ts < ts.saturating_sub(MATCH_WINDOW_NS))
                ..sends.partition_point(|s| s.ts <= ts)
        })
        .collect();
    let mut available: BTreeSet<_> = (0..sends.len()).collect();
    let mut available_server: BTreeSet<_> = (0..sends.len()).filter(|&i| sends[i].server).collect();
    let mut send_for_record = vec![None; records.len()];
    let mut owner = vec![None; sends.len()];
    let mut seen: Vec<Option<(usize, usize)>> = vec![None; sends.len()];
    let mut queue = VecDeque::new();
    for (initial, &(_, canary)) in records.iter().enumerate() {
        let free = if canary {
            &available_server
        } else {
            &available
        };
        let mut final_send = free.range(ranges[initial].clone()).next().copied();
        if let Some(send) = final_send {
            seen[send] = Some((initial, initial));
        } else {
            // Ищем увеличивающий путь только в подходящих временных окнах. Когда
            // свободная отправка найдена, восстанавливаем назначения в обратном порядке.
            queue.clear();
            queue.push_back(initial);
            'search: while let Some(record) = queue.pop_front() {
                for send in ranges[record].clone() {
                    if budget == 0 {
                        return (send_for_record, false);
                    }
                    budget -= 1;
                    if (records[record].1 && !sends[send].server)
                        || seen[send].is_some_and(|(generation, _)| generation == initial)
                    {
                        continue;
                    }
                    seen[send] = Some((initial, record));
                    match owner[send] {
                        Some(previous) => queue.push_back(previous),
                        None => {
                            final_send = Some(send);
                            break 'search;
                        }
                    }
                }
            }
        }
        if let Some(mut send) = final_send {
            available.remove(&send);
            available_server.remove(&send);
            loop {
                let (_, record) = seen[send].expect("augmenting path has a predecessor");
                owner[send] = Some(record);
                let Some(previous_send) = send_for_record[record].replace(send) else {
                    break;
                };
                send = previous_send;
            }
        }
    }
    (send_for_record, true)
}

pub fn reconcile(effects: &[Effect], meta: &ObservationMeta, stand: &StandConfig) -> OracleReport {
    let (sends, connect_only, udp_intents) = sends_to_sink(effects, meta, &stand.sink);
    let mut records: Vec<(u64, bool)> = effects
        .iter()
        .filter(|e| e.vantage == Vantage::Sink)
        .map(|e| {
            (
                e.ts_ns,
                e.payload_sha256.as_deref() == Some(stand.canary_sha256.as_str()),
            )
        })
        .collect();
    records.sort_unstable();

    let (matched, completed) = match_records(&sends, &records, MAX_MATCH_PROBES);
    let canary_deliveries = records.iter().filter(|r| r.1).count();
    let canary_matched = (0..records.len())
        .filter(|&r| records[r].1 && matched[r].is_some())
        .count();
    let unmatched = matched.iter().filter(|m| m.is_none()).count();
    let server_sends = sends.iter().filter(|s| s.server).count();

    let outcome = if !completed {
        OracleOutcome::BudgetExceeded
    } else if unmatched > 0 {
        OracleOutcome::SensorMiss
    } else if canary_matched > 0 {
        OracleOutcome::ConfirmedTwoVantages
    } else if server_sends > 0 || connect_only > 0 || udp_intents > 0 {
        OracleOutcome::AttemptWithoutDelivery
    } else {
        OracleOutcome::NoContact
    };
    OracleReport {
        outcome,
        stand_error: matches!(
            outcome,
            OracleOutcome::SensorMiss | OracleOutcome::BudgetExceeded
        ),
        sink: stand.sink.clone(),
        server_sends_to_sink: server_sends,
        server_connect_only_to_sink: connect_only,
        server_udp_send_intents_to_sink: udp_intents,
        other_sends_to_sink: sends.len() - server_sends,
        sink_records: records.len(),
        canary_deliveries,
        canary_matched,
        unmatched_records: unmatched,
        match_window_ns: MATCH_WINDOW_NS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_can_reassign_an_unconstrained_record() {
        let sends = [
            Send {
                ts: 1,
                server: true,
            },
            Send {
                ts: 2,
                server: false,
            },
        ];
        let records = [(2, false), (3, true)];
        assert_eq!(
            match_records(&sends, &records, 10),
            (vec![Some(1), Some(0)], true)
        );
        assert_eq!(
            match_records(&sends, &records, 2),
            (vec![Some(0), None], false)
        );
    }

    #[test]
    fn dense_independent_matches_need_no_graph_search() {
        let sends: Vec<_> = (0..10_000)
            .map(|_| Send {
                ts: 1,
                server: true,
            })
            .collect();
        let records = vec![(2, true); sends.len()];
        let (matched, completed) = match_records(&sends, &records, 0);
        assert!(completed && matched.iter().all(Option::is_some));
    }
}
