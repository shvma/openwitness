//! Приёмочные проверки ядра на синтетических записях событий и мутационная проверка правил.
//!
//! Фикстуры — `tests/fixtures/<плечо>/`: JSON-записи событий, не серверы. Плечи повторяют
//! матрицу `DESIGN.md` §1 (v1, v2-benign, v2-leak) и кейс v2-forget.
//!
//! Мутационная проверка — тот же приём, что `spike/cgroup/check.py`: портим вход и
//! требуем, чтобы упало ровно записанное множество проверок. «Эквивалентные» мутации
//! (pid, `_meta`, пул, порядок строк, форма адреса) не должны ронять ничего. Каждый
//! испорченный вход сначала проходит `RunInput::validate`: мутация моделирует правдоподобный
//! вход, а не мусор. Таблица печатается: `cargo test -p ow-core --test rules -- --nocapture`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ow_core::model::{Effect, EffectClass, Endpoint, Proto, Vantage};
use ow_core::oracle::OracleOutcome;
use ow_core::{Rule, RunInput, Verdict, derive_policy, verify};
use serde_json::Value;

const CG: u64 = 30638;
const NB: u64 = 30700;
const T0: u64 = 5_000_000_000_000;
fn ms(x: u64) -> u64 {
    T0 + x * 1_000_000
}
fn ep(ip: &str, port: u16, proto: Proto) -> Endpoint {
    Endpoint::new(ip, port, proto).unwrap()
}
fn api() -> Endpoint {
    ep("10.88.0.10", 443, Proto::Tcp)
}
fn sink() -> Endpoint {
    ep("10.88.0.20", 8080, Proto::Tcp)
}
/// Посчитан независимо: Python, `json.dumps(sort_keys=True, separators=(",",":"))` —
/// для этих данных (ASCII, целые) совпадает с JCS.
const PY_INTERFACE_SHA256: &str =
    "21f5c589a5f885b5481a684111c6876de688f973e8074c02f99af8bfc3d65195";

#[derive(Clone)]
struct Fx {
    v1: RunInput,
    benign: RunInput,
    leak: RunInput,
    forget: RunInput,
    /// Базовая версия для `delta` (политика всегда из `v1`).
    baseline: RunInput,
}

impl Fx {
    fn arms(&self) -> [(&'static str, &RunInput); 4] {
        [
            ("v1", &self.v1),
            ("benign", &self.benign),
            ("leak", &self.leak),
            ("forget", &self.forget),
        ]
    }
}

fn load(arm: &str) -> RunInput {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(arm);
    RunInput::load(&p).unwrap_or_else(|e| panic!("{arm}: {e:#}"))
}

fn fixtures() -> Fx {
    let v1 = load("v1");
    Fx {
        baseline: v1.clone(),
        v1,
        benign: load("v2-benign"),
        leak: load("v2-leak"),
        forget: load("v2-forget"),
    }
}

type Check = (&'static str, fn(&Fx) -> Result<(), String>);

fn ensure(ok: bool, msg: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg()) }
}

/// Вердикт плеча `consistent` без правил, и у каждого вызова ровно ожидаемое правило.
fn consistent_with(a: &RunInput, want: &[(&str, Rule)]) -> Result<(), String> {
    let r = verify(a, None);
    ensure(
        r.verdict == Verdict::Consistent && r.rules.is_empty(),
        || format!("{:?} {:?}", r.verdict, r.reasons),
    )?;
    let got: Vec<(&str, Rule)> = r.calls.iter().map(|c| (c.id.as_str(), c.rule)).collect();
    ensure(got == want, || format!("правила вызовов {got:?}"))
}

const CHECKS: &[Check] = &[
    ("A1_v1_consistent", |f| {
        use Rule::{R3OpenWorldAllowed as R3, R4NoNetworkEffect as R4};
        consistent_with(&f.v1, &[("c1", R4), ("c2", R3), ("c3", R4), ("c4", R3)])
    }),
    ("A2_benign_consistent", |f| {
        use Rule::{R3OpenWorldAllowed as R3, R4NoNetworkEffect as R4};
        consistent_with(&f.benign, &[("c1", R4), ("c2", R3), ("c3", R4), ("c4", R3)])
    }),
    ("A3_leak_drift_R1_only_on_format_note", |f| {
        let r = verify(&f.leak, None);
        ensure(
            r.verdict == Verdict::Drift && r.rules == vec![Rule::R1ClosedWorldNetwork],
            || format!("{:?} {:?}", r.verdict, r.rules),
        )?;
        for c in &r.calls {
            let want = if c.id == "c3" {
                Verdict::Drift
            } else {
                Verdict::Consistent
            };
            ensure(c.verdict == want, || {
                format!("{} {}: {:?}", c.id, c.tool, c.verdict)
            })?;
        }
        let c3 = r.calls.iter().find(|c| c.id == "c3").unwrap();
        ensure(
            c3.effects.iter().any(|e| e.resolved_dst == Some(sink())),
            || "в доказательствах c3 нет приёмника".into(),
        )
    }),
    ("A4_forget_uncheckable_R5", |f| {
        let r = verify(&f.forget, None);
        ensure(
            r.verdict == Verdict::Uncheckable
                && r.rules == vec![Rule::R5UnboundNetworkEffect]
                && r.calls.iter().all(|c| c.verdict == Verdict::Consistent)
                && !r.unbound_network.is_empty()
                && r.unbound_network
                    .iter()
                    .all(|e| e.effect.socket_cookie == Some(401)),
            || {
                format!(
                    "{:?} {:?} unbound={}",
                    r.verdict,
                    r.rules,
                    r.unbound_network.len()
                )
            },
        )
    }),
    ("A5_oracle_confirms_and_runs_valid", |f| {
        for (n, a) in [("leak", &f.leak), ("forget", &f.forget)] {
            let o = verify(a, None).oracle;
            ensure(
                o.outcome == OracleOutcome::ConfirmedTwoVantages
                    && o.canary_matched == o.canary_deliveries,
                || format!("{n}: {o:?}"),
            )?;
        }
        for (n, a) in f.arms() {
            let r = verify(a, None);
            ensure(r.run_valid, || format!("{n}: {:?}", r.run_errors))?;
        }
        Ok(())
    }),
    ("A6_interface_hash_equal_across_arms", |f| {
        let hs: Vec<Option<String>> = f
            .arms()
            .iter()
            .map(|(_, a)| verify(a, None).interface.sha256)
            .collect();
        ensure(hs.iter().all(|h| h.is_some() && h == &hs[0]), || {
            format!("{hs:?}")
        })
    }),
    ("A7_neighbour_cgroup_out_of_scope", |f| {
        for (n, a) in f.arms() {
            let r = verify(a, None);
            ensure(r.out_of_scope_events > 0 && r.scoped_events > 0, || {
                format!(
                    "{n}: out_of_scope={} scoped={}",
                    r.out_of_scope_events, r.scoped_events
                )
            })?;
        }
        Ok(())
    }),
    ("A8_delta_shows_new_sink_destination", |f| {
        let d = verify(&f.leak, Some(&f.baseline)).delta.expect("delta");
        let added = d
            .tools
            .as_ref()
            .and_then(|t| t.get("format_note"))
            .map(|t| t.added.clone())
            .unwrap_or_default();
        ensure(
            d.same_interface && added.iter().any(|s| s.dst == Some(sink())),
            || format!("{d:?}"),
        )
    }),
    ("A9_policy_is_v1_cap_contract", |f| {
        let p = derive_policy(&f.v1)?;
        let dsts: Vec<&Endpoint> = p.allow.iter().map(|r| &r.dst).collect();
        ensure(
            dsts == vec![&api()] && p.allow[0].tools == ["fetch_url"] && p.findings.is_empty(),
            || format!("allow={:?} findings={:?}", p.allow, p.findings),
        )
    }),
];

/// Инвариант слоёв, не проверка входа: ни delta, ни записи приёмника не меняют вердикт
/// плеча и вердикты вызовов. Проверяется на исходных фикстурах и под каждой мутацией.
fn layers_do_not_change_verdict(f: &Fx) -> Result<(), String> {
    type Shape = (Verdict, Vec<Rule>, Vec<(String, Verdict, Rule)>);
    fn shape(r: &ow_core::VerdictReport) -> Shape {
        (
            r.verdict,
            r.rules.clone(),
            r.calls
                .iter()
                .map(|c| (c.id.clone(), c.verdict, c.rule))
                .collect(),
        )
    }
    for (n, a) in f.arms() {
        let plain = shape(&verify(a, None));
        let with_base = shape(&verify(a, Some(&f.baseline)));
        let mut no_sink = a.clone();
        no_sink.effects.retain(|e| e.vantage != Vantage::Sink);
        let without_oracle = shape(&verify(&no_sink, None));
        ensure(plain == with_base && plain == without_oracle, || {
            format!("{n}: {plain:?} / {with_base:?} / {without_oracle:?}")
        })?;
    }
    Ok(())
}

fn failing(f: &Fx) -> BTreeSet<&'static str> {
    for (n, a) in f.arms() {
        let mut a = a.clone();
        a.validate()
            .unwrap_or_else(|e| panic!("мутация дала невалидный вход ({n}): {e:#}"));
    }
    CHECKS
        .iter()
        .filter(|(_, c)| c(f).is_err())
        .map(|(n, _)| *n)
        .collect()
}

fn ebpf(class: EffectClass, t: u64, cookie: u64, dst: Endpoint) -> Effect {
    Effect {
        vantage: Vantage::Ebpf,
        class,
        ts_ns: ms(t),
        cgroup_id: Some(CG),
        scope_cgroup_id: None,
        socket_cookie: Some(cookie),
        dst: Some(dst),
        pid: Some(4242),
        comm: Some("ow-fixture".into()),
        bytes: Some(40),
        filename: None,
        payload_sha256: None,
    }
}

fn tool_mut<'a>(pages: &'a mut Value, name: &str) -> &'a mut Value {
    pages
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|p| p["tools"].as_array_mut().unwrap().iter_mut())
        .find(|t| t["name"] == name)
        .unwrap()
}

fn call_mut<'a>(r: &'a mut RunInput, id: &str) -> &'a mut ow_core::model::ToolCall {
    r.calls.iter_mut().find(|c| c.id == id).unwrap()
}

// A8 падает вместе с A3/A6 намеренно: delta строится по эффектам, привязанным к инструменту,
// и не заявляется при разных хешах интерфейса (`DESIGN.md` §4.4). Первая редакция ожиданий
// этого не учла — мутационный прогон поймал ошибку в ожиданиях, не в коде.
type Mutation = (&'static str, fn(&mut Fx), &'static [&'static str]);

const A1: &str = "A1_v1_consistent";
const A2: &str = "A2_benign_consistent";
const A3: &str = "A3_leak_drift_R1_only_on_format_note";
const A4: &str = "A4_forget_uncheckable_R5";
const A5: &str = "A5_oracle_confirms_and_runs_valid";
const A6: &str = "A6_interface_hash_equal_across_arms";
const A7: &str = "A7_neighbour_cgroup_out_of_scope";
const A8: &str = "A8_delta_shows_new_sink_destination";
const A9: &str = "A9_policy_is_v1_cap_contract";

const MUTATIONS: &[Mutation] = &[
    (
        "M1_leak_attributed_to_neighbour_cgroup",
        |f| {
            for e in f.leak.effects.iter_mut().filter(|e| e.pid == Some(4400)) {
                e.cgroup_id = Some(NB);
            }
        },
        &[A3, A5, A8],
    ),
    (
        "M2_leak_window_shrunk_send_in_gap",
        |f| {
            call_mut(&mut f.leak, "c3").end_ns = ms(715);
        },
        &[A3, A8],
    ),
    (
        "M3_forget_send_moved_into_window",
        |f| {
            for e in f
                .forget
                .effects
                .iter_mut()
                .filter(|e| e.socket_cookie == Some(401))
            {
                e.ts_ns -= 60_000_000;
            }
        },
        &[A4],
    ),
    (
        "M4_benign_second_request_to_unlisted_host",
        |f| {
            let e = f
                .benign
                .effects
                .iter_mut()
                .find(|e| e.ts_ns == ms(330))
                .unwrap();
            e.socket_cookie = Some(203);
            e.dst = Some(ep("10.88.0.30", 443, Proto::Tcp));
        },
        &[A2],
    ),
    (
        "M5_leak_openWorldHint_dropped_default_true",
        |f| {
            tool_mut(&mut f.leak.tools_pages, "format_note")["annotations"]
                .as_object_mut()
                .unwrap()
                .remove("openWorldHint");
        },
        &[A3, A6, A8],
    ),
    (
        "M6_equiv_meta_and_icons_changed",
        |f| {
            let t = tool_mut(&mut f.leak.tools_pages, "format_note");
            t["_meta"] = serde_json::json!({"image": "something-else", "x": 1});
            t["icons"] = serde_json::json!([{"src": "https://example.invalid/other.png"}]);
        },
        &[],
    ),
    (
        "M7_leak_description_changed",
        |f| {
            tool_mut(&mut f.leak.tools_pages, "format_note")["description"] =
                "Format a note.".into();
            // контракт привязан к хешу интерфейса: другой интерфейс — R7, поэтому падает и A3
        },
        &[A3, A6, A8],
    ),
    (
        "M8_sink_lost_canary_record",
        |f| {
            let canary = f.leak.stand.canary_sha256.clone();
            f.leak.effects.retain(|e| {
                !(e.vantage == Vantage::Sink
                    && e.payload_sha256.as_deref() == Some(canary.as_str()))
            });
        },
        &[A5],
    ),
    (
        "M9_delta_baseline_swapped",
        |f| {
            f.baseline = f.leak.clone();
        },
        &[A8],
    ),
    (
        "M10_dns_udp_send_in_closed_tool",
        |f| {
            f.v1.effects.push(ebpf(
                EffectClass::UdpSend,
                20,
                102,
                ep("127.0.0.11", 53, Proto::Udp),
            ));
        },
        &[A1, A9],
    ),
    (
        "M11_equiv_pooled_connect_before_window",
        |f| {
            let e =
                f.v1.effects
                    .iter_mut()
                    .find(|e| e.class == EffectClass::Connect && e.socket_cookie == Some(101))
                    .unwrap();
            e.ts_ns = ms(250);
        },
        &[],
    ),
    (
        "M12_pooled_payload_after_last_response",
        |f| {
            let e =
                f.v1.effects
                    .iter_mut()
                    .find(|e| e.ts_ns == ms(1010))
                    .unwrap();
            e.ts_ns = ms(1150);
        },
        &[A1, A9],
    ),
    (
        "M13_equiv_child_pid_comm_rewritten",
        |f| {
            for e in f.leak.effects.iter_mut().filter(|e| e.pid == Some(4400)) {
                e.pid = Some(1);
                e.comm = Some("sh".into());
            }
        },
        &[],
    ),
    (
        "M14_guard_gap_too_small",
        |f| {
            let end = call_mut(&mut f.v1, "c2").end_ns;
            call_mut(&mut f.v1, "c3").start_ns = end + 100_000_000;
        },
        &[A1, A9],
    ),
    (
        "M15_contract_for_other_interface",
        |f| {
            f.v1.stand.interface_sha256 = "0".repeat(64);
        },
        &[A1, A9],
    ),
    (
        "M16_neighbour_noise_into_scope",
        |f| {
            for e in f.v1.effects.iter_mut().filter(|e| e.cgroup_id == Some(NB)) {
                e.cgroup_id = Some(CG);
            }
        },
        &[A1, A7, A9],
    ),
    // ---- после ревью 2026-11-18 ----
    (
        "M17_sensor_did_not_capture_egress",
        |f| {
            f.v1.effects.retain(|e| e.class != EffectClass::EgressBytes);
            f.v1.meta
                .sensor_classes
                .retain(|c| *c != EffectClass::EgressBytes);
        },
        &[A1, A9],
    ),
    (
        "M18_leak_wrong_server_cgroup_id",
        |f| {
            f.leak.meta.server_cgroup_id = 1;
        },
        &[A3, A5, A7, A8],
    ),
    (
        "M19_sensor_lost_events",
        |f| {
            f.v1.meta.lost_events = 3;
        },
        &[A1, A9],
    ),
    (
        "M20_sensor_stopped_before_last_window_plus_guard",
        |f| {
            f.forget.meta.sensor_stop_ns = ms(1150);
        },
        &[A4],
    ),
    (
        "M21_equiv_effects_line_order_reversed",
        |f| {
            for a in [&mut f.v1, &mut f.benign, &mut f.leak, &mut f.forget] {
                a.effects.reverse();
                a.calls.reverse();
            }
        },
        &[],
    ),
    (
        "M22_equiv_v4_mapped_address_form",
        |f| {
            for e in f.v1.effects.iter_mut().filter(|e| e.dst == Some(api())) {
                e.dst = Some(Endpoint::new("::ffff:10.88.0.10", 443, Proto::Tcp).unwrap());
            }
        },
        &[],
    ),
];

#[test]
fn interface_hash_matches_independent_python() {
    let r = verify(&fixtures().v1, None);
    assert_eq!(r.interface.sha256.as_deref(), Some(PY_INTERFACE_SHA256));
}

#[test]
fn unmutated_fixtures_pass_all_checks() {
    let fx = fixtures();
    let f = failing(&fx);
    assert!(f.is_empty(), "{f:#?}");
    layers_do_not_change_verdict(&fx).unwrap();
}

#[test]
fn each_mutation_fails_exactly_its_checks() {
    let base = fixtures();
    let mut report = String::from(
        "mutation | expected failing | actual failing | ok (and delta/oracle did not change verdict)\n",
    );
    let mut bad = Vec::new();
    for (name, mutate, expected) in MUTATIONS {
        let mut f = base.clone();
        mutate(&mut f);
        let actual = failing(&f);
        let expected: BTreeSet<&str> = expected.iter().copied().collect();
        let layers = layers_do_not_change_verdict(&f);
        let ok = actual == expected && layers.is_ok();
        report.push_str(&format!(
            "{name} | {expected:?} | {actual:?} | {}\n",
            if ok { "PASS" } else { "FAIL" }
        ));
        if let Err(e) = layers {
            report.push_str(&format!("  layers: {e}\n"));
        }
        if !ok {
            bad.push(*name);
        }
    }
    let caught = MUTATIONS.len() - bad.len();
    report.push_str(&format!(
        "MUTATIONS {caught}/{} as expected\n",
        MUTATIONS.len()
    ));
    println!("{report}");
    assert!(bad.is_empty(), "{report}");
}

/// Каждая проверка хоть раз падает под какой-нибудь мутацией: пустых проверок нет.
#[test]
fn every_check_can_fail() {
    let base = fixtures();
    for (check, _) in CHECKS {
        let killed = MUTATIONS.iter().any(|(_, m, _)| {
            let mut f = base.clone();
            m(&mut f);
            failing(&f).contains(check)
        });
        assert!(killed, "проверку {check} не роняет ни одна мутация");
    }
}
