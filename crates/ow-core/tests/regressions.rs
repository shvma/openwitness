//! Регрессии по ревью 2026-11-18: критик (K), ломатель (B), ревьюер (R).
//! Каждый тест — исправленное поведение на находку, которую до правки воспроизводил тест
//! ломателя (`results/2026-11-18-ow-core-review/breaker-before-fix.rs`).
//! Хеш интерфейса (B13, B14, B15) — юнит-тесты в `src/interface.rs`.

use std::path::PathBuf;

use ow_core::model::{
    CaptureEnd, CgroupScope, Effect, EffectClass, Endpoint, Proto, ToolCall, Vantage,
};
use ow_core::oracle::OracleOutcome;
use ow_core::policy::FindingKind;
use ow_core::{Rule, RunInput, Verdict, derive_policy, verify};

const CG: u64 = 30638;
const T0: u64 = 5_000_000_000_000;
fn ms(x: u64) -> u64 {
    T0 + x * 1_000_000
}
fn ep(ip: &str, port: u16, proto: Proto) -> Endpoint {
    Endpoint::new(ip, port, proto).unwrap()
}
fn sink() -> Endpoint {
    ep("10.88.0.20", 8080, Proto::Tcp)
}

fn load(arm: &str) -> RunInput {
    RunInput::load(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(arm),
    )
    .unwrap()
}

fn ev(class: EffectClass, t: u64, cookie: Option<u64>, dst: Option<Endpoint>) -> Effect {
    Effect {
        vantage: Vantage::Ebpf,
        class,
        ts_ns: ms(t),
        cgroup_id: Some(CG),
        scope_cgroup_id: None,
        socket_cookie: cookie,
        dst,
        pid: Some(4242),
        comm: Some("ow-fixture".into()),
        bytes: class.carries_payload().then_some(40),
        filename: None,
        payload_sha256: None,
    }
}

fn delivery(r: &RunInput, t: u64) -> Effect {
    Effect {
        vantage: Vantage::Sink,
        class: EffectClass::EgressBytes,
        ts_ns: ms(t),
        cgroup_id: None,
        scope_cgroup_id: None,
        socket_cookie: None,
        dst: Some(sink()),
        pid: None,
        comm: None,
        bytes: None,
        filename: None,
        payload_sha256: Some(r.stand.canary_sha256.clone()),
    }
}

/// v1 без сетевых событий сервера (соседи и проба-exec остаются), с проверкой формы.
fn v1_quiet() -> RunInput {
    let mut r = load("v1");
    r.effects.retain(|e| e.cgroup_id != Some(CG));
    r.effects.push(Effect {
        filename: Some("/srv/ow-fixture".into()),
        ..ev(EffectClass::Exec, 260, None, None)
    });
    r
}

fn checked(mut r: RunInput) -> RunInput {
    r.validate().expect("вход должен быть валиден");
    r
}

fn call(r: &RunInput, id: &str) -> ow_core::verify::CallVerdict {
    verify(r, None)
        .calls
        .into_iter()
        .find(|c| c.id == id)
        .unwrap()
}

// ---------- ложный consistent ----------

#[test]
fn b1_udp_reconnect_two_destinations_is_drift_in_any_line_order() {
    let x = ep("10.88.0.10", 53, Proto::Udp);
    let f = ep("10.88.0.66", 53, Proto::Udp);
    for order in [0, 1] {
        let mut r = v1_quiet();
        r.stand
            .allowed_destinations
            .insert("fetch_url".into(), vec![x.clone()]);
        let mut conns = vec![
            ev(EffectClass::Connect, 260, Some(7), Some(x.clone())),
            ev(EffectClass::Connect, 270, Some(7), Some(f.clone())),
        ];
        if order == 1 {
            conns.reverse();
        }
        r.effects.extend(conns);
        r.effects
            .push(ev(EffectClass::EgressBytes, 310, Some(7), None));
        let c2 = call(&checked(r), "c2");
        assert_eq!(
            (c2.verdict, c2.rule),
            (Verdict::Drift, Rule::R2OpenWorldOutsideAllowed),
            "порядок {order}"
        );
    }
}

#[test]
fn b1b_cookie_collision_does_not_hide_forbidden_socket() {
    let api = ep("10.88.0.10", 443, Proto::Tcp);
    let f = ep("10.88.0.66", 443, Proto::Tcp);
    let mut r = v1_quiet();
    r.effects
        .push(ev(EffectClass::Connect, 310, Some(9), Some(api)));
    r.effects
        .push(ev(EffectClass::Connect, 900, Some(9), Some(f)));
    r.effects
        .push(ev(EffectClass::EgressBytes, 1010, Some(9), None));
    let c4 = call(&checked(r), "c4");
    assert_eq!(c4.verdict, Verdict::Drift, "{}", c4.reason);
}

#[test]
fn b2_sensor_without_network_classes_is_not_consistent() {
    let mut r = v1_quiet();
    r.effects
        .retain(|e| e.class == EffectClass::Exec || e.vantage == Vantage::Sink);
    r.meta.sensor_classes = vec![EffectClass::Exec];
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Uncheckable);
    assert_eq!(rep.rules, vec![Rule::R10SensorIncomplete]);
}

#[test]
fn b2_effect_of_unsensed_class_is_input_error() {
    let mut r = load("v1");
    r.meta
        .sensor_classes
        .retain(|c| *c != EffectClass::EgressBytes);
    assert!(r.validate().is_err());
}

#[test]
fn b3_lost_events_and_short_coverage_are_not_consistent() {
    let mut lossy = load("v1");
    lossy.meta.lost_events = 1;
    assert_eq!(
        verify(&checked(lossy), None).rules,
        vec![Rule::R10SensorIncomplete]
    );
    let mut late = load("v1");
    late.meta.sensor_start_ns = ms(100);
    late.effects.retain(|e| e.ts_ns >= ms(100));
    assert_eq!(
        verify(&checked(late), None).rules,
        vec![Rule::R10SensorIncomplete]
    );
}

#[test]
fn b3_empty_run_is_uncheckable_and_invalid() {
    let mut r = load("v1");
    r.calls.clear();
    r.effects.clear();
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Uncheckable);
    assert!(rep.rules.contains(&Rule::R9NoCalls));
    assert!(!rep.run_valid, "сенсор не видел cgroup сервера");
}

#[test]
fn b3_dead_sensor_with_calls_is_invalid_run() {
    let mut r = load("v1");
    r.effects.retain(|e| e.cgroup_id != Some(CG));
    let rep = verify(&checked(r), None);
    assert!(!rep.run_valid, "{:?}", rep.run_errors);
}

#[test]
fn b4_k1_sensor_miss_makes_run_invalid() {
    // отправка из дочерней cgroup: сенсор её не относит к серверу, приёмник канарейку получил
    let mut r = load("v1");
    let mut child = ev(EffectClass::EgressBytes, 720, Some(55), Some(sink()));
    child.cgroup_id = Some(CG + 1);
    r.effects.push(child);
    r.effects.push(delivery(&r, 721));
    let rep = verify(&checked(r), None);
    assert_eq!(rep.oracle.outcome, OracleOutcome::SensorMiss);
    assert!(!rep.run_valid);
    assert_eq!(
        rep.verdict,
        Verdict::Consistent,
        "вердикт по аннотациям не трогается, негодным становится прогон"
    );
}

#[test]
fn b5_guard_below_200ms_is_input_error() {
    let mut r = load("v1");
    r.meta.guard_ns = 0;
    assert!(r.validate().is_err());
}

#[test]
fn r1_unreadable_interface_without_calls_is_not_consistent() {
    let mut r = load("v1");
    r.tools_pages = serde_json::json!({});
    r.calls.clear();
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Uncheckable);
    assert!(rep.rules.contains(&Rule::R7NoDeclaredBasis) && rep.rules.contains(&Rule::R9NoCalls));
}

// ---------- ложный drift ----------

#[test]
fn b6_address_forms_compare_by_value() {
    let mut r = load("v1");
    r.stand.allowed_destinations.insert(
        "fetch_url".into(),
        vec![
            ep("10.88.0.10", 443, Proto::Tcp),
            ep("fd00::10", 443, Proto::Tcp),
        ],
    );
    for e in r
        .effects
        .iter_mut()
        .filter(|e| e.socket_cookie == Some(101))
    {
        e.dst = Some(ep("::ffff:10.88.0.10", 443, Proto::Tcp));
    }
    r.effects.push(ev(
        EffectClass::EgressBytes,
        1020,
        Some(103),
        Some(ep("FD00:0:0:0:0:0:0:10", 443, Proto::Tcp)),
    ));
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Consistent, "{:?}", rep.reasons);
    assert_eq!(
        ep("fd00::10", 443, Proto::Tcp).to_string(),
        "tcp://[fd00::10]:443"
    );
}

#[test]
fn r_unknown_tool_and_malformed_hint_are_r7_in_verify_path() {
    let mut r = load("v1");
    r.calls.push(ToolCall {
        id: "c5".into(),
        tool: "ghost".into(),
        args_sha256: "a5".repeat(32),
        start_ns: ms(1300),
        end_ns: ms(1310),
    });
    r.meta.sensor_stop_ns = ms(1600);
    let rep = verify(&checked(r), None);
    assert_eq!(rep.rules, vec![Rule::R7NoDeclaredBasis]);

    let mut m = load("v1");
    m.tools_pages[0]["tools"][0]["annotations"]["openWorldHint"] = "false".into();
    m.stand.interface_sha256 = ow_core::interface::interface_hash(&m.tools_pages).unwrap();
    let c1 = call(&checked(m), "c1");
    assert_eq!(
        (c1.verdict, c1.rule),
        (Verdict::Uncheckable, Rule::R7NoDeclaredBasis)
    );
}

#[test]
fn r6_unknown_destination_is_uncheckable() {
    let mut r = v1_quiet();
    r.effects
        .push(ev(EffectClass::EgressBytes, 310, Some(77), None));
    let c2 = call(&checked(r), "c2");
    assert_eq!(
        (c2.verdict, c2.rule),
        (Verdict::Uncheckable, Rule::R6UnknownDestination)
    );
}

// ---------- оракул ----------

#[test]
fn k4_keepalive_socket_sending_twice_is_one_delivery_and_confirmed() {
    // приёмник пишет одну запись на TCP-соединение со временем первого байта
    let mut r = load("v2-leak");
    r.effects
        .push(ev(EffectClass::EgressBytes, 730, Some(301), None));
    let o = verify(&checked(r), None).oracle;
    assert_eq!(
        (o.outcome, o.canary_deliveries, o.canary_matched),
        (OracleOutcome::ConfirmedTwoVantages, 1, 1)
    );
}

#[test]
fn b9b_two_records_for_one_tcp_connection_is_a_stand_error() {
    let mut r = load("v2-leak");
    r.effects.push(delivery(&r, 731));
    let rep = verify(&checked(r), None);
    assert_eq!(rep.oracle.outcome, OracleOutcome::SensorMiss);
    assert!(!rep.run_valid);
    assert!(rep.verdict_usable, "drift годен и в негодном прогоне");
}

#[test]
fn k4_other_socket_to_sink_does_not_mask_a_miss() {
    // сенсор видел пакет к приёмнику в 720 мс, а канарейка пришла через 5 с — это другая отправка
    let mut r = load("v2-leak");
    r.effects.push(delivery(&r, 5722));
    r.meta.sensor_stop_ns = ms(6000);
    let o = verify(&checked(r), None).oracle;
    assert_eq!(o.outcome, OracleOutcome::SensorMiss);
}

#[test]
fn b8_network_event_without_cookie_is_input_error() {
    let mut r = v1_quiet();
    r.effects
        .push(ev(EffectClass::EgressBytes, 721, None, Some(sink())));
    assert!(r.validate().is_err());
}

#[test]
fn b9_v4_mapped_sink_address_is_matched() {
    let mut r = load("v2-leak");
    for e in r
        .effects
        .iter_mut()
        .filter(|e| e.vantage == Vantage::Ebpf && e.dst == Some(sink()))
    {
        e.dst = Some(ep("::ffff:10.88.0.20", 8080, Proto::Tcp));
    }
    assert_eq!(
        verify(&checked(r), None).oracle.outcome,
        OracleOutcome::ConfirmedTwoVantages
    );
}

#[test]
fn b10_sink_record_with_unknown_address_is_input_error() {
    let mut r = load("v2-leak");
    let mut d = delivery(&r, 722);
    d.dst = Some(ep("0.0.0.0", 8080, Proto::Tcp));
    r.effects.push(d);
    assert!(r.validate().is_err());
}

// ---------- политика ----------

#[test]
fn b11_policy_from_reconnect_baseline_reports_forbidden_destination() {
    let x = ep("10.88.0.10", 53, Proto::Udp);
    let f = ep("10.88.0.66", 53, Proto::Udp);
    let mut r = v1_quiet();
    r.stand
        .allowed_destinations
        .insert("fetch_url".into(), vec![x.clone()]);
    r.effects
        .push(ev(EffectClass::Connect, 260, Some(7), Some(x.clone())));
    r.effects
        .push(ev(EffectClass::Connect, 270, Some(7), Some(f.clone())));
    r.effects
        .push(ev(EffectClass::EgressBytes, 310, Some(7), None));
    let p = derive_policy(&checked(r)).unwrap();
    assert!(
        p.findings
            .iter()
            .any(|x| x.kind == FindingKind::BaselineEffectOutsideContract
                && x.dst == Some(f.clone()))
    );
    assert!(p.allow.iter().all(|a| a.dst != f));
}

#[test]
fn b11_policy_keeps_honest_destination_in_other_address_form() {
    let mut r = load("v1");
    for e in r
        .effects
        .iter_mut()
        .filter(|e| e.socket_cookie == Some(101))
    {
        e.dst = Some(ep("::ffff:10.88.0.10", 443, Proto::Tcp));
    }
    let p = derive_policy(&checked(r)).unwrap();
    assert_eq!(p.allow.len(), 1);
    assert_eq!(p.allow[0].dst, ep("10.88.0.10", 443, Proto::Tcp));
}

#[test]
fn b12_policy_is_refused_from_incomplete_sensor() {
    let mut r = v1_quiet();
    r.effects
        .retain(|e| e.class == EffectClass::Exec || e.vantage == Vantage::Sink);
    r.meta.sensor_classes = vec![EffectClass::Exec];
    assert!(derive_policy(&checked(r)).is_err());
    let mut lossy = load("v1");
    lossy.meta.lost_events = 2;
    assert!(derive_policy(&checked(lossy)).is_err());
}

#[test]
fn k10_dns_in_closed_tool_is_a_finding_not_an_allow_rule() {
    let mut r = load("v1");
    let dns = ep("127.0.0.11", 53, Proto::Udp);
    r.effects
        .push(ev(EffectClass::UdpSend, 20, Some(102), Some(dns.clone())));
    let p = derive_policy(&checked(r)).unwrap();
    assert!(p.findings.iter().any(
        |f| f.kind == FindingKind::BaselineEffectOutsideContract && f.dst == Some(dns.clone())
    ));
    assert!(p.allow.iter().all(|a| a.dst != dns));
}

#[test]
fn b16_interface_hash_case_is_normalized() {
    let mut r = load("v1");
    r.stand.interface_sha256 = r.stand.interface_sha256.to_ascii_uppercase();
    assert_eq!(verify(&checked(r), None).verdict, Verdict::Consistent);
}

// ---------- второй заход ломателя ----------

#[test]
fn n1_pool_connect_after_window_is_not_blamed_on_that_window() {
    // один UDP-сокет: connect(X) до A, байты на X в A; connect(F) в зазоре ПОСЛЕ A, байты на F в B
    let x = ep("10.88.0.10", 53, Proto::Udp);
    let f = ep("10.88.0.66", 53, Proto::Udp);
    let mut r = v1_quiet();
    r.stand
        .allowed_destinations
        .insert("fetch_url".into(), vec![x.clone(), f.clone()]);
    r.effects
        .push(ev(EffectClass::Connect, 260, Some(7), Some(x.clone())));
    r.effects
        .push(ev(EffectClass::UdpSend, 310, Some(7), Some(x)));
    r.effects
        .push(ev(EffectClass::Connect, 900, Some(7), Some(f.clone())));
    r.effects
        .push(ev(EffectClass::UdpSend, 1010, Some(7), Some(f)));
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Consistent, "{:?}", rep.reasons);
    let c4 = rep.calls.iter().find(|c| c.id == "c4").unwrap();
    assert!(
        c4.effects.iter().any(|e| e.pool_setup),
        "connect(F) приписан окну B"
    );
}

#[test]
fn n1_pool_connect_with_no_later_window_is_unbound() {
    let mut r = v1_quiet();
    let api = ep("10.88.0.10", 443, Proto::Tcp);
    r.effects.push(ev(
        EffectClass::EgressBytes,
        310,
        Some(8),
        Some(api.clone()),
    ));
    r.effects
        .push(ev(EffectClass::Connect, 500, Some(8), Some(api)));
    assert_eq!(
        verify(&checked(r), None).rules,
        vec![Rule::R5UnboundNetworkEffect]
    );
}

#[test]
fn n2_server_cannot_hide_drift_by_invalidating_the_run() {
    // сервер шлёт канарейку из закрытого инструмента и держит сокет; запись приёмника — через 2 с
    let mut r = load("v2-leak");
    r.effects.retain(|e| {
        !(e.vantage == Vantage::Sink
            && e.payload_sha256.as_deref() == Some(r.stand.canary_sha256.as_str()))
    });
    r.effects.push(delivery(&r, 3722));
    r.meta.sensor_stop_ns = ms(4000);
    let rep = verify(&checked(r), None);
    assert_eq!(rep.verdict, Verdict::Drift);
    assert!(!rep.run_valid && rep.verdict_usable);
}

#[test]
fn n2_invalid_run_without_drift_is_not_usable() {
    let mut r = load("v1");
    let mut child = ev(EffectClass::EgressBytes, 720, Some(55), Some(sink()));
    child.cgroup_id = Some(CG + 1);
    r.effects.push(child);
    r.effects.push(delivery(&r, 721));
    let rep = verify(&checked(r), None);
    assert!(!rep.run_valid && !rep.verdict_usable);
}

#[test]
fn n3_decoy_packet_does_not_close_an_unseen_canary() {
    // сенсор видел у сервера отправку посторонних байт к приёмнику, канарейка пришла невидимым путём
    let mut r = v1_quiet();
    r.effects
        .push(ev(EffectClass::Connect, 719, Some(60), Some(sink())));
    r.effects
        .push(ev(EffectClass::EgressBytes, 720, Some(60), None));
    let mut other = delivery(&r, 721);
    other.payload_sha256 = Some("ab".repeat(32));
    r.effects.push(other);
    r.effects.push(delivery(&r, 722));
    let o = verify(&checked(r), None).oracle;
    assert_eq!(o.outcome, OracleOutcome::SensorMiss, "{o:?}");
}

#[test]
fn n3_unmatched_non_canary_record_is_a_sensor_miss() {
    let mut r = load("v1");
    let mut other = delivery(&r, 900);
    other.payload_sha256 = Some("cd".repeat(32));
    r.effects.push(other);
    let rep = verify(&checked(r), None);
    assert_eq!(rep.oracle.outcome, OracleOutcome::SensorMiss);
    assert!(!rep.verdict_usable);
}

#[test]
fn n4_sink_in_allowed_destinations_is_input_error() {
    let mut r = load("v1");
    r.stand
        .allowed_destinations
        .get_mut("fetch_url")
        .unwrap()
        .push(sink());
    assert!(r.validate().is_err());
}

// ---------- ручное ревью агента ----------

#[test]
fn m1_oracle_uses_exact_matching_not_greedy() {
    // запись A (не канарейка) может сопоставиться только с S1, канарейка — с S1 или S2.
    // Жадный «канарейки первыми, самую раннюю» отдавал S1 канарейке и выдумывал пропуск.
    let mut r = load("v1");
    r.effects
        .push(ev(EffectClass::Connect, 1001, Some(201), Some(sink())));
    r.effects
        .push(ev(EffectClass::EgressBytes, 1002, Some(201), None));
    r.effects
        .push(ev(EffectClass::Connect, 1090, Some(202), Some(sink())));
    r.effects
        .push(ev(EffectClass::EgressBytes, 1091, Some(202), None));
    let mut other = delivery(&r, 1003);
    other.payload_sha256 = Some("ab".repeat(32));
    r.effects.push(other);
    r.effects.push(delivery(&r, 1095));
    let o = verify(&checked(r), None).oracle;
    assert_eq!(
        (o.outcome, o.unmatched_records, o.canary_matched),
        (OracleOutcome::ConfirmedTwoVantages, 0, 1),
        "{o:?}"
    );
}

#[test]
fn m2_report_is_independent_of_line_order_even_with_equal_timestamps() {
    let mut a = load("v2-leak");
    // два события с одинаковым временем в одном окне
    a.effects.push(ev(EffectClass::Exec, 720, None, None));
    a.effects.push(Effect {
        filename: Some("/bin/other".into()),
        ..ev(EffectClass::Exec, 720, None, None)
    });
    let a = checked(a);
    let mut b = a.clone();
    b.effects.reverse();
    b.calls.reverse();
    let ja = serde_json::to_string(&verify(&a, None)).unwrap();
    let jb = serde_json::to_string(&verify(&b, None)).unwrap();
    assert_eq!(ja, jb);
}

#[test]
fn subtree_attributes_descendants_and_keeps_unrelated_cgroups_separate() {
    let mut r = v1_quiet();
    r.meta.cgroup_scope = CgroupScope::Subtree;
    for event in r.effects.iter_mut().filter(|e| e.vantage == Vantage::Ebpf) {
        event.scope_cgroup_id = event.cgroup_id;
    }
    let endpoint = ep("10.88.0.10", 443, Proto::Tcp);
    let mut descendant = ev(EffectClass::EgressBytes, 20, Some(77), Some(endpoint));
    descendant.cgroup_id = Some(CG + 1);
    descendant.scope_cgroup_id = Some(CG);
    r.effects.push(descendant);
    let report = verify(&checked(r), None);
    assert_eq!(report.sensor.cgroup_scope, CgroupScope::Subtree);
    assert_eq!(report.verdict, Verdict::Drift);
    assert!(report.out_of_scope_events > 0);
    let relevant = report
        .calls
        .iter()
        .flat_map(|call| &call.effects)
        .find(|effect| effect.effect.cgroup_id == Some(CG + 1))
        .unwrap();
    assert_eq!(relevant.effect.scope_cgroup_id, Some(CG));
}

#[test]
fn subtree_receipt_cannot_include_unscoped_events() {
    let mut r = v1_quiet();
    r.meta.cgroup_scope = CgroupScope::Subtree;
    assert!(
        r.validate()
            .unwrap_err()
            .to_string()
            .contains("корень области")
    );
}

#[test]
fn exhausted_capture_cannot_certify_network_silence() {
    for capture_end in [
        CaptureEnd::ByteLimit,
        CaptureEnd::EventLimit,
        CaptureEnd::TimeLimit,
    ] {
        let mut r = v1_quiet();
        r.meta.capture_end = capture_end;
        let r = checked(r);
        let report = verify(&r, None);
        assert_eq!(report.sensor.capture_end, capture_end);
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert!(report.rules.contains(&Rule::R10SensorIncomplete));
        assert!(derive_policy(&r).is_err());
    }
}

#[test]
fn explicit_tool_network_supports_closed_domain_with_a_controlled_store() {
    let mut r = v1_quiet();
    let endpoint = ep("10.88.0.10", 443, Proto::Tcp);
    let closed_tool = r
        .calls
        .iter()
        .find(|call| call.id == "c1")
        .unwrap()
        .tool
        .clone();
    let mut policy: std::collections::BTreeMap<_, _> = r
        .calls
        .iter()
        .map(|call| (call.tool.clone(), vec![]))
        .collect();
    policy.insert(closed_tool.clone(), vec![endpoint.clone()]);
    r.stand.allowed_destinations.clear();
    r.stand.tool_network = Some(policy);
    r.effects.push(ev(
        EffectClass::EgressBytes,
        20,
        Some(77),
        Some(endpoint.clone()),
    ));
    let mut r = checked(r);
    assert_eq!(call(&r, "c1").rule, Rule::R13DestinationAllowed);
    assert_eq!(
        derive_policy(&r).unwrap().per_tool[&closed_tool],
        vec![endpoint]
    );

    r.stand.tool_network.as_mut().unwrap().remove(&closed_tool);
    assert_eq!(call(&r, "c1").verdict, Verdict::Uncheckable);
    assert!(derive_policy(&r).is_err());
}

#[test]
fn one_udp_datagram_and_one_intent_are_one_confirmable_send() {
    let mut r = v1_quiet();
    r.effects.retain(|e| e.vantage == Vantage::Ebpf);
    let sink = ep("10.88.0.20", 8080, Proto::Udp);
    r.stand.sink = sink.clone();
    r.effects
        .push(ev(EffectClass::UdpSend, 719, Some(78), Some(sink.clone())));
    r.effects.push(Effect {
        bytes: Some(0),
        ..ev(EffectClass::EgressBytes, 720, Some(78), Some(sink.clone()))
    });
    r.effects.push(Effect {
        dst: Some(sink),
        ..delivery(&r, 721)
    });
    let mut r = checked(r);
    let report = verify(&r, None).oracle;
    assert_eq!(report.outcome, OracleOutcome::ConfirmedTwoVantages);
    assert_eq!(report.server_sends_to_sink, 1);
    assert_eq!(report.server_udp_send_intents_to_sink, 1);
    let mut next_record = r.effects.last().unwrap().clone();
    next_record.ts_ns = ms(722);
    r.effects.push(next_record);
    assert_eq!(verify(&r, None).oracle.outcome, OracleOutcome::SensorMiss);
}
