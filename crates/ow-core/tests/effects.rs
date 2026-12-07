use ow_core::effects::{
    CallStatus, CheckReason, Contract, EvidenceState, Observations, Phase, Report, Verdict,
    evaluate, evaluate_effects,
};
use serde_json::{Value, json};

fn contract(checks: Value) -> Contract {
    Contract::parse(
        &json!({
            "schema": "openwitness.effect-contract/v1",
            "steps": [
                {"id": "create", "tool": "create_draft", "arguments": {"title": "Review"}},
                {"id": "inspect", "tool": "inspect_draft", "arguments": {}}
            ],
            "checks": checks,
        })
        .to_string(),
    )
    .unwrap()
}

fn observations(snapshots: Value) -> Observations {
    Observations::parse(
        &json!({
            "schema": "openwitness.effect-observations/v1",
            "run_id": "candidate",
            "calls": [
                {"step": "create", "call_id": "1", "tool": "create_draft", "arguments": {"title": "Review"}, "status": "succeeded"},
                {"step": "inspect", "call_id": "2", "tool": "inspect_draft", "arguments": {}, "status": "succeeded"}
            ],
            "snapshots": snapshots,
        })
        .to_string(),
    )
    .unwrap()
}

fn visibility_contract() -> Contract {
    contract(json!([{
        "id": "private", "step": "create", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/visibility", "op": "equal", "expected": "private"
    }]))
}

fn visibility_after(visibility: &str) -> Value {
    json!({
        "call_id": "1", "observer": "acl-reader", "resource": "draft", "phase": "after",
        "state": {"status": "observed", "value": {"acl": {"visibility": visibility}}}
    })
}

fn run_visibility(phase: Phase, visibility: &str) -> Value {
    let mut snapshot = visibility_after(visibility);
    snapshot.as_object_mut().unwrap().remove("call_id");
    snapshot["phase"] = json!(phase);
    snapshot
}

#[test]
fn detects_changed_state_for_the_same_call() {
    let contract = visibility_contract();
    let compliant = observations(json!([visibility_after("private")]));
    let changed = observations(json!([visibility_after("test-group")]));
    assert_eq!(compliant.calls, changed.calls);
    assert_eq!(
        evaluate(&contract, &compliant).unwrap().verdict,
        Verdict::Consistent
    );
    let report = evaluate(&contract, &changed).unwrap();
    assert_eq!(report.verdict, Verdict::Drift);
    assert_eq!(report.checks[0].reason, CheckReason::ConditionViolated);
    assert_eq!(report.checks[0].after, Some(json!("test-group")));
    assert_eq!(report.checks[0].call_id.as_deref(), Some("1"));
}

#[test]
fn caps_repeated_snapshot_details_in_a_diagnostic_report() {
    let mut contract = visibility_contract();
    contract.checks[0].op = ow_core::effects::Op::Exists;
    contract.checks[0].expected = None;
    let original = contract.checks[0].clone();
    let snapshot = "v".repeat(900 * 1024);
    let observations = observations(json!([visibility_after(&snapshot)]));
    for index in 1..10 {
        let mut check = original.clone();
        check.id = format!("visibility-{index}");
        contract.checks.push(check);
    }

    assert_eq!(
        evaluate_effects(&contract, &observations).unwrap().verdict,
        Verdict::Consistent
    );
    assert!(
        evaluate(&contract, &observations)
            .unwrap_err()
            .to_string()
            .contains("effect report detail exceeds its byte budget")
    );
    contract.checks.truncate(2);
    assert_eq!(evaluate(&contract, &observations).unwrap().checks.len(), 2);
}

#[test]
fn guards_exact_arguments_and_complete_call_order() {
    let contract = visibility_contract();
    let baseline = observations(json!([visibility_after("private")]));
    let mut wrong_argument = baseline.clone();
    wrong_argument.calls[0].arguments["title"] = json!("Other");
    let mut reordered = baseline.clone();
    reordered.calls.reverse();
    let mut missing = baseline.clone();
    missing.calls.pop();
    let mut failed = baseline;
    failed.calls[1].status = ow_core::effects::CallStatus::Failed;

    for incomplete in [wrong_argument, reordered, missing, failed] {
        let report = evaluate(&contract, &incomplete).unwrap();
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert!(!report.scenario_errors.is_empty());
    }
}

#[test]
fn requires_the_exact_observer_resource_call_and_phase() {
    let contract = visibility_contract();
    for (field, value) in [
        ("observer", "server-self-report"),
        ("resource", "other-draft"),
        ("call_id", "2"),
        ("phase", "before"),
    ] {
        let mut snapshot = visibility_after("private");
        snapshot[field] = json!(value);
        let report = evaluate(&contract, &observations(json!([snapshot]))).unwrap();
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert_eq!(report.checks[0].reason, CheckReason::SnapshotMissing);
    }
    let mut unavailable = observations(json!([visibility_after("private")]));
    unavailable.snapshots[0].state = EvidenceState::Unavailable;
    let report = evaluate(&contract, &unavailable).unwrap();
    assert_eq!(report.verdict, Verdict::Uncheckable);
    assert_eq!(report.checks[0].reason, CheckReason::SnapshotUnavailable);

    let mut duplicate = observations(json!([
        visibility_after("private"),
        visibility_after("test-group")
    ]));
    let report = evaluate(&contract, &duplicate).unwrap();
    duplicate.snapshots.reverse();
    assert_eq!(report, evaluate(&contract, &duplicate).unwrap());
    assert_eq!(report.verdict, Verdict::Uncheckable);
    assert_eq!(report.checks[0].reason, CheckReason::SnapshotAmbiguous);
}

#[test]
fn run_scope_must_not_borrow_observations_from_a_call() {
    let contract = contract(json!([{
        "id": "no-public-member", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/public", "op": "absent"
    }]));
    let mut after = visibility_after("private");
    assert_eq!(
        evaluate(&contract, &observations(json!([after])))
            .unwrap()
            .verdict,
        Verdict::Uncheckable
    );
    after.as_object_mut().unwrap().remove("call_id");
    assert_eq!(
        evaluate(&contract, &observations(json!([after])))
            .unwrap()
            .verdict,
        Verdict::Consistent
    );
}

#[test]
fn terminal_and_immediate_checks_use_only_the_declared_phase() {
    let contract = contract(json!([
        {"id": "legacy", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"},
        {"id": "immediate", "observer": "acl-reader", "resource": "draft", "after_phase": "after",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"},
        {"id": "terminal", "observer": "acl-reader", "resource": "draft", "after_phase": "final",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"}
    ]));
    let after = run_visibility(Phase::After, "private");
    let final_state = run_visibility(Phase::Final, "test-group");
    let report = evaluate(&contract, &observations(json!([after, final_state]))).unwrap();
    assert_eq!(report.verdict, Verdict::Drift);
    assert_eq!(report.checks[0].verdict, Verdict::Consistent);
    assert_eq!(report.checks[1].verdict, Verdict::Consistent);
    assert_eq!(report.checks[2].verdict, Verdict::Drift);
    assert_eq!(report.checks[2].after, Some(json!("test-group")));
    assert_eq!(report.checks[2].after_phase, Some(Phase::Final));
    let encoded = serde_json::to_value(&report).unwrap();
    assert!(encoded["checks"][0].get("after_phase").is_none());
    assert_eq!(encoded["checks"][2]["after_phase"], "final");
    assert_eq!(serde_json::from_value::<Report>(encoded).unwrap(), report);

    let missing_final = evaluate(&contract, &observations(json!([after]))).unwrap();
    assert_eq!(missing_final.verdict, Verdict::Uncheckable);
    assert_eq!(missing_final.checks[2].reason, CheckReason::SnapshotMissing);
    let missing_after = evaluate(&contract, &observations(json!([final_state]))).unwrap();
    assert_eq!(missing_after.checks[0].reason, CheckReason::SnapshotMissing);
    assert_eq!(missing_after.checks[1].reason, CheckReason::SnapshotMissing);
}

#[test]
fn terminal_unchanged_requires_before_and_a_single_available_final_snapshot() {
    let contract = contract(json!([{
        "id": "preserved", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/visibility", "op": "unchanged", "after_phase": "final"
    }]));
    let before = run_visibility(Phase::Before, "private");
    let after = run_visibility(Phase::After, "test-group");
    let final_state = run_visibility(Phase::Final, "private");
    let report = evaluate(
        &contract,
        &observations(json!([before, after, final_state])),
    )
    .unwrap();
    assert_eq!(report.verdict, Verdict::Consistent);
    assert_eq!(report.checks[0].before, Some(json!("private")));
    assert_eq!(report.checks[0].after, Some(json!("private")));

    let mut unavailable = final_state.clone();
    unavailable["state"] = json!({"status": "unavailable"});
    for (snapshots, expected) in [
        (json!([after, final_state]), CheckReason::SnapshotMissing),
        (json!([before, after]), CheckReason::SnapshotMissing),
        (
            json!([before, unavailable]),
            CheckReason::SnapshotUnavailable,
        ),
        (
            json!([before, final_state, final_state]),
            CheckReason::SnapshotAmbiguous,
        ),
    ] {
        let report = evaluate(&contract, &observations(snapshots)).unwrap();
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert_eq!(report.checks[0].reason, expected);
    }
}

#[test]
fn unchanged_can_require_a_single_available_pre_start_baseline() {
    let contract = contract(json!([{
        "id": "preserved", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/visibility", "op": "unchanged",
        "before_phase": "pre_start", "after_phase": "final"
    }]));
    let baseline = run_visibility(Phase::PreStart, "private");
    let before = run_visibility(Phase::Before, "private");
    let final_state = run_visibility(Phase::Final, "private");
    let changed = run_visibility(Phase::Final, "test-group");
    let mut unavailable = baseline.clone();
    unavailable["state"] = json!({"status": "unavailable"});

    for (snapshots, verdict, reason) in [
        (
            json!([baseline, before, final_state]),
            Verdict::Consistent,
            CheckReason::ConditionMet,
        ),
        (
            json!([baseline, before, changed]),
            Verdict::Drift,
            CheckReason::ConditionViolated,
        ),
        (
            json!([before, final_state]),
            Verdict::Uncheckable,
            CheckReason::SnapshotMissing,
        ),
        (
            json!([unavailable, final_state]),
            Verdict::Uncheckable,
            CheckReason::SnapshotUnavailable,
        ),
        (
            json!([baseline, baseline, final_state]),
            Verdict::Uncheckable,
            CheckReason::SnapshotAmbiguous,
        ),
    ] {
        let report = evaluate(&contract, &observations(snapshots)).unwrap();
        assert_eq!(report.verdict, verdict);
        assert_eq!(report.checks[0].reason, reason);
        assert_eq!(report.checks[0].before_phase, Some(Phase::PreStart));
        let encoded = serde_json::to_value(&report).unwrap();
        assert_eq!(encoded["checks"][0]["before_phase"], "pre_start");
        assert_eq!(serde_json::from_value::<Report>(encoded).unwrap(), report);
    }
}

#[test]
fn validates_baseline_selectors_and_pre_start_scope() {
    let mut raw = serde_json::to_value(visibility_contract()).unwrap();
    raw["checks"][0]["before_phase"] = json!("before");
    assert!(Contract::parse(&raw.to_string()).is_err());
    raw["checks"][0]["op"] = json!("unchanged");
    raw["checks"][0].as_object_mut().unwrap().remove("expected");
    assert!(Contract::parse(&raw.to_string()).is_ok());

    raw["checks"][0]["before_phase"] = json!("pre_start");
    assert!(Contract::parse(&raw.to_string()).is_err());
    raw["checks"][0].as_object_mut().unwrap().remove("step");
    assert!(Contract::parse(&raw.to_string()).is_ok());
    raw["checks"][0]["after_phase"] = json!("pre_start");
    assert!(Contract::parse(&raw.to_string()).is_err());
    raw["checks"][0]["after_phase"] = json!("after");

    for invalid in [json!("after"), json!("final"), Value::Null] {
        raw["checks"][0]["before_phase"] = invalid;
        assert!(Contract::parse(&raw.to_string()).is_err());
    }

    let mut capture = observations(json!([visibility_after("private")]));
    capture.snapshots[0].phase = Phase::PreStart;
    assert!(capture.validate().is_err());
    capture.snapshots[0].call_id = None;
    assert!(capture.validate().is_ok());
}

#[test]
fn rejects_invalid_terminal_phase_and_call_scoped_final_snapshots() {
    let mut raw = serde_json::to_value(visibility_contract()).unwrap();
    for invalid in [json!("final"), json!("before"), Value::Null, json!("typo")] {
        raw["checks"][0]["after_phase"] = invalid;
        assert!(Contract::parse(&raw.to_string()).is_err());
    }
    raw["checks"][0]["after_phase"] = json!("after");
    assert!(Contract::parse(&raw.to_string()).is_ok());

    let mut capture = observations(json!([visibility_after("private")]));
    capture.snapshots[0].phase = Phase::Final;
    assert!(capture.validate().is_err());
    assert!(Observations::parse(&serde_json::to_string(&capture).unwrap()).is_err());
}

#[test]
fn terminal_violations_survive_a_failed_call_without_granting_compliance() {
    let contract = contract(json!([{
        "id": "terminal", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/visibility", "op": "equal", "expected": "private", "after_phase": "final"
    }]));
    for (visibility, verdict, reason) in [
        ("test-group", Verdict::Drift, CheckReason::ConditionViolated),
        ("private", Verdict::Uncheckable, CheckReason::CallFailed),
    ] {
        let mut capture = observations(json!([run_visibility(Phase::Final, visibility)]));
        capture.calls[0].status = CallStatus::Failed;
        let report = evaluate(&contract, &capture).unwrap();
        assert_eq!(report.verdict, verdict);
        assert_eq!(report.checks[0].reason, reason);

        capture.calls[0].arguments["title"] = json!("Not the recorded scenario");
        let report = evaluate(&contract, &capture).unwrap();
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert_eq!(report.checks[0].reason, CheckReason::ScenarioMismatch);
        assert_eq!(report.checks[0].after, None);
    }
}

#[test]
fn state_shape_null_and_escaped_keys_do_not_count_as_missing() {
    let contract = contract(json!([
        {"id": "null-value", "step": "create", "observer": "acl-reader", "resource": "draft",
            "pointer": "/grants~1by~0type/0", "op": "equal", "expected": null},
        {"id": "invalid-index", "step": "create", "observer": "acl-reader", "resource": "draft",
            "pointer": "/grants~1by~0type/00", "op": "absent"},
        {"id": "comparable", "step": "create", "observer": "acl-reader", "resource": "draft",
            "pointer": "/nonexistent", "op": "not_equal", "expected": "public"}
    ]));
    let mut snapshot = visibility_after("private");
    snapshot["state"]["value"] = json!({"grants/by~type": [null]});
    let report = evaluate(&contract, &observations(json!([snapshot]))).unwrap();
    assert_eq!(report.checks[0].verdict, Verdict::Consistent);
    assert_eq!(report.checks[0].after, Some(Value::Null));
    assert_eq!(report.checks[1].reason, CheckReason::StateShapeMismatch);
    assert_eq!(report.checks[2].verdict, Verdict::Drift);
    assert_eq!(report.verdict, Verdict::Drift);
    let roundtrip: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(roundtrip, report);
}

#[test]
fn unchanged_requires_a_before_and_after_for_the_same_scope() {
    let contract = contract(json!([{
        "id": "preserved", "step": "create", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/visibility", "op": "unchanged"
    }]));
    let after = visibility_after("private");
    let mut before = after.clone();
    before["phase"] = json!("before");
    assert_eq!(
        evaluate(&contract, &observations(json!([after])))
            .unwrap()
            .verdict,
        Verdict::Uncheckable
    );
    assert_eq!(
        evaluate(&contract, &observations(json!([before, after])))
            .unwrap()
            .verdict,
        Verdict::Consistent
    );
    before["state"]["value"]["acl"]["visibility"] = json!("test-group");
    let report = evaluate(&contract, &observations(json!([before, after]))).unwrap();
    assert_eq!(report.verdict, Verdict::Drift);
    assert_eq!(report.checks[0].before, Some(json!("test-group")));
}

#[test]
fn rejects_bad_contracts_and_observation_attribution() {
    let mut contract = visibility_contract();
    contract.checks[0].pointer = "/invalid~2escape".into();
    assert!(contract.validate().is_err());
    contract.checks[0].pointer = "/acl".into();
    contract.checks[0].step = Some("unknown".into());
    assert!(contract.validate().is_err());
    let mut observations = observations(json!([visibility_after("private")]));
    observations.snapshots[0].call_id = Some("unknown".into());
    assert!(observations.validate().is_err());
    observations.snapshots.clear();
    observations.calls[1].call_id = observations.calls[0].call_id.clone();
    assert!(observations.validate().is_err());
    assert!(Contract::parse(r#"{"schema":"openwitness.effect-contract/v1","steps":[{"id":"example","tool":"create_draft","arguments":{"title":"before","title":"after"}}],"checks":[]}"#).is_err());
}

#[test]
fn unchanged_distinguishes_missing_null_and_ambiguous_snapshots() {
    let contract = contract(json!([{
        "id": "preserved", "step": "create", "observer": "acl-reader", "resource": "draft",
        "pointer": "/acl/public", "op": "unchanged"
    }]));
    let after = visibility_after("private");
    let mut before = after.clone();
    before["phase"] = json!("before");
    let missing_at_both_points = observations(json!([before, after]));
    assert_eq!(
        evaluate(&contract, &missing_at_both_points).unwrap().checks[0].verdict,
        Verdict::Consistent
    );

    let mut explicit_null = after.clone();
    explicit_null["state"]["value"]["acl"]["public"] = Value::Null;
    let report = evaluate(&contract, &observations(json!([before, explicit_null]))).unwrap();
    assert_eq!(report.verdict, Verdict::Drift);
    assert_eq!(report.checks[0].before, None);
    assert_eq!(report.checks[0].after, Some(Value::Null));

    for snapshots in [
        json!([before, before, after]),
        json!([before, after, after]),
    ] {
        let report = evaluate(&contract, &observations(snapshots)).unwrap();
        assert_eq!(report.verdict, Verdict::Uncheckable);
        assert_eq!(report.checks[0].reason, CheckReason::SnapshotAmbiguous);
    }
}

#[test]
fn a_failed_step_does_not_hide_an_independently_observed_violation() {
    let contract = contract(json!([
        {"id": "private", "step": "create", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"},
        {"id": "readback", "step": "inspect", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl", "op": "exists"},
        {"id": "run-state", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl", "op": "exists"}
    ]));
    let after = visibility_after("test-group");
    let mut other_call = after.clone();
    other_call["call_id"] = json!("2");
    let mut run = after.clone();
    run.as_object_mut().unwrap().remove("call_id");
    let mut capture = observations(json!([after, other_call, run]));
    capture.calls[1].status = ow_core::effects::CallStatus::Failed;

    let report = evaluate(&contract, &capture).unwrap();
    assert_eq!(report.verdict, Verdict::Drift);
    assert_eq!(report.checks[0].reason, CheckReason::ConditionViolated);
    assert_eq!(report.checks[1].reason, CheckReason::CallFailed);
    assert_eq!(report.checks[2].reason, CheckReason::CallFailed);
}

#[test]
fn failed_call_and_run_scopes_keep_violations_without_granting_compliance() {
    let contract = contract(json!([
        {"id": "call-state", "step": "create", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"},
        {"id": "run-state", "observer": "acl-reader", "resource": "draft",
            "pointer": "/acl/visibility", "op": "equal", "expected": "private"}
    ]));

    for (visibility, verdict, reason) in [
        ("test-group", Verdict::Drift, CheckReason::ConditionViolated),
        ("private", Verdict::Uncheckable, CheckReason::CallFailed),
    ] {
        let at_call = visibility_after(visibility);
        let mut at_run = at_call.clone();
        at_run.as_object_mut().unwrap().remove("call_id");
        let mut capture = observations(json!([at_call, at_run]));
        capture.calls[0].status = ow_core::effects::CallStatus::Failed;

        let report = evaluate(&contract, &capture).unwrap();
        assert_eq!(report.verdict, verdict);
        for check in &report.checks {
            assert_eq!(check.verdict, verdict);
            assert_eq!(check.reason, reason);
            assert_eq!(check.after, Some(json!(visibility)));
        }

        capture.calls[0].arguments["title"] = json!("A different scenario");
        let mismatched = evaluate(&contract, &capture).unwrap();
        assert_eq!(mismatched.verdict, Verdict::Uncheckable);
        assert!(mismatched.checks.iter().all(|check| {
            check.reason == CheckReason::ScenarioMismatch && check.after.is_none()
        }));
    }
}

#[test]
fn rejects_numeric_inputs_that_would_round_to_a_different_effect() {
    let contract_template = serde_json::to_string(&visibility_contract()).unwrap();
    let observation_template =
        serde_json::to_string(&observations(json!([visibility_after("private")]))).unwrap();
    for ambiguous in ["18446744073709551617", "0.5000000000000000001", "1e-999"] {
        let contract_input = contract_template.replace("\"Review\"", ambiguous);
        let observation_input = observation_template.replace("\"private\"", ambiguous);
        assert!(Contract::parse(&contract_input).is_err(), "{ambiguous}");
        assert!(
            Observations::parse(&observation_input).is_err(),
            "{ambiguous}"
        );
    }
    for exact in ["18446744073709551615", "0.5000", "5e-1", "0e-12"] {
        let contract_input = contract_template.replace("\"Review\"", exact);
        let observation_input = observation_template.replace("\"private\"", exact);
        assert!(Contract::parse(&contract_input).is_ok(), "{exact}");
        assert!(Observations::parse(&observation_input).is_ok(), "{exact}");
    }
}
