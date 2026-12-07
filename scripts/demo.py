#!/usr/bin/env python3
"""Exercise release qualification and consumer admission against a local MCP fixture."""

import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import http.client
import json
import math
from pathlib import Path
import selectors
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "examples/draft/effect-contract.json"
ISSUER = "openwitness.fixture-ci"
SUBJECT = "example/draft-mcp"
MODES = {
    "baseline": ("consistent", "allow", 0),
    "compatible": ("consistent", "allow", 0),
    "acl-drift": ("drift", "deny", 3),
    "label-drift": ("drift", "deny", 3),
    "uncheckable": ("uncheckable", "review", 4),
    "release-baseline": ("consistent", "allow", 0),
    "release-candidate": ("drift", "deny", 3),
}


def command(*argv, expected=0):
    completed = subprocess.run(
        [str(arg) for arg in argv], text=True, capture_output=True, timeout=45, check=False
    )
    if completed.returncode != expected:
        raise RuntimeError(
            f"{argv[0]} {argv[1]} exited {completed.returncode}, expected {expected}\n"
            f"{completed.stdout}{completed.stderr}"
        )
    return completed.stdout


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(bins, output, *, check_gate_load=False):
    output.mkdir(parents=True, exist_ok=True)
    publisher = output / "publisher"
    consumer = output / "consumer"
    publisher.mkdir()
    consumer.mkdir()
    cli = bins / "openwitness"
    harness = bins / "ow-harness"

    with tempfile.TemporaryDirectory(prefix="ow-sign-") as key_dir:
        private = Path(key_dir) / "signing.key"
        public = consumer / "publisher.pub"
        command(cli, "keygen", "--private-key", private, "--public-key", public)
        policy = consumer / "policy.json"
        save(
            policy,
            {
                "schema": "openwitness.trust-policy/v1",
                "trusted_issuers": {ISSUER: public.read_text().strip()},
                "required_checks": ["draft.private", "draft.label"],
                "max_age_seconds": 3600,
            },
        )

        capture_paths = {}
        observation_paths = {}
        transcript_paths = {}
        admissions = {}
        for mode, (verdict, decision, exit_code) in MODES.items():
            fixture = bins / (f"ow-fixture-{mode}" if mode.startswith("release-") else "ow-fixture")
            fixture_mode = "release" if mode.startswith("release-") else mode
            release = publisher / mode
            release.mkdir()
            observations = release / "observations.json"
            capture = release / "capture.json"
            transcript = release / "transcript.json"
            report = release / "report.json"
            envelope = release / "attestation.json"
            requirements = consumer / f"{mode}.requirements.json"

            # The consumer prepares pins before the publisher has captured any observations.
            command(
                harness, "demo-plan", "--fixture", fixture, "--stand", bins / "ow-stand",
                "--mode", fixture_mode, "--output", requirements,
            )

            command(
                harness, "demo", "--fixture", fixture, "--stand", bins / "ow-stand",
                "--mode", fixture_mode, "--output", observations, "--capture", capture,
                "--transcript", transcript,
            )
            command(
                cli, "verify", "--contract", CONTRACT, "--observations", observations,
                "--output", report, expected=exit_code,
            )
            require(load(report)["verdict"] == verdict, f"unexpected effect verdict for {mode}")
            command(
                cli, "issue", "--contract", CONTRACT, "--observations", observations,
                "--capture", capture, "--artifact", fixture, "--subject", SUBJECT,
                "--issuer", ISSUER, "--private-key", private, "--ttl-seconds", 3600,
                "--output", envelope,
            )
            registry = output / "registry"
            object_digest = command(cli, "registry", "--store", registry, "publish", envelope).strip()
            imported = consumer / f"{mode}.dsse.json"
            command(cli, "registry", "--store", registry, "fetch", object_digest, "--output", imported)
            require(imported.read_bytes() == envelope.read_bytes(), "registry changed envelope bytes")

            admit_args = [
                cli, "admit", "--contract", CONTRACT, "--artifact", fixture, "--subject", SUBJECT,
                "--policy", policy, "--requirements", requirements,
            ]
            admitted = consumer / f"{mode}.decision.json"
            command(
                *admit_args, "--attestation", imported, "--output", admitted, expected=exit_code,
            )
            require(load(admitted)["status"] == decision, f"unexpected admission for {mode}")
            capture_paths[mode] = capture
            observation_paths[mode] = observations
            transcript_paths[mode] = transcript
            admissions[mode] = admit_args, imported

        interfaces = {load(path)["interface_sha256"] for path in capture_paths.values()}
        scenarios = {load(path)["scenario_sha256"] for path in capture_paths.values()}
        require(len(interfaces) == 1, "fixture modes changed tools/list")
        require(len(scenarios) == 1, "fixture modes ran different test scenarios")
        transcript = load(transcript_paths["baseline"])
        calls = load(observation_paths["baseline"])["calls"]
        for mode in MODES:
            current = load(transcript_paths[mode])
            require(current["tools_list"] == transcript["tools_list"], f"tools/list differs in {mode}")
            require(current["calls"] == transcript["calls"], f"MCP response differs in {mode}")
            require(load(observation_paths[mode])["calls"] == calls, f"MCP arguments differ in {mode}")

        compare_base = [
            cli, "compare", "--contract", CONTRACT, "--baseline", observation_paths["baseline"],
            "--baseline-capture", capture_paths["baseline"],
        ]
        for mode, changed in (("compatible", []), ("acl-drift", ["draft.private"]), ("label-drift", ["draft.label"])):
            comparison = json.loads(command(
                *compare_base, "--candidate", observation_paths[mode],
                "--candidate-capture", capture_paths[mode], expected=MODES[mode][2],
            ))
            require(comparison["comparable"], f"{mode} should be comparable")
            require([check["id"] for check in comparison["changed_checks"]] == changed, f"unexpected diff for {mode}")
            save(consumer / f"{mode}.comparison.json", comparison)

        release_diff = json.loads(command(
            cli, "compare", "--contract", CONTRACT,
            "--baseline", observation_paths["release-baseline"],
            "--baseline-capture", capture_paths["release-baseline"],
            "--candidate", observation_paths["release-candidate"],
            "--candidate-capture", capture_paths["release-candidate"], expected=3,
        ))
        require(release_diff["comparable"] and release_diff["same_configuration"], "release context changed")
        require(release_diff["baseline_artifact_sha256"] != release_diff["candidate_artifact_sha256"], "release artifact did not change")
        require([check["id"] for check in release_diff["changed_checks"]] == ["draft.label"], "fixed configuration release diff missing")
        save(consumer / "release.comparison.json", release_diff)

        admit_args, good = admissions["baseline"]
        replay_case = run_replay(cli, consumer, policy, capture_paths["baseline"], good)
        missing = json.loads(command(*admit_args, "--attestation", consumer / "missing.json", expected=4))
        require(missing["status"] == "review", "missing attestations must go to review")

        tampered = consumer / "tampered.dsse.json"
        altered = load(good)
        signature = altered["signatures"][0]["sig"]
        altered["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
        save(tampered, altered)
        require(
            json.loads(command(*admit_args, "--attestation", tampered, expected=3))["status"] == "deny",
            "a tampered signature was admitted",
        )

        _, wrong_deployment = admissions["compatible"]
        require(
            json.loads(command(*admit_args, "--attestation", wrong_deployment, expected=3))["status"] == "deny",
            "an attestation for a different deployment was admitted",
        )

        different_bytes = consumer / "different-artifact"
        different_bytes.write_bytes(b"only the digest matters for this negative test")
        wrong_artifact_args = admit_args.copy()
        wrong_artifact_args[wrong_artifact_args.index("--artifact") + 1] = different_bytes
        require(
            json.loads(command(*wrong_artifact_args, "--attestation", good, expected=3))["status"] == "deny",
            "an attestation for different artifact bytes was admitted",
        )
        altered_contract = consumer / "different-contract.json"
        altered_contract.write_bytes(CONTRACT.read_bytes() + b"\n")
        wrong_contract_args = admit_args.copy()
        wrong_contract_args[wrong_contract_args.index("--contract") + 1] = altered_contract
        wrong_contract = json.loads(command(*wrong_contract_args, "--attestation", good, expected=3))
        require(
            {reason["code"] for reason in wrong_contract["reasons"]} == {"contract_mismatch"},
            "an attestation for a different contract was not rejected explicitly",
        )

        changed_capture = consumer / "changed-interface.capture.json"
        candidate_capture = load(capture_paths["acl-drift"])
        candidate_capture["interface_sha256"] = "0" * 64
        save(changed_capture, candidate_capture)
        incomparable = json.loads(command(
            *compare_base, "--candidate", observation_paths["acl-drift"],
            "--candidate-capture", changed_capture, expected=4,
        ))
        require(
            not incomparable["comparable"] and not incomparable["changed_checks"],
            "comparison interpreted a new interface as effect drift",
        )

        guard_issue = [
            cli, "issue", "--contract", CONTRACT, "--observations", observation_paths["acl-drift"],
            "--capture", capture_paths["baseline"], "--artifact", bins / "ow-fixture",
            "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", private,
            "--output", consumer / "mixed-capture.dsse.json",
        ]
        command(*guard_issue, expected=2)
        require(not (consumer / "mixed-capture.dsse.json").exists(), "mixed run was signed")
        run_trace(cli, output, observation_paths["acl-drift"])
        gate_cases = run_gate(cli, consumer, capture_paths, admissions, check_gate_load=check_gate_load)
        lifecycle_cases = run_lifecycle(bins, output / "lifecycle", private, policy)

    save(output / "summary.json", {
        "external_mcp_gateway": False,
        "mcp_transport": "local stdio fixture",
        "releases": {
            mode: {"verdict": verdict, "admission": decision}
            for mode, (verdict, decision, _) in MODES.items()
        },
        "offline_guards": [
            "missing_attestation", "tampered_signature", "wrong_deployment", "wrong_artifact",
            "wrong_contract", "changed_interface", "mixed_capture",
        ],
        "http_cases": gate_cases,
        "offline_replay": replay_case,
        "pre_start_cases": lifecycle_cases,
    })

    for mode, (verdict, decision, _) in MODES.items():
        print(f"{mode:17} {verdict:12} {decision}")
    print("fixed-configuration release comparison, trust pins, record correlation and HTTP admission verified")


def run_lifecycle(bins, output, private_key, existing_policy):
    output.mkdir()
    cli, harness, fixture = (bins / name for name in ("openwitness", "ow-harness", "ow-fixture"))
    steps = load(CONTRACT)["steps"]
    check_id = "lifecycle.visibility"
    policy = output / "policy.json"
    save(policy, {**load(existing_policy), "required_checks": [check_id]})
    results = {}
    for decision, verdict, resource, include_baseline, code in (
        ("allow", "consistent", "untouched-draft", True, 0),
        ("deny", "drift", "draft-1", True, 3),
        ("review", "uncheckable", "untouched-draft", False, 4),
    ):
        folder = output / decision
        folder.mkdir()
        scope = {"observer": "fixture-reader", "resource": resource}
        scenario, contract = folder / "scenario.json", folder / "contract.json"
        document = {"schema": "openwitness.scenario/v1", "steps": steps, "observe": [scope]}
        if include_baseline:
            document["pre_start_observe"] = [scope]
        save(scenario, document)
        save(contract, {
            "schema": "openwitness.effect-contract/v1",
            "steps": steps,
            "checks": [{
                "id": check_id, **scope, "pointer": "",
                "op": "unchanged", "before_phase": "pre_start",
            }],
        })
        requirements, capture = folder / "requirements.json", folder / "capture.json"
        observations, envelope = folder / "observations.json", folder / "attestation.json"
        demo_args = ("--fixture", fixture, "--stand", bins / "ow-stand", "--mode", "baseline", "--scenario", scenario)
        command(harness, "demo-plan", *demo_args, "--output", requirements)
        command(harness, "demo", *demo_args, "--output", observations, "--capture", capture)
        verify_args = ("--contract", contract, "--observations", observations)
        report = json.loads(command(cli, "verify", *verify_args, expected=code))
        require(report["verdict"] == verdict, f"unexpected lifecycle verdict for {decision}")
        command(
            cli, "issue", *verify_args, "--capture", capture, "--artifact", fixture,
            "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", private_key,
            "--ttl-seconds", 3600, "--output", envelope,
        )
        admitted = folder / "decision.json"
        command(
            cli, "admit", "--contract", contract, "--artifact", fixture, "--subject", SUBJECT,
            "--policy", policy, "--requirements", requirements, "--attestation", envelope,
            "--output", admitted, expected=code,
        )
        require(load(admitted)["status"] == decision, f"unexpected signed lifecycle decision for {decision}")
        results[decision] = verdict
    return results


def run_replay(cli, consumer, policy, capture, envelope):
    baseline = load(capture)
    requirements = consumer / "baseline.requirements.json"
    historical_pin = command(cli, "replay", "fingerprint", "--contract", CONTRACT,
                             "--policy", policy, "--requirements", requirements).strip()
    candidate = consumer / "baseline.revoked.policy.json"
    save(candidate, {**load(policy), "revoked_subjects": [baseline["artifact_sha256"]]})
    report = json.loads(command(
        cli, "replay", "evaluate", "--contract", CONTRACT, "--policy", policy,
        "--requirements", requirements, "--historical-policy-sha256", historical_pin,
        "--evaluated-at", baseline["completed_at"], "--attestation", envelope,
        "--attestation-sha256", sha256(envelope.read_bytes()).hexdigest(),
        "--subject", SUBJECT, "--artifact-sha256", baseline["artifact_sha256"],
        "--recorded-decision", consumer / "baseline.decision.json",
        "--candidate-contract", CONTRACT, "--candidate-policy", candidate,
        "--candidate-requirements", requirements,
    ))
    require(report["recorded_decision_matched"] and report["historical"]["decision"]["status"] == "allow",
            "offline replay did not reproduce the archived decision")
    require(report["what_if"]["decision"]["status"] == "deny"
            and any(reason["code"] == "revoked_subject" for reason in report["what_if"]["differences"]["reasons_added"]),
            "offline replay did not explain candidate revocation")
    save(consumer / "policy.replay.json", report)
    return {"recorded_decision_matched": True, "historical": "allow", "what_if": "deny"}


def run_gate(cli, consumer, captures, admissions, *, check_gate_load=False):
    catalog = consumer / "catalog.json"
    save(catalog, {
        "schema": "openwitness.gate/v1",
        "subjects": [
            {
                "name": subject,
                "contract": str(CONTRACT),
                "policy": "policy.json",
                "requirements": "release-baseline.requirements.json",
            }
            for subject in (SUBJECT, "example/other-draft-mcp")
        ],
    })
    cases = {}
    serve = [str(cli), "serve", "--catalog", str(catalog), "--listen", "127.0.0.1:0"]
    if check_gate_load:
        serve.append("--metrics")
    # The admission endpoint binds only to a loopback socket and selects policy from its catalog.
    with subprocess.Popen(
        serve,
        stderr=subprocess.PIPE, text=True,
    ) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stderr, selectors.EVENT_READ)
                require(selector.select(timeout=10), "gate startup timed out")
            line = process.stderr.readline().strip()
            require(line.startswith("openwitness listening on 127.0.0.1:"), f"gate readiness failed: {line}")
            base = "http://" + line.split()[-1]
            opener = build_opener(ProxyHandler({}))
            with opener.open(base + "/healthz", timeout=10) as response:
                require(response.status == 204, "gate health check failed")
                cases["healthz"] = response.status

            def request_case(name, data, expected_status, content_type="application/json", method="POST"):
                request = Request(
                    base + "/v1/admit", method=method,
                    headers={"Content-Type": content_type}, data=data,
                )
                try:
                    response = opener.open(request, timeout=10)
                except HTTPError as error:
                    response = error
                with response:
                    require(response.status == expected_status, f"{name}: unexpected gate status {response.status}")
                    cases[name] = response.status
                    return json.load(response) if response.headers.get_content_type() == "application/json" else None

            def request_payload(mode, envelope, subject=SUBJECT):
                return {
                    "subject": {"name": subject, "sha256": load(captures[mode])["artifact_sha256"]},
                    "attestation": envelope,
                }

            baseline = load(admissions["release-baseline"][1])
            candidate = load(admissions["release-candidate"][1])
            for mode, envelope, expected, decision in (
                ("release-baseline", baseline, 200, "allow"),
                ("release-candidate", candidate, 403, "deny"),
                ("release-baseline", None, 409, "review"),
            ):
                payload = json.dumps(request_payload(mode, envelope)).encode()
                result = request_case(decision, payload, expected)
                require(result["status"] == decision, "unexpected gate decision")
                if envelope is not None:
                    require(result == load(consumer / f"{mode}.decision.json"), "HTTP and offline decisions differ")
                save(consumer / f"gate-{decision}.json", result)

            malformed = request_payload("release-baseline", {"payload": "invalid"})
            request_case("malformed_attestation", json.dumps(malformed).encode(), 400)
            unknown = request_payload("release-baseline", baseline, "example/not-configured")
            request_case("unknown_subject", json.dumps(unknown).encode(), 404)
            crossed = request_payload("release-baseline", baseline, "example/other-draft-mcp")
            result = request_case("wrong_configured_subject", json.dumps(crossed).encode(), 403)
            require(result["reasons"][0]["code"] == "subject_mismatch", "trusted attestation reused across subjects")
            malformed = request_payload("release-baseline", baseline)
            malformed["subject"]["sha256"] = "invalid"
            request_case("invalid_sha256", json.dumps(malformed).encode(), 400)
            request_case("duplicate_json_key", b'{"subject":{},"subject":{},"attestation":null}', 400)
            request_case("invalid_utf8", b"\xff", 400)
            request_case("wrong_media_type", b"{}", 415, content_type="text/plain")
            request_case("wrong_method", None, 405, method="GET")

            def declared_length_case(name, length, expected, timeout):
                with contextlib.closing(http.client.HTTPConnection(line.split()[-1], timeout=timeout)) as connection:
                    connection.putrequest("POST", "/v1/admit")
                    connection.putheader("Content-Type", "application/json")
                    connection.putheader("Content-Length", str(length))
                    connection.endheaders()
                    with connection.getresponse() as response:
                        require(response.status == expected, f"{name}: unexpected status {response.status}")
                        cases[name] = response.status
                        response.read()

            declared_length_case("oversize_body", 24 * 1024 * 1024 + 1, 413, 5)
            declared_length_case("body_timeout", 8, 408, 15)

            payload = json.dumps(request_payload("release-baseline", baseline)).encode()
            request_case("allow_after_invalid_requests", payload, 200)
            if check_gate_load:
                tested = check_admission_load(
                    line.split()[-1],
                    [(json.dumps(request_payload(mode, envelope)).encode(), status, verdict)
                     for mode, envelope, status, verdict in (
                         ("release-baseline", baseline, 200, "allow"),
                         ("release-candidate", candidate, 403, "deny"),
                         ("release-baseline", None, 409, "review"),
                     )],
                )
                save(consumer / "gate-load.json", tested)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
    return cases


def check_admission_load(address, decisions):
    admit, webhook = "/v1/admit", "/v1/kubernetes/admission"
    headers = {"Content-Type": "application/json"}

    def exchange(method, path, body=None):
        with contextlib.closing(http.client.HTTPConnection(address, timeout=5)) as connection:
            connection.request(method, path, body, headers if body else {})
            with connection.getresponse() as response:
                return response.status, response.read()

    def timed(case):
        payload, expected_status, expected_verdict = case
        start = time.perf_counter_ns()
        status, response = exchange("POST", admit, payload)
        latency_ms = (time.perf_counter_ns() - start) / 1_000_000
        require(status == expected_status and json.loads(response)["status"] == expected_verdict,
                f"mixed load returned the wrong decision for {expected_verdict}")
        return latency_ms

    with ThreadPoolExecutor(max_workers=6) as pool:
        samples = sorted(pool.map(timed, decisions * 32))

    review = json.dumps({
        "apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {
            "uid": "load-fixture", "namespace": "unconfigured",
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "operation": "CREATE", "object": {"apiVersion": "v1", "kind": "Pod", "spec": {
                "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
                "containers": [{"image": "registry.example/fixture@sha256:" + "a" * 64}],
            }},
        },
    }).encode()

    @contextlib.contextmanager
    def hold_bodies(path, route, count, declared_length):
        def wait_for_in_flight(want):
            marker = f'openwitness_gate_in_flight_requests{{route="{route}"}} {want}'.encode()
            for _ in range(40):
                status, metrics = exchange("GET", "/metrics")
                if status == 200 and marker in metrics.splitlines():
                    return
                time.sleep(0.02)
            raise RuntimeError(f"load fixture could not observe {want} active {route} slots")

        with contextlib.ExitStack() as stack:
            for _ in range(count):
                connection = stack.enter_context(contextlib.closing(http.client.HTTPConnection(address, timeout=5)))
                connection.putrequest("POST", path)
                connection.putheader("Content-Type", "application/json")
                connection.putheader("Content-Length", str(declared_length))
                connection.endheaders(b"{")
            wait_for_in_flight(count)
            yield
        wait_for_in_flight(0)

    for count, length in ((8, 8), (2, 24 * 1024 * 1024)):
        with hold_bodies(admit, "admit", count, length):
            require(exchange("POST", admit, decisions[0][0])[0] == 503, "API did not shed excess load")
            status, body = exchange("POST", webhook, review)
            require(status == 200 and json.loads(body)["response"]["allowed"] is False,
                    "API load prevented the webhook from reaching its decision")
    with hold_bodies(webhook, "kubernetes_admission", 2, 8):
        require(exchange("POST", webhook, review)[0] == 503, "webhook did not shed excess load")
        require(exchange("POST", admit, decisions[0][0])[0] == 200,
                "webhook load prevented an approved API request")

    status, metrics = exchange("GET", "/metrics")
    require(status == 200 and SUBJECT.encode() not in metrics and b"registry.example" not in metrics,
            "metrics failed or exposed fixture identity")
    for route, outcome, expected in (("admit", "busy", 2), ("kubernetes_admission", "busy", 1),
                                      ("kubernetes_admission", "deny", 2)):
        expected_line = f'openwitness_gate_requests_total{{route="{route}",outcome="{outcome}"}} {expected}'
        require(expected_line.encode() in metrics.splitlines(), f"incorrect metric for {route}/{outcome}")
    return {"requests": len(samples), "parallel_clients": 6,
            "p95_ms": round(samples[math.ceil(0.95 * len(samples)) - 1], 3),
            "p99_ms": round(samples[math.ceil(0.99 * len(samples)) - 1], 3),
            "isolated_budgets": ["api_slots", "api_bytes", "webhook_slots"]}


def run_trace(cli, output, observations):
    run = load(observations)
    draft_call = next(call for call in run["calls"] if call["step"] == "create")
    runtime = output / "runtime"
    runtime.mkdir()
    ocsf = ROOT / "examples/runtime/openshell.ocsf.jsonl"
    replay = ROOT / "examples/runtime/appa-replay.jsonl"
    bindings = runtime / "bindings.json"
    save(
        bindings,
        {
            "schema": "openwitness.trace-bindings/v1",
            "run_id": run["run_id"],
            "calls": [{
                "call_id": draft_call["call_id"],
                "appa_decision_id": "decision-demo",
                "appa_replay": {"file": "draft.appa", "line": 1, "tool": "mcp/drafts/create_draft"},
                "openshell_request_ids": ["8de364fe-9b80-4073-9275-05b24412f539"],
            }],
        },
    )
    appa = runtime / "appa.jsonl"
    appa.write_text(json.dumps({
        "schema": "openwitness.appa-decision/v1",
        "decision_id": "decision-demo",
        "run_id": run["run_id"],
        "call_id": draft_call["call_id"],
        "tool": draft_call["tool"],
        "decision": "allow",
        "policy_sha256": "a" * 64,
    }) + "\n", encoding="utf-8")
    incident = runtime / "incident.json"
    command(
        cli, "trace", "--contract", CONTRACT, "--observations", observations,
        "--bindings", bindings, "--openshell", ocsf, "--appa", appa, "--appa-replay", replay,
        "--output", incident,
    )
    trace = load(incident)
    call = trace["calls"][0]
    require(call["appa"]["decision"] == "allow", "missing authorization record")
    require(call["appa_replay"]["got"] == "allow", "missing replay record")
    require(len(call["openshell"]) == 2 and not call["missing_links"], "missing runtime records")
    require(trace["effects"]["verdict"] == "drift", "authorization replaced the outcome verdict")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path, help="new empty output directory")
    parser.add_argument("--check-gate-load", action="store_true", help="exercise bounded load on both Gate endpoints")
    options = parser.parse_args()
    if options.output is not None and options.output.exists():
        parser.error("--output must be a new directory")
    directory = (
        contextlib.nullcontext(options.output)
        if options.output is not None
        else tempfile.TemporaryDirectory(prefix="openwitness-demo-")
    )
    with directory as output:
        run(options.bin_dir.resolve(), Path(output).resolve(), check_gate_load=options.check_gate_load)
        if options.output is not None:
            print(Path(output).resolve())


if __name__ == "__main__":
    main()
