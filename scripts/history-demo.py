#!/usr/bin/env python3
"""Verify history admission through local MCP and a disposable PostgreSQL fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
import time
from urllib.parse import unquote, urlsplit

import demo


def load_fixture(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dispatch = load_fixture("dispatch_demo", Path(__file__).with_name("dispatch-demo.py"))
dispatch_peer = load_fixture("dispatch_peer", dispatch.FIXTURE)

ISSUER = "fixture-history-observer"
SUBJECT = "example/history-mcp"
CHECKS = ("history-acl", "history-coverage", "history-attribution")
EXIT_CODES = {"allow": 0, "review": 4, "deny": 3}


class PostgresFixture:
    def __init__(self, executable, *, urls=None):
        self.executable = executable
        self.urls = {}
        self.secrets = set()
        for role in ("admin", "observer", "writer"):
            name = f"OW_HISTORY_{role.upper()}_DATABASE_URL"
            url = os.environ.pop(name, "") if urls is None else urls[role]
            demo.require(url, f"{name} must identify the disposable local PostgreSQL database")
            self.urls[role] = url
            self.secrets.add(url)
            if url.startswith(("postgres://", "postgresql://")):
                password = urlsplit(url).password
                if password:
                    self.secrets.update((password, unquote(password)))

    def environment(self, role):
        return {"OW_HISTORY_DATABASE_URL": self.urls[role]}

    def check_secrets(self, content):
        demo.require(not any(secret.encode() in content for secret in self.secrets),
                     "a PostgreSQL fixture process exposed credentials")

    def command(self, operation, *args, role="observer"):
        result = subprocess.run(
            [str(self.executable), operation, *args], env=self.environment(role),
            capture_output=True, timeout=30, check=False,
        )
        self.check_secrets(result.stdout + result.stderr)
        demo.require(result.returncode == 0,
                     f"ow-stand {operation} failed: {result.stderr.decode(errors='replace')}")
        return json.loads(result.stdout)

    @contextmanager
    def serve(self):
        with tempfile.TemporaryFile() as errors, subprocess.Popen(
            [str(self.executable), "serve-history"], env=self.environment("writer"),
            stdout=subprocess.PIPE, stderr=errors,
        ) as child:
            try:
                line = bytearray()
                expires = time.monotonic() + 8
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    while not line.endswith(b"\n"):
                        remaining = expires - time.monotonic()
                        demo.require(remaining > 0 and selector.select(remaining),
                                     "PostgreSQL stand did not become ready")
                        chunk = os.read(child.stdout.fileno(), 4096)
                        demo.require(chunk, "PostgreSQL stand exited before readiness")
                        line.extend(chunk)
                        demo.require(len(line) <= 65536, "oversized PostgreSQL stand readiness")
                self.check_secrets(line)
                yield json.loads(line)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
                errors.seek(0)
                self.check_secrets(errors.read())


class HistoryRun:
    def __init__(self, db, cli, output, private_key, trust, case, source_id):
        self.db = db
        self.cli = cli
        self.output = output
        self.key = private_key
        self.trust = trust
        self.case = case
        self.window = f"window-{case.name}"
        self.scope = case.plan()
        self.permit = case.permit(self.scope)
        self.contract = case.work / "history-contract.json"
        demo.save(self.contract, {
            "schema": "openwitness.history-contract/v1",
            "source_id": source_id,
            "window_id": self.window,
            "run_id": case.name,
            "expected_label": dispatch.MUTATION["label"],
            "max_window_seconds": 60,
        })

    def open(self):
        self.db.command("history-open", "--window-id", self.window, "--run-id", self.case.name,
                        "--artifact-sha256", self.scope["artifact_sha256"])

    def close(self):
        history = self.db.command("history-close", "--window-id", self.window)
        reread = self.db.command("history-read", "--window-id", self.window)
        demo.require(history == reread, "history changed after the observer closed its window")
        demo.require(history["schema"] == "openwitness.change-history/v1"
                     and history["window_id"] == self.window
                     and history["run_id"] == self.case.name
                     and history["artifact_sha256"] == self.scope["artifact_sha256"],
                     "unexpected binding in PostgreSQL history")
        return history

    def decision(self, name, status, *, history=None, checks=None, missing_file=False):
        result_file = self.case.work / f"{name}.decision.json"
        args = [
            self.cli, "history", "admit", "--contract", self.contract, "--policy", self.trust,
            "--subject", SUBJECT, "--artifact-sha256", self.scope["artifact_sha256"],
            "--store", self.case.store, "--call-id", "1", "--output", result_file,
        ]
        if history is not None:
            history_file = self.case.work / f"{name}.history.json"
            envelope = self.case.work / f"{name}.attestation.json"
            demo.save(history_file, history)
            demo.command(
                self.cli, "history", "attest", "--contract", self.contract, "--history", history_file,
                "--artifact", self.case.cli if self.case.connector else self.case.peer,
                "--subject", SUBJECT, "--issuer", ISSUER,
                "--private-key", self.key, "--output", envelope,
            )
            args.extend(("--attestation", envelope))
        elif missing_file:
            args.extend(("--attestation", self.case.work / f"{name}.attestation.json"))
        demo.command(*args, expected=EXIT_CODES[status])
        report = demo.load(result_file)
        demo.require(
            report["schema"] == "openwitness.admission-decision/v1" and report["status"] == status
            and report["subject"] == {"name": SUBJECT, "sha256": self.scope["artifact_sha256"]},
            f"{name}: wrong history admission decision or subject",
        )
        if checks is not None:
            actual = {check["id"]: check["status"] for check in report["checks"]}
            demo.require(all(actual.get(check) == outcome for check, outcome in checks.items()),
                         f"{name}: unexpected history checks: {actual}")
        self.output[name] = status


def write_visibility(case, visibility):
    readiness = case.attribution
    reply = dispatch_peer.stand_request(
        readiness["address"], readiness["writer_token"],
        {"kind": "set_visibility", "visibility": visibility},
    )
    demo.require(reply.get("status") == "written", "independent visibility mutation was rejected")


def change_during_call(case):
    marker = case.work / "attribution-call-entered"
    expires = time.monotonic() + 8
    while not marker.exists():
        if time.monotonic() >= expires:
            raise TimeoutError("the guarded MCP call never started")
        time.sleep(0.01)
    write_visibility(case, "team")
    write_visibility(case, "private")
    (case.work / "attribution-foreign-write-done").touch(exist_ok=False)


def final_state(history):
    return history["end"]["label"], history["end"]["visibility"]


def check_reserved_environment(case):
    path = case.work / "denied-plan.json"
    names = [
        "OW_HISTORY_DATABASE_URL", "OW_HISTORY_ADMIN_DATABASE_URL",
        "OW_HISTORY_WRITER_DATABASE_URL", "OW_HISTORY_OBSERVER_DATABASE_URL",
        "OW_HISTORY_RECIPIENT_ADDR", "OW_HISTORY_RECIPIENT_TOKEN",
    ]
    marker = "reserved-history-credential-fixture"
    for flag in ("--env", "--observer-env"):
        for name in names:
            result = subprocess.run(
                [
                    *map(str, case.command("guard-plan", path)), "--principal", dispatch.PRINCIPAL,
                    "--dispatch-policy", str(case.policy), flag, name, *map(str, case.launcher()),
                ],
                env=dict(os.environ, **{name: marker}), capture_output=True, text=True, timeout=10,
            )
            demo.require(
                result.returncode == 1 and f"{name} cannot be forwarded" in result.stderr
                and marker not in result.stdout + result.stderr and not path.exists(),
                "guard-plan accepted or exposed a reserved recipient or database setting",
            )


def expect_contiguous(history):
    start = history["start"]["revision"]
    events = history["events"]
    demo.require(
        not history["truncated"] and len(events) == history["end"]["revision"] - start
        and all(row["revision"] == expected for expected, row in enumerate(events, start + 1)),
        "PostgreSQL history lost or reordered revisions",
    )


def mcp_result(case):
    transcript = demo.load(case.work / "observations-transcript.json")
    [call] = transcript["calls"]
    return call["response"]["result"]


def idempotency_report(run, outcome, disposition, verdict="confirmed"):
    case = run.case
    report = json.loads(dispatch.fixture_command(
        case.reconciliation_command(), case.attribution, role="reader",
    ))
    observation = report["observation"]
    binding = observation["idempotency"]
    receipt = observation["receipt"]
    expected = run.scope["business_operation"]
    demo.require(
        report["transport_outcome"] == outcome and report["verdict"] == verdict
        and binding["disposition"] == disposition and receipt is not None
        and all(binding["key"][field] == expected[field] for field in ("tenant", "id", "source_id"))
        and (receipt["intent_sha256"] == report["intent_sha256"]) == (disposition == "applied"),
        f"{case.name}: inconsistent idempotency observation",
    )
    demo.save(case.work / "idempotency-report.json", report)
    case.assert_no_credentials()
    return report


def assert_one_record(run, report):
    history = run.close()
    expect_contiguous(history)
    [entry] = history["events"]
    observation = report["observation"]
    receipt = observation["receipt"]
    demo.require(
        history["end"]["revision"] == observation["revision"] == receipt["revision"]
        and entry["revision"] == receipt["revision"]
        and entry["intent_sha256"] == receipt["intent_sha256"]
        and entry["label"] == receipt["mutation"]["label"],
        "PostgreSQL history does not contain the original committed operation",
    )
    demo.save(run.case.work / "committed-history.json", history)
    return history


def release_concurrent_calls(*runs):
    deadline = time.monotonic() + 8
    while not all((run.case.work / "attribution-call-entered").exists() for run in runs):
        if time.monotonic() >= deadline:
            raise TimeoutError("both guarded MCP calls did not reach the shared barrier")
        time.sleep(0.01)
    for run in runs:
        (run.case.work / "attribution-foreign-write-done").touch(exist_ok=False)


def verify_idempotency(db, first_stand, second_stand, prepare, source_id):
    demo.require(first_stand["epoch"] != second_stand["epoch"]
                 and first_stand["address"] != second_stand["address"], "replicas must be distinct processes")
    tenant, operation_id = "fixture-tenant", "restore-label"
    key = (tenant, operation_id, source_id)
    lost = prepare("idempotency-lost", first_stand, "attribution-disconnect", business_operation=key)
    retry = prepare("idempotency-retry", second_stand, "attribution", business_operation=key)
    demo.require(
        lost.scope["run_id"] != retry.scope["run_id"]
        and lost.scope["artifact_sha256"] == retry.scope["artifact_sha256"]
        and lost.scope["business_operation"] == retry.scope["business_operation"],
        "idempotency retry changed the business operation or reused the original run ID",
    )
    lost.open()
    lost.case.dispatch(lost.permit, expected_error="MCP server closed its stdout")
    initial_receipt = lost.case.receipt()
    original = idempotency_report(lost, "unknown", "applied")
    retry.open()
    retry.case.dispatch(retry.permit)
    replay = idempotency_report(retry, "succeeded", "reused")
    original_observation = original["observation"]
    retry_observation = replay["observation"]
    demo.require(
        original_observation["receipt"] == retry_observation["receipt"]
        and original_observation["idempotency"]["key"] == retry_observation["idempotency"]["key"]
        and original["intent_sha256"] != replay["intent_sha256"]
        and retry_observation["revision"] == original_observation["revision"]
        and mcp_result(retry.case)["structuredContent"] == {
            "status": "reused", "receipt": original_observation["receipt"],
        }
        and lost.case.receipt() == initial_receipt and initial_receipt["outcome"] == "unknown",
        "a fresh run changed the original commit receipt, revision or lost transport outcome",
    )
    assert_one_record(lost, original)
    replay_window = retry.close()
    demo.require(
        replay_window["start"] == replay_window["end"] and not replay_window["events"],
        "reusing a result was incorrectly published as a new history event",
    )
    retry.decision(
        "idempotency-retry-is-not-a-new-effect", "review", history=replay_window,
        checks={"history-coverage": "consistent", "history-attribution": "uncheckable"},
    )

    conflict = prepare(
        "idempotency-conflict", second_stand, "attribution", business_operation=key,
        mutation={"id": "fixture", "label": "changed"},
    )
    conflict.open()
    conflict.case.dispatch(conflict.permit)
    denied = mcp_result(conflict.case)
    conflict_window = conflict.close()
    demo.require(
        denied["isError"] and denied["structuredContent"] == {"status": "conflict"}
        and conflict.case.receipt()["outcome"] == "failed"
        and conflict_window["start"] == conflict_window["end"] and not conflict_window["events"],
        "a conflicting request returned a prior receipt or modified the resource",
    )
    conflict.case.assert_no_credentials()

    changed_key = prepare("idempotency-changed-after-signing", first_stand, "attribution", business_operation=key)
    changed_key.open()
    changed_key.case.business_operation = (tenant, "different-key-after-signing", source_id)
    changed_key.case.dispatch(changed_key.permit, expected_error="dispatch authorization")
    unauthorized = changed_key.close()
    demo.require(
        unauthorized["start"] == unauthorized["end"] and not unauthorized["events"]
        and not any(changed_key.case.store.iterdir()),
        "altering the signed business operation reached dispatch or changed the resource",
    )
    changed_key.case.assert_no_credentials()

    wrong_source = prepare(
        "idempotency-wrong-source", first_stand, "attribution-interleave",
        business_operation=(tenant, "wrong-source", "f" * 64 if source_id == "0" * 64 else "0" * 64),
    )
    wrong_source.open()
    wrong_source.case.dispatch(
        wrong_source.permit, expected_error="stand rejected attribution for recorded dispatch intent",
    )
    misrouted = wrong_source.close()
    demo.require(
        not (wrong_source.case.work / "attribution-call-entered").exists()
        and wrong_source.case.receipt()["outcome"] == "unknown"
        and misrouted["start"] == misrouted["end"] and not misrouted["events"],
        "an operation pinned to a different PostgreSQL source changed state",
    )
    wrong_source.case.assert_no_credentials()

    for name, binding in (
        ("idempotency-new-operation", (tenant, "another-label-operation", source_id)),
        ("idempotency-other-tenant", ("another-tenant", operation_id, source_id)),
    ):
        independent = prepare(name, second_stand, "attribution", business_operation=binding)
        independent.open()
        independent.case.dispatch(independent.permit)
        assert_one_record(independent, idempotency_report(independent, "succeeded", "applied"))

    # Repeat the additive migration after committing rows, then reconcile the historical receipt.
    demo.require(db.command("history-upgrade", role="admin")["source_id"] == source_id,
                 "history upgrade changed the PostgreSQL source")
    historical = prepare("idempotency-historical-retry", second_stand, "attribution", business_operation=key)
    intervening = "change-by-another-writer"
    written = dispatch_peer.stand_request(second_stand["address"], second_stand["writer_token"], {
        "kind": "write", "mutation": {"id": "fixture", "label": intervening},
    })
    demo.require(written["status"] == "written", "later independent fixture write was rejected")
    historical.open()
    historical.case.dispatch(historical.permit)
    recovered = idempotency_report(historical, "succeeded", "reused", verdict="superseded")
    historical_window = historical.close()
    demo.require(
        recovered["observation"]["receipt"] == original_observation["receipt"]
        and recovered["observation"]["label"] == intervening
        and mcp_result(historical.case)["structuredContent"]["receipt"] == original_observation["receipt"]
        and historical_window["start"] == historical_window["end"] and not historical_window["events"],
        "a later revision or repeated migration replaced the historical receipt",
    )

    race_key = (tenant, "concurrent-label", source_id)
    left = prepare("idempotency-concurrent-left", first_stand, "attribution-interleave", business_operation=race_key)
    right = prepare("idempotency-concurrent-right", second_stand, "attribution-interleave", business_operation=race_key)
    left.open()
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run.case.dispatch, run.permit) for run in (left, right)]
        release_concurrent_calls(left, right)
        for future in futures:
            future.result(timeout=10)
    calls = [(run, mcp_result(run.case).get("structuredContent", {}).get("status")) for run in (left, right)]
    demo.require(sorted(status or "written" for _, status in calls) == ["reused", "written"],
                 "concurrent replicas did not return one write and one reused receipt")
    reports = [
        idempotency_report(run, "succeeded", status or "applied")
        for run, status in calls
    ]
    demo.require(
        reports[0]["observation"]["receipt"] == reports[1]["observation"]["receipt"]
        and reports[0]["intent_sha256"] != reports[1]["intent_sha256"],
        "the concurrent runs did not reconcile to the same committed operation",
    )
    assert_one_record(left, reports[0])

    return {
        "lost-reply-new-run-other-replica": "original-receipt-one-record",
        "same-operation-different-arguments": "conflict-without-write",
        "business-key-changed-after-signing": "rejected-before-dispatch",
        "wrong-source": "rejected-before-call",
        "new-operation-same-payload": "new-record",
        "another-tenant-same-operation": "new-record",
        "historical-retry-after-upgrade": "original-receipt-without-write",
        "concurrent-replicas": "one-write-one-reuse",
    }


def run(bins, output):
    output.mkdir(parents=True, exist_ok=True)
    db = PostgresFixture(bins / "ow-stand")
    cli = bins / "openwitness"
    source_id = db.command("history-init", role="admin")["source_id"]
    decisions = {}
    with tempfile.TemporaryDirectory(prefix="openwitness-history-keys-") as directory:
        scratch = Path(directory)
        dispatch_policy, authorizer = dispatch.create_policy(cli, scratch, output)
        private, public = scratch / "observer.key", output / "observer.pub"
        demo.command(cli, "keygen", "--private-key", private, "--public-key", public)
        trust = output / "history-trust.json"
        demo.save(trust, {
            "schema": "openwitness.trust-policy/v1",
            "trusted_issuers": {ISSUER: public.read_text().strip()},
            "required_checks": list(CHECKS),
            "max_age_seconds": 120,
        })

        def prepare(name, readiness, mode, **options):
            case = dispatch.setup_case(
                bins, output, name, dispatch_policy, authorizer, mode=mode, attribution=readiness,
                **options,
            )
            return HistoryRun(db, cli, decisions, private, trust, case, source_id)

        with db.serve() as stand:
            clean = prepare("clean", stand, "attribution")
            check_reserved_environment(clean.case)
            clean.open()
            invalid = dispatch_peer.stand_request(
                stand["address"], stand["writer_token"],
                {"kind": "write", "mutation": {"id": "fixture", "label": "invalid\0label"}},
            )
            demo.require(invalid["status"] == "rejected", "PostgreSQL fixture accepted an unsupported label")
            write_visibility(clean.case, "private")
            clean.case.dispatch(clean.permit)
            normal = clean.close()
            expect_contiguous(normal)
            demo.require(final_state(normal) == ("approved", "private"), "wrong clean final state")
            clean.decision("complete", "allow", history=normal,
                           checks={check: "consistent" for check in CHECKS})
            events = normal["events"]
            demo.require(len(events) == 2 and events[0]["intent_sha256"] is None
                         and events[1]["intent_sha256"] is not None, "wrong valid history records")
            clean.decision("missing-revision", "review", history={**normal, "events": events[1:]},
                           checks={"history-coverage": "uncheckable", "history-attribution": "consistent"})
            clean.decision("missing-attestation", "review")
            clean.decision("missing-attestation-file", "review", missing_file=True)

            changed = prepare("intermediate-change", stand, "attribution-interleave")
            changed.open()
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(change_during_call, changed.case)
                changed.case.dispatch(changed.permit)
                pending.result(timeout=10)
            bad = changed.close()
            expect_contiguous(bad)
            demo.require(final_state(bad) == final_state(normal)
                         and [row["visibility"] for row in bad["events"]] == ["team", "private", "private"],
                         "intermediate violation was not present in the authoritative history")
            changed.decision("restored-acl", "deny", history=bad, checks={"history-acl": "drift"})
            retained_violation = [bad["events"][0], bad["events"][2]]
            changed.decision("restored-acl-with-gap", "deny", history={**bad, "events": retained_violation},
                             checks={"history-acl": "drift", "history-coverage": "uncheckable"})

            capped = prepare("late-change", stand, "attribution")
            capped.open()
            for _ in range(257):
                write_visibility(capped.case, "private")
            write_visibility(capped.case, "team")
            write_visibility(capped.case, "private")
            capped.case.dispatch(capped.permit)
            limited = capped.close()
            demo.require(
                limited["truncated"] and len(limited["events"]) == 256
                and limited["end"]["revision"] - limited["start"]["revision"] == 260
                and final_state(limited) == final_state(normal)
                and any(row["visibility"] == "team" and row["revision"] > limited["start"]["revision"] + 256
                        for row in limited["events"]),
                "the bounded history did not retain the late visibility violation",
            )
            capped.decision("late-change-after-history-cap", "deny", history=limited,
                            checks={"history-acl": "drift", "history-coverage": "uncheckable",
                                    "history-attribution": "uncheckable"})

            unrelated = prepare("unrelated-write", stand, "attribution-foreign")
            unrelated.open()
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(dispatch.write_during_call, unrelated.case)
                unrelated.case.dispatch(unrelated.permit)
                pending.result(timeout=10)
            foreign = unrelated.close()
            expect_contiguous(foreign)
            demo.require(final_state(foreign) == final_state(normal)
                         and all(row["intent_sha256"] is None for row in foreign["events"]),
                         "the unrelated change did not match state without an attributed action")
            unrelated.decision("unrelated-write", "review", history=foreign,
                               checks={"history-coverage": "consistent", "history-attribution": "uncheckable"})

            lost = prepare("lost-reply", stand, "attribution-disconnect")
            lost.open()
            lost.case.dispatch(lost.permit, expected_error="MCP server closed its stdout")
            lost.case.dispatch(lost.permit, expected_error="record dispatch intent")
            demo.require(lost.case.receipt()["outcome"] == "unknown", "transport outcome was overwritten")
            for case in (clean.case, changed.case, capped.case, unrelated.case, lost.case):
                case.assert_no_credentials()

        with db.serve() as restarted:
            demo.require(restarted["epoch"] != stand["epoch"], "the test stand did not restart")
            demo.require(db.command("history-read", "--window-id", clean.window) == normal,
                         "later writes changed the saved clean window after restart")
            recovered = lost.close()
            expect_contiguous(recovered)
            demo.require(final_state(recovered) == final_state(normal)
                         and len(recovered["events"]) == 1
                         and recovered["events"][0]["intent_sha256"] is not None,
                         "the lost reply did not leave exactly one durable attributed mutation")
            lost.decision("lost-reply-after-stand-restart", "allow", history=recovered,
                          checks={check: "consistent" for check in CHECKS})
            demo.require(lost.case.receipt()["outcome"] == "unknown", "admission changed transport outcome")
            with db.serve() as replica:
                idempotency = verify_idempotency(db, restarted, replica, prepare, source_id)

    for path in output.rglob("*.json"):
        db.check_secrets(path.read_bytes())
    report = {
        "external_gateway": False, "backend": "postgresql", "decisions": decisions,
        "idempotency": idempotency,
    }
    demo.save(output / "summary.json", report)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=demo.ROOT / "target/debug")
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    directory = (nullcontext(options.output) if options.output is not None
                 else tempfile.TemporaryDirectory(prefix="openwitness-history-demo-"))
    with directory as output:
        run(options.bin_dir.resolve(), Path(output).resolve())


if __name__ == "__main__":
    main()
