#!/usr/bin/env python3
"""Verify one-use dispatch through the real CLI and a synthetic MCP resource."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

import demo


FIXTURE = demo.ROOT / "tests/dispatch/peer.py"
PRINCIPAL = "fixture/initiator"
AUTHORIZER = "fixture-authorizer"
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
MUTATION = {"id": "fixture", "label": "approved"}
STAND_ROLES = ("controller", "writer", "reader")
CONNECTOR_TOKEN_ENV = "OW_MCP_CONNECTOR_TOKEN"
SIEM_TOKEN_ENV = "OW_SIEM_FIXTURE_TOKEN"


@contextmanager
def ready_peer(executable, mode, description):
    with subprocess.Popen([str(executable), mode], stdout=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                demo.require(selector.select(timeout=5), f"{description} did not start")
            line = child.stdout.readline(65537)
            demo.require(line.endswith(b"\n") and len(line) <= 65536, f"invalid {description} readiness")
            yield line
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


@contextmanager
def http_peer(executable):
    with ready_peer(executable, "--http", "HTTP fixture") as line:
        yield f"http://127.0.0.1:{int(line)}/mcp"


@contextmanager
def attribution_stand(executable):
    with ready_peer(executable, "serve-attribution", "attribution stand") as line:
        yield json.loads(line)


def fixture_command(arguments, readiness=None, *, role=None, credentials=None, expected_error=None,
                    connector_token=None, siem_token=None):
    environment = {} if connector_token or siem_token else None
    secrets = [connector_token] if connector_token else []
    if readiness is not None:
        token = readiness[f"{credentials or role}_token"]
        environment = {f"OW_STAND_{role.upper()}_TOKEN": token}
        secrets.extend(readiness[f"{item}_token"] for item in STAND_ROLES)
    if connector_token:
        environment[CONNECTOR_TOKEN_ENV] = connector_token
    if siem_token:
        environment[SIEM_TOKEN_ENV] = siem_token
        secrets.append(siem_token)
    result = subprocess.run(
        [str(arg) for arg in arguments], env=environment,
        text=True, capture_output=True, timeout=30,
    )
    demo.require(not any(secret in result.stdout or secret in result.stderr for secret in secrets),
                 "a fixture command exposed a credential")
    expected_exit = 0 if expected_error is None else 1
    demo.require(result.returncode == expected_exit and (expected_error is None or expected_error in result.stderr),
                 f"{arguments[0]} returned {result.returncode}, expected {expected_exit}\n{result.stderr}")
    return result.stdout


def create_policy(cli, scratch, output):
    issuers = {}
    for role in ("authorizer", "checkpoint"):
        private, public = scratch / f"{role}.key", scratch / f"{role}.pub"
        demo.command(cli, "keygen", "--private-key", private, "--public-key", public)
        issuers[f"fixture-{role}"] = {"role": role, "public_key": public.read_text().strip()}
    policy = output / "policy.json"
    demo.save(policy, {"schema": "openwitness.provenance-policy/v1", "issuers": issuers})
    return policy, scratch / "authorizer.key"


class Case:
    def __init__(self, bins, work, name, policy, key, *, protocol=LEGACY, mode="ready", attribution=None,
                 business_operation=None, connector=None, response_policy=None, siem=None):
        self.cli = bins / "openwitness"
        self.harness = bins / "ow-harness"
        self.work = work
        self.name = name
        self.policy = policy
        self.key = key
        self.connector = connector
        self.response_policy = response_policy
        self.siem = siem
        self.protocol = MODERN if connector else protocol
        self.mode = mode
        self.attribution = attribution
        self.business_operation = business_operation
        self.peer = work / "peer"
        self.scenario = work / "scenario.json"
        self.store = work / "store"
        self.store.mkdir(mode=0o700)
        self.policy_pin = demo.command(self.cli, "dispatch", "policy-fingerprint", "--policy", policy).strip()

    def command(self, operation, output):
        argv = [
            self.harness, operation, "--scenario", self.scenario, "--output", output,
            "--run-id", self.name, "--mcp-protocol", self.protocol,
        ]
        if self.connector:
            argv += ["--env", CONNECTOR_TOKEN_ENV]
            if self.siem:
                argv += ["--env", SIEM_TOKEN_ENV]
        else:
            argv += self.protection_arguments(self.response_policy)
        if self.attribution is None:
            return argv + ["--observer", f"fixture-reader={self.peer}"]
        if operation == "run":
            argv += ["--transcript", output.with_name(f"{output.stem}-transcript.json")]
        argv += self.attribution_arguments()
        if self.business_operation is not None:
            tenant, operation_id, source_id = self.business_operation
            argv += ["--operation-tenant", tenant, "--operation-id", operation_id, "--operation-source", source_id]
        return argv

    def attribution_arguments(self, *, epoch=None):
        return [
            "--attribution-stand", self.attribution["address"],
            "--attribution-epoch", epoch or self.attribution["epoch"],
        ]

    def launcher(self, endpoint=None):
        if self.connector:
            args = ["--", self.cli, "mcp-http", "--endpoint", self.connector["endpoint"],
                    "--bearer-token-env", CONNECTOR_TOKEN_ENV]
            return args + self.protection_arguments(self.connector.get("response_policy"))
        if endpoint:
            return ["--", self.cli, "mcp-http", "--endpoint", endpoint]
        args = ["--", self.peer, "--mode", self.mode]
        return args + (["--modern"] if self.protocol == MODERN else [])

    def protection_arguments(self, pinned):
        args = []
        if pinned:
            path, digest = pinned
            args += ["--response-policy", path, "--response-policy-sha256", digest]
        if self.siem:
            args += ["--siem-endpoint", self.siem["endpoint"], "--siem-bearer-token-env", SIEM_TOKEN_ENV]
        return args

    def plan(self, endpoint=None, *, interface=None):
        path = self.work / "plan.json"
        interface_arguments = [] if interface is None else ["--interface", interface]
        command = (
            *self.command("guard-plan", path), "--principal", PRINCIPAL,
            "--dispatch-policy", self.policy, *interface_arguments, *self.launcher(endpoint),
        )
        if self.connector or self.siem:
            fixture_command(command, connector_token=self.connector["token"] if self.connector else None,
                            siem_token=self.siem["token"] if self.siem else None)
        else:
            demo.command(*command)
        [scope] = demo.load(path)["scopes"]
        return scope

    def permit(self, scope, label="permit", *, expired=False):
        draft = self.work / f"{label}-draft.json"
        envelope = self.work / f"{label}.json"
        now = int(time.time()) - (60 if expired else 0)
        demo.save(draft, {"schema": "openwitness.dispatch-permit/v1", "issuer": AUTHORIZER,
                          "scope": scope, "issued_at": now, "expires_at": now + (30 if expired else 120)})
        pin = demo.command(
            self.cli, "dispatch", "sign", "--permit", draft, "--policy", self.policy,
            "--policy-sha256", self.policy_pin, "--private-key", self.key, "--output", envelope,
        ).strip()
        return {"path": envelope.name, "sha256": pin}

    def dispatch(self, permit, *, endpoint=None, verdict=None, expected_error=None):
        config = self.work / "dispatch.json"
        demo.save(config, {
            "schema": "openwitness.dispatch-config/v1", "principal": PRINCIPAL,
            "policy": str(self.policy), "policy_sha256": self.policy_pin, "store": self.store.name,
            "permits": {"1": permit},
        })
        observations = self.work / "observations.json"
        if observations.exists():
            observations = self.work / "retry-observations.json"
        command = [*self.command("run", observations), "--dispatch", config, *self.launcher(endpoint)]
        fixture_command(command, self.attribution, role="controller", expected_error=expected_error,
                        connector_token=self.connector["token"] if self.connector else None,
                        siem_token=self.siem["token"] if self.siem else None)
        if expected_error is not None:
            demo.require(not observations.exists(), f"{self.name}: failed dispatch published observations")
        if verdict is not None:
            report = self.work / "report.json"
            demo.command(self.cli, "verify", "--contract", self.work / "contract.json",
                         "--observations", observations, "--output", report)
            demo.require(demo.load(report)["verdict"] == verdict, f"{self.name}: wrong effect verdict")

    def receipt(self):
        return json.loads(demo.command(self.cli, "dispatch", "receipt", "--store", self.store,
                                       "--run-id", self.name, "--call-id", "1"))

    def assert_state(self, received, label):
        demo.require(demo.load(self.work / "state.json") == {"received": received, "label": label},
                     f"{self.name}: unexpected effects or retry")

    def independent_write(self):
        fixture_command([self.peer, "--ordinary-write", self.attribution["address"]], self.attribution, role="writer")

    def reconciliation_command(self, *, epoch=None):
        return [
            self.harness, "check-attribution", "--store", self.store, "--run-id", self.name, "--call-id", "1",
            *self.attribution_arguments(epoch=epoch),
        ]

    def check_attribution(self, report_name, verdict, outcome):
        report = json.loads(fixture_command(self.reconciliation_command(), self.attribution, role="reader"))
        demo.require(report["schema"] == "openwitness.stand-attribution/v1", "unexpected attribution report schema")
        demo.require(report["verdict"] == verdict and report["transport_outcome"] == outcome,
                     f"{self.name}: wrong verdict or transport outcome")
        observation = report["observation"]
        demo.require(observation["epoch"] == self.attribution["epoch"] and observation["id"] == MUTATION["id"],
                     f"{self.name}: observation belongs to another stand or object")
        demo.require(observation["label"] == MUTATION["label"], f"{self.name}: wrong final label")
        if observation["receipt"] is not None:
            demo.require(observation["receipt"]["intent_sha256"] == report["intent_sha256"],
                         f"{self.name}: backend receipt is not bound to the recorded dispatch")
        demo.save(self.work / f"{report_name}.json", report)
        return observation

    def assert_no_credentials(self):
        secrets = [self.attribution[f"{role}_token"].encode() for role in STAND_ROLES]
        for path in self.work.rglob("*.json"):
            content = path.read_bytes()
            demo.require(not any(secret in content for secret in secrets) and b'"ticket"' not in content,
                         f"{self.name}: credential or ticket field in {path.name}")


def setup_case(bins, output, name, policy, key, *, mutation=MUTATION, **options):
    work = output / name
    work.mkdir()
    peer = work / "peer"
    peer.write_text(f"#!{Path(sys.executable).resolve()}\n" + FIXTURE.read_text())
    peer.chmod(0o700)
    step = {"id": "set", "tool": "set_label", "arguments": {"label": "approved"}}
    if options.get("attribution") is not None:
        step["arguments"] = mutation
        demo.save(work / "scenario.json", {"schema": "openwitness.scenario/v1", "steps": [step]})
        return Case(bins, work, name, policy, key, **options)
    demo.save(work / "state.json", {"received": 0, "label": "initial"})
    binding = {"observer": "fixture-reader", "resource": "fixture"}
    demo.save(work / "scenario.json", {"schema": "openwitness.scenario/v1",
                                      "steps": [{**step, "observe": [binding]}]})
    demo.save(work / "contract.json", {
        "schema": "openwitness.effect-contract/v1", "steps": [step],
        "checks": [{"id": "label", "step": "set", **binding, "pointer": "/label",
                    "op": "equal", "expected": "approved"}],
    })
    return Case(bins, work, name, policy, key, **options)


def write_during_call(case):
    marker = case.work / "attribution-call-entered"
    deadline = time.monotonic() + 8
    while not marker.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("the authorized peer never entered its call")
        time.sleep(0.01)
    case.independent_write()
    (case.work / "attribution-foreign-write-done").touch(exist_ok=False)


def verify_attribution(bins, make_case):
    with attribution_stand(bins / "ow-stand") as stand:
        accepted = make_case("attribution-confirmed", mode="attribution", protocol=MODERN, attribution=stand)
        accepted.dispatch(accepted.permit(accepted.plan()))
        confirmed = accepted.check_attribution("confirmed", "confirmed", "succeeded")
        demo.require(confirmed["revision"] == 1 and confirmed["receipt"]["mutation"] == MUTATION,
                     "the authorized write did not publish its commit receipt")
        demo.require(confirmed["receipt"]["revision"] == confirmed["revision"], "receipt revision does not match the write")

        other_epoch = ("1" if stand["epoch"].startswith("0") else "0") + stand["epoch"][1:]
        for argv, credential_role, error in (
            (accepted.reconciliation_command(epoch=other_epoch), "reader", "epoch differs from the recorded dispatch intent"),
            (accepted.reconciliation_command(), "writer", "stand rejected attribution observation"),
        ):
            response = fixture_command(argv, stand, role="reader", credentials=credential_role, expected_error=error)
            demo.require(not response, "rejected reconciliation published an observation")

        accepted.independent_write()
        superseded = accepted.check_attribution("superseded", "superseded", "succeeded")
        demo.require(superseded["revision"] == confirmed["revision"] + 1 and superseded["receipt"] == confirmed["receipt"],
                     "same-label replacement did not preserve the original receipt at an older revision")
        accepted.assert_no_credentials()

    with attribution_stand(bins / "ow-stand") as stand:
        foreign = make_case("attribution-foreign", mode="attribution-foreign", attribution=stand)
        permit = foreign.permit(foreign.plan())
        with ThreadPoolExecutor(max_workers=1) as pool:
            ordinary_write = pool.submit(write_during_call, foreign)
            foreign.dispatch(permit)
            ordinary_write.result(timeout=10)
        observation = foreign.check_attribution("uncheckable", "uncheckable", "succeeded")
        demo.require(observation["receipt"] is None, "the independent write inherited the authorized call's receipt")
        demo.require(all(observation[key] == confirmed[key] for key in ("id", "label", "revision")),
                     "independent and authorized writes did not produce identical visible state")
        foreign.assert_no_credentials()

    with attribution_stand(bins / "ow-stand") as stand:
        lost = make_case("attribution-response-lost", mode="attribution-disconnect", attribution=stand)
        permit = lost.permit(lost.plan())
        lost.dispatch(permit, expected_error="MCP server closed its stdout")
        original = lost.check_attribution("confirmed-after-loss", "confirmed", "unknown")
        demo.require(original["revision"] == 1 and original["receipt"]["mutation"] == MUTATION,
                     "the lost response did not leave one confirmed write")
        lost.dispatch(permit, expected_error="record dispatch intent")
        retained = lost.check_attribution("confirmed-after-blocked-retry", "confirmed", "unknown")
        demo.require(retained == original and lost.receipt()["outcome"] == "unknown",
                     "reconciliation or blocked retry changed the committed state or recorded transport outcome")
        lost.assert_no_credentials()

    return {
        "attribution-confirmed": "confirmed",
        "attribution-reader-role": "writer_cannot_observe",
        "attribution-epoch": "different_epoch_rejected",
        "attribution-superseded": "superseded_after_same_label_write",
        "attribution-foreign": "uncheckable_at_same_state",
        "attribution-response-lost": "confirmed_without_retry",
    }


def run(bins, output):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="openwitness-dispatch-keys-") as scratch:
        policy, key = create_policy(bins / "openwitness", Path(scratch), output)
        result = {}

        def case(name, **options):
            return setup_case(bins, output, name, policy, key, **options)

        accepted = case("legacy")
        scope = accepted.plan()
        permit = accepted.permit(scope)
        accepted.dispatch(permit, verdict="consistent")
        accepted.dispatch(permit, expected_error="record dispatch intent")
        accepted.dispatch(accepted.permit(scope, "replacement"), expected_error="record dispatch intent")
        accepted.assert_state(1, "approved")
        demo.require(accepted.receipt()["outcome"] == "succeeded", "missing durable outcome")
        executor_event = json.loads(demo.command(
            accepted.cli, "dispatch", "event", "--store", accepted.store, "--run-id", accepted.name,
            "--call-id", "1", "--issuer", "fixture-executor", "--sequence", "3", "--previous-sha256", "a" * 64,
        ))
        demo.require(executor_event["event"] == {"type": "tool_call", "call_id": scope["call_id"],
                     "tool": scope["tool"], "arguments_sha256": scope["arguments_sha256"]},
                     "executor event differs from the authorized call")
        result["legacy"] = "consistent_once"

        approved = case("approved-interface")
        catalog = approved.work / "tools-list.json"
        demo.save(catalog, [{"tools": [{
            "name": "set_label", "description": "Write test state", "inputSchema": {"type": "object"},
        }]}])
        approved.dispatch(approved.permit(approved.plan(interface=catalog)), verdict="consistent")
        approved.assert_state(1, "approved")
        result["approved-interface"] = "consistent_once"

        for name, mode, reason in (
            ("wrong-arguments", "ready", "dispatch authorization"),
            ("expired", "ready", "dispatch authorization"),
            ("interface-drift", "drift", "MCP interface changed before dispatch"),
        ):
            denied = case(name, mode=mode)
            scope = denied.plan()
            if name == "wrong-arguments":
                scope["arguments_sha256"] = "0" * 64
            denied.dispatch(denied.permit(scope, expired=name == "expired"), expected_error=reason)
            denied.assert_state(0, "initial")
            demo.require(not any(denied.store.iterdir()), f"{name}: wrote an intent before approval")
            result[name] = "not_sent"

        lost = case("response-lost", mode="disconnect")
        permit = lost.permit(lost.plan())
        lost.dispatch(permit, expected_error="MCP server closed its stdout")
        lost.dispatch(permit, expected_error="record dispatch intent")
        lost.assert_state(1, "approved")
        demo.require(lost.receipt()["outcome"] == "unknown", "response loss was falsely resolved")
        demo.command(lost.cli, "dispatch", "event", "--store", lost.store, "--run-id", lost.name,
                     "--call-id", "1", "--issuer", "fixture-executor", "--sequence", "3",
                     "--previous-sha256", "a" * 64, expected=2)
        result["response-lost"] = "unknown_without_retry"

        modern = case("modern-stdio", protocol=MODERN)
        modern.dispatch(modern.permit(modern.plan()), verdict="consistent")
        modern.assert_state(1, "approved")
        result["modern-stdio"] = "consistent"

        needs_input = case("input-required", protocol=MODERN, mode="input-required")
        needs_input.dispatch(needs_input.permit(needs_input.plan()), expected_error="unsupported client input")
        needs_input.assert_state(1, "initial")
        demo.require(needs_input.receipt()["outcome"] == "unknown", "continuation was falsely treated as complete")
        result["input-required"] = "no_automatic_continuation"

        bridge = case("modern-http", protocol=MODERN)
        with http_peer(bridge.peer) as endpoint:
            bridge.dispatch(bridge.permit(bridge.plan(endpoint)), endpoint=endpoint, verdict="consistent")
        bridge.assert_state(1, "approved")
        result["modern-http"] = "consistent"

        result.update(verify_attribution(bins, case))

    summary = {"external_gateway": False, "cases": result}
    demo.save(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=demo.ROOT / "target/debug")
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    if options.output is not None and options.output.exists():
        parser.error("--output must be a new directory")
    directory = (nullcontext(options.output) if options.output is not None
                 else tempfile.TemporaryDirectory(prefix="openwitness-dispatch-demo-"))
    with directory as output:
        run(options.bin_dir.resolve(), Path(output).resolve())


if __name__ == "__main__":
    main()
