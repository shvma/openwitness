#!/usr/bin/env python3
"""Verify one-use dispatch through the real CLI and a synthetic MCP resource."""

import argparse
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


@contextmanager
def http_peer(executable):
    with subprocess.Popen([str(executable), "--http"], stdout=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                demo.require(selector.select(timeout=5), "HTTP fixture did not start")
            port = int(child.stdout.readline())
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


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
    def __init__(self, bins, work, name, policy, key, *, protocol=LEGACY, mode="ready"):
        self.cli = bins / "openwitness"
        self.harness = bins / "ow-harness"
        self.work = work
        self.name = name
        self.policy = policy
        self.key = key
        self.protocol = protocol
        self.mode = mode
        self.peer = work / "peer"
        self.scenario = work / "scenario.json"
        self.store = work / "store"
        self.store.mkdir(mode=0o700)
        self.policy_pin = demo.command(self.cli, "dispatch", "policy-fingerprint", "--policy", policy).strip()

    def command(self, operation, output):
        return [
            self.harness, operation, "--scenario", self.scenario, "--output", output,
            "--observer", f"fixture-reader={self.peer}", "--run-id", self.name,
            "--mcp-protocol", self.protocol,
        ]

    def launcher(self, endpoint=None):
        if endpoint:
            return ["--", self.cli, "mcp-http", "--endpoint", endpoint]
        args = ["--", self.peer, "--mode", self.mode]
        return args + (["--modern"] if self.protocol == MODERN else [])

    def plan(self, endpoint=None):
        path = self.work / "plan.json"
        demo.command(
            *self.command("guard-plan", path), "--principal", PRINCIPAL,
            "--dispatch-policy", self.policy, *self.launcher(endpoint),
        )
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
        if expected_error is None:
            demo.command(*command)
        else:
            result = subprocess.run([str(arg) for arg in command], text=True, capture_output=True, timeout=30)
            demo.require(result.returncode == 1 and expected_error in result.stderr,
                         f"{self.name}: unexpected result: {result.stderr}")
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


def setup_case(bins, output, name, policy, key, **options):
    work = output / name
    work.mkdir()
    peer = work / "peer"
    peer.write_text(f"#!{Path(sys.executable).resolve()}\n" + FIXTURE.read_text())
    peer.chmod(0o700)
    demo.save(work / "state.json", {"received": 0, "label": "initial"})
    step = {"id": "set", "tool": "set_label", "arguments": {"label": "approved"}}
    binding = {"observer": "fixture-reader", "resource": "fixture"}
    demo.save(work / "scenario.json", {"schema": "openwitness.scenario/v1",
                                      "steps": [{**step, "observe": [binding]}]})
    demo.save(work / "contract.json", {
        "schema": "openwitness.effect-contract/v1", "steps": [step],
        "checks": [{"id": "label", "step": "set", **binding, "pointer": "/label",
                    "op": "equal", "expected": "approved"}],
    })
    return Case(bins, work, name, policy, key, **options)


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
