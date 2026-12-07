#!/usr/bin/env python3
"""Exercise signed action provenance against a local MCP fixture."""

import argparse
import contextlib
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import selectors
import subprocess
import tempfile
import time

import demo


ROLES = ("gateway", "authorizer", "executor", "observer", "checkpoint")
INITIATOR = "fixture/initiator"
APPROVER = "fixture/approver"


def issue_keys(cli, scratch, policy):
    issuers = {}
    private_keys = {}
    for role in ROLES:
        private = scratch / f"{role}.key"
        public = scratch / f"{role}.pub"
        demo.command(cli, "keygen", "--private-key", private, "--public-key", public)
        private_keys[role] = private
        issuers[f"fixture-{role}"] = {"role": role, "public_key": public.read_text().strip()}
    demo.save(policy, {"schema": "openwitness.provenance-policy/v1", "issuers": issuers})
    return private_keys


def write_journal(cli, journal, capture, observations, private_keys, scratch):
    calls = observations["calls"]
    demo.require(len(calls) == 2, "expected two MCP fixture calls")
    events = [("gateway", {"type": "session_started", "initiator": INITIATOR})]
    for index, call in enumerate(calls):
        arguments = scratch / "arguments.json"
        demo.save(arguments, call["arguments"])
        binding = {
            "call_id": call["call_id"],
            "tool": call["tool"],
            "arguments_sha256": demo.command(
                cli, "provenance", "arguments-digest", "--arguments", arguments,
            ).strip(),
        }
        if index == 0:
            events.append(("authorizer", {
                "type": "approval", **binding, "approver": APPROVER, "decision": "approved",
            }))
        events.append(("executor", {"type": "tool_call", **binding}))
    events.append(("observer", {
        "type": "observation", "observations_sha256": capture["observations_sha256"],
    }))

    previous = None
    lines = []
    draft = scratch / "record.json"
    for sequence, (role, event) in enumerate(events, 1):
        demo.save(draft, {
            "schema": "openwitness.provenance-event/v1",
            "issuer": f"fixture-{role}",
            "run_id": capture["run_id"],
            "artifact_sha256": capture["artifact_sha256"],
            "sequence": sequence,
            "previous_sha256": previous,
            "event": event,
        })
        line = demo.command(cli, "provenance", "sign-event", "--event", draft,
                            "--private-key", private_keys[role])
        demo.require(line.endswith("\n") and line.count("\n") == 1, "invalid JSONL event output")
        lines.append(line)
        previous = sha256(line[:-1].encode("utf-8")).hexdigest()
    journal.write_bytes("".join(lines).encode("utf-8"))


def trace_inputs(fixture, output, policy, artifact_sha256):
    return (
        "--contract", demo.CONTRACT, "--observations", fixture / "observations.json",
        "--bindings", output / "bindings.json", "--provenance-journal", output / "journal.jsonl",
        "--provenance-policy", policy, "--provenance-checkpoint", output / "checkpoint.json",
        "--provenance-artifact-sha256", artifact_sha256,
        "--otlp", output / "otlp.json",
    )


def write_trace_context(observations, output):
    trace_id = "5b8efff798038103d269b633813fc60c"
    bindings = []
    spans = []
    for index, call in enumerate(observations["calls"], 1):
        span_id = f"{index:016x}"
        bindings.append({
            "call_id": call["call_id"],
            "otel_spans": [{"trace_id": trace_id, "span_id": span_id}],
        })
        spans.append({
            "traceId": trace_id, "spanId": span_id, "name": call["tool"],
            "startTimeUnixNano": str(index * 10), "endTimeUnixNano": str(index * 10 + 1),
            "status": {"code": 1}, "attributes": [
                {"key": "fixture.detail", "value": {"stringValue": "synthetic-export-only"}},
            ],
        })
    demo.save(output / "bindings.json", {
        "schema": "openwitness.trace-bindings/v1", "run_id": observations["run_id"], "calls": bindings,
    })
    demo.save(output / "otlp.json", {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]})


def check_run(cli, fixture, output, policy, keys, scratch):
    output.mkdir()
    capture = demo.load(fixture / "capture.json")
    observation_file = fixture / "observations.json"
    observations = demo.load(observation_file)
    observed_sha256 = sha256(observation_file.read_bytes()).hexdigest()
    demo.require(capture["run_id"] == observations["run_id"]
                 and capture["observations_sha256"] == observed_sha256,
                 "fixture capture does not bind the exact observation bytes")

    journal = output / "journal.jsonl"
    checkpoint = output / "checkpoint.json"
    write_journal(cli, journal, capture, observations, keys, scratch)
    # Model independent custody by passing the checkpoint signer's output to the verifier.
    pin = demo.command(cli, "provenance", "checkpoint", "--journal", journal, "--policy", policy,
                       "--issuer", "fixture-checkpoint", "--private-key", keys["checkpoint"],
                       "--output", checkpoint).strip()
    verified = json.loads(demo.command(cli, "provenance", "verify", "--journal", journal,
                                       "--policy", policy, "--checkpoint", checkpoint,
                                       "--checkpoint-sha256", pin))
    expected = ["approved", "unconfirmed"]
    demo.require(verified["initiator"] == INITIATOR and verified["observations_sha256"] == observed_sha256,
                 "incorrect provenance session binding")
    demo.require([call["approval"] for call in verified["calls"]] == expected,
                 "an initiator was incorrectly treated as approving every call")

    write_trace_context(observations, output)
    trace = json.loads(demo.command(
        cli, "trace", *trace_inputs(fixture, output, policy, capture["artifact_sha256"]),
        "--provenance-checkpoint-sha256", pin,
    ))
    demo.require([call["provenance"] for call in trace["calls"]] == verified["calls"],
                 "trace did not attach the verified provenance")
    demo.require(trace["effects"] == demo.load(fixture / "report.json"),
                 "provenance changed the effect evaluation")
    demo.require(
        trace["imported_context"] == "operator_correlated"
        and all([span["name"] for span in call["otel"]] == [call["tool"]] for call in trace["calls"])
        and "synthetic-export-only" not in json.dumps(trace),
        "incorrect OTLP spans or output projection",
    )
    demo.save(output / "verified-journal.json", verified)
    demo.save(output / "incident.json", trace)
    return {
        "artifact_sha256": capture["artifact_sha256"],
        "observations_sha256": observed_sha256,
        "checkpoint_sha256": pin,
        "entry_count": verified["entry_count"],
        "approval_statuses": expected,
        "effect_verdict": trace["effects"]["verdict"],
        "otel_spans": sum(len(call["otel"]) for call in trace["calls"]),
    }


def check_incident_bundles(cli, fixture, output, policy, results, scratch):
    private = scratch / "incident-exporter.key"
    public = output / "incident-exporter.pub"
    demo.command(cli, "keygen", "--private-key", private, "--public-key", public)
    for mode, result in results.items():
        run = output / mode
        bundle_file = run / "incident-bundle.json"
        pin = demo.command(
            cli, "incident-bundle", "export", "--journal", run / "journal.jsonl",
            "--policy", policy, "--checkpoint", run / "checkpoint.json",
            "--checkpoint-sha256", result["checkpoint_sha256"], "--export-private-key", private,
            "--output", bundle_file, "--require-observation",
        ).strip()
        projected = json.loads(demo.command(
            cli, "incident-bundle", "verify", "--bundle", bundle_file, "--bundle-sha256", pin,
            "--export-public-key", public, "--require-observation",
        ))
        verified = demo.load(run / "verified-journal.json")
        expected = {
            "schema": "openwitness.incident-projection/v1",
            **{name: verified[name] for name in (
                "artifact_sha256", "checkpoint_sha256", "head_sha256", "policy_sha256", "entry_count",
            )},
            "executed": {"approved": 1, "denied": 0, "unconfirmed": 1},
            "unmatched": {"approved": 0, "denied": 0},
            "observation_coverage": "signed_record_present",
        }
        source = bundle_file.read_bytes()
        bundle = json.loads(source)
        demo.require(
            sha256(source).hexdigest() == pin
            and set(bundle) == {"schema", "projection", "manifest"}
            and bundle["schema"] == "openwitness.incident-bundle/v1"
            and projected == bundle["projection"] == expected
            and all(value.encode("utf-8") not in source for value in (
                INITIATOR, APPROVER, verified["observations_sha256"], "synthetic-export-only",
            )),
            f"{mode}: incident bundle is not the expected minimized signed projection",
        )
        source_args = [
            cli, "incident-bundle", "verify-sources", "--bundle", bundle_file,
            "--bundle-sha256", pin, "--export-public-key", public, "--require-observation",
            "--journal", run / "journal.jsonl", "--policy", policy,
            "--checkpoint", run / "checkpoint.json", "--checkpoint-sha256", result["checkpoint_sha256"],
            "--contract", demo.CONTRACT, "--observations",
        ]
        independently_verified = json.loads(demo.command(
            *source_args, fixture / "publisher" / mode / "observations.json",
            expected=0 if mode == "baseline" else 3,
        ))
        demo.require(
            independently_verified["source_verified"]
            and independently_verified["effect_verdict"] == result["effect_verdict"]
            and independently_verified["projection"] == expected,
            f"{mode}: evidence could not be independently recomputed",
        )
        other = "acl-drift" if mode == "baseline" else "baseline"
        demo.command(*source_args, fixture / "publisher" / other / "observations.json", expected=2)
        result["incident_bundle_sha256"] = pin
        result["incident_sources_verified"] = True


@contextlib.contextmanager
def receiver(cli, store, policy, token_file):
    argv = (cli, "provenance", "serve", "--store", store, "--policy", policy,
            "--token-file", token_file, "--listen", "127.0.0.1:0")
    with subprocess.Popen([str(arg) for arg in argv], stderr=subprocess.PIPE) as child:
        try:
            startup = bytearray()
            deadline = time.monotonic() + 10
            with selectors.DefaultSelector() as selector:
                selector.register(child.stderr, selectors.EVENT_READ)
                while b"\n" not in startup and len(startup) < 4096:
                    demo.require(selector.select(max(0, deadline - time.monotonic())),
                                 "checkpoint receiver startup timed out")
                    line_fragment = child.stderr.read1(4096 - len(startup))
                    if not line_fragment:
                        break
                    startup.extend(line_fragment)
            line = startup.partition(b"\n")[0].decode("utf-8", errors="replace")
            prefix = "openwitness provenance listening on 127.0.0.1:"
            demo.require(line.startswith(prefix), f"checkpoint receiver startup failed: {line}")
            yield int(line.removeprefix(prefix))
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def receiver_request(port, method, path, expected, *, submission=None, token=None):
    body = None
    headers = {}
    if submission is not None:
        body = json.dumps(submission).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as client:
        client.request(method, path, body=body, headers=headers)
        with client.getresponse() as response:
            demo.require(response.status == expected, f"{path}: unexpected HTTP {response.status}")
            demo.require(response.headers.get("Cache-Control") == "no-store",
                         "checkpoint receiver response allows caching")
            if expected == 401:
                demo.require(response.headers.get("WWW-Authenticate") == "Bearer",
                             "checkpoint receiver did not advertise bearer authentication")
            data = response.read()
    return json.loads(data) if data else None


def check_receiver(cli, fixture, output, policy, results, scratch):
    store = output / "checkpoint-store"
    store.mkdir(mode=0o700)
    token_file = scratch / "receiver-token"
    token_file.touch(mode=0o600, exist_ok=False)
    token = secrets.token_hex(32)
    token_file.write_text(token + "\n", encoding="utf-8")
    wrong_token = ("1" if token[0] == "0" else "0") + token[1:]
    endpoint = "/v1/checkpoints"

    with receiver(cli, store, policy, token_file) as port:
        receiver_request(port, "GET", "/healthz", 204)
        for mode, result in results.items():
            run = output / mode
            submission = {
                "journal": (run / "journal.jsonl").read_bytes().decode("utf-8"),
                "checkpoint": (run / "checkpoint.json").read_bytes().decode("utf-8"),
                "checkpoint_sha256": result["checkpoint_sha256"],
            }
            if mode == "baseline":
                receiver_request(port, "POST", endpoint, 401, submission=submission)
                receiver_request(port, "POST", endpoint, 401, submission=submission, token=wrong_token)
                demo.require(not any(store.iterdir()), "unauthorized receiver request wrote state")
                wrong_pin = ("1" if result["checkpoint_sha256"][0] == "0" else "0") + result["checkpoint_sha256"][1:]
                receiver_request(port, "POST", endpoint, 409, token=token,
                                 submission={**submission, "checkpoint_sha256": wrong_pin})
                demo.require(not any(store.iterdir()), "checkpoint with wrong pin wrote state")
            receipt = receiver_request(port, "POST", endpoint, 200, submission=submission, token=token)
            retry = receiver_request(port, "POST", endpoint, 200, submission=submission, token=token)
            verified = demo.load(run / "verified-journal.json")
            expected_receipt = {
                "schema": "openwitness.provenance-receiver-receipt/v1",
                **{field: verified[field] for field in (
                    "run_id", "artifact_sha256", "checkpoint_sha256",
                    "head_sha256", "policy_sha256", "entry_count",
                )},
            }
            demo.require(receipt == retry == expected_receipt, f"{mode}: incorrect checkpoint receipt")
            demo.save(run / "checkpoint-receipt.json", receipt)

    # Reopen the store with separate CLI processes after the receiver has stopped.
    for mode, result in results.items():
        run = output / mode
        current = json.loads(demo.command(
            cli, "provenance", "verify-current", "--store", store, "--policy", policy,
            "--journal", run / "journal.jsonl", "--checkpoint", run / "checkpoint.json",
        ))
        demo.require(current == demo.load(run / "verified-journal.json"),
                     f"{mode}: stored verification differs from the pinned verification")
        trace = json.loads(demo.command(
            cli, "trace", *trace_inputs(fixture / "publisher" / mode, run, policy, result["artifact_sha256"]),
            "--provenance-store", store,
        ))
        demo.require(trace == demo.load(run / "incident.json"),
                     f"{mode}: store-backed trace differs from the pinned trace")
    return {"healthz": 204, "unauthorized": 401, "wrong_pin": 409, "accepted": 200, "retry": 200}


def run(bins, output):
    fixture = output / "fixture"
    demo.run(bins, fixture)
    cli = bins / "openwitness"
    policy = output / "provenance-policy.json"
    with tempfile.TemporaryDirectory(prefix="openwitness-provenance-keys-") as temporary:
        scratch = Path(temporary)
        keys = issue_keys(cli, scratch, policy)
        results = {
            mode: check_run(cli, fixture / "publisher" / mode, output / mode, policy, keys, scratch)
            for mode in ("baseline", "acl-drift")
        }
        check_incident_bundles(cli, fixture, output, policy, results, scratch)
        receiver_statuses = check_receiver(cli, fixture, output, policy, results, scratch)
    demo.require(results["baseline"]["artifact_sha256"] == results["acl-drift"]["artifact_sha256"],
                 "fixture runs used different artifacts")
    demo.require(results["baseline"]["effect_verdict"] == "consistent"
                 and results["acl-drift"]["effect_verdict"] == "drift",
                 "fixture did not demonstrate independent effect verdicts")
    demo.save(output / "summary.json", {
        "external_gateway": False, "runs": results, "receiver": receiver_statuses,
    })
    for mode, result in results.items():
        print(f"{mode:10} {'/'.join(result['approval_statuses']):22} {result['effect_verdict']}")
    print("loopback receiver authentication, durable receipts and store-backed trace verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=demo.ROOT / "target/debug")
    parser.add_argument("--output", type=Path, help="new output directory")
    options = parser.parse_args()
    if options.output is not None and options.output.exists():
        parser.error("--output must be a new directory")
    directory = (contextlib.nullcontext(options.output) if options.output is not None
                 else tempfile.TemporaryDirectory(prefix="openwitness-provenance-demo-"))
    with directory as output:
        run(options.bin_dir.resolve(), Path(output).resolve())
        if options.output is not None:
            print(Path(output).resolve())


if __name__ == "__main__":
    main()
