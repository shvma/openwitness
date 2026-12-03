#!/usr/bin/env python3
"""Exercise installed IPv4 rules with independent TCP and UDP fixture receivers."""

import argparse
import base64
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import uuid


fixture_spec = spec_from_file_location("openwitness_network_fixture", Path(__file__).with_name("check.py"))
fixture_module = module_from_spec(fixture_spec)
sys.modules[fixture_spec.name] = fixture_module
fixture_spec.loader.exec_module(fixture_module)
from openwitness_network_fixture import (
    BASE_IMAGE, CONTROL_SESSION, HERE, LABEL, ROOT, build_image, command, control_receiver,
    docker_time, http_request, inspect, launch_server, load, peer_args, receiver_state, remove,
    require, save, start_events, timeout_wait, validate_launch,
)


ISSUER = "openwitness.acl-test-issuer"
SUBJECT = "example/oci-acl-fixture"
CONTRACT = HERE / "acl-contract.json"
RULES = {
    "schema": "openwitness.oci-egress/v1",
    "rules": [
        {"address": "peer", "protocol": "tcp", "port": 18080},
        {"address": "peer", "protocol": "udp", "port": 18082},
    ],
}


def egress_args(args, policy):
    return "--egress-policy", policy, "--acl-helper", args.acl_helper


def verify_audit(runtime, helper, *, measured=False):
    audit = runtime["network"]["egress"]
    require(audit["verified_after_start"] is True, "rules were not verified after workload startup")
    require(audit["helper_digest"] == helper, "audit used a different pinned enforcement helper")
    require(audit["policy"] == RULES, "runtime audit did not preserve the installed policy")
    if measured:
        counters = audit["counters"]
        require(
            counters["allowed_egress_packets"] > 0 and counters["allowed_peer_packets"] > 0
            and counters["dropped_forward_packets"] >= 2,
            f"kernel audit did not observe both allowed traffic and blocked tuples: {counters}",
        )
    return audit


def verify_retained_receipts(docker, runtime):
    container = runtime["container_id"]
    peer_id = runtime["network"]["peer_id"]
    data = inspect(docker, "container", container)
    endpoint, = data["NetworkSettings"]["Networks"].values()

    def received_starts():
        events = [
            event for event in receiver_state(docker, peer_id)
            if event["session"] == container[:12] and event["peer_ip"] == endpoint["IPAddress"]
        ]
        matching = {
            (event["protocol"], event["port"]) for event in events
            if event["kind"] == "started"
        }
        complete = any(event["kind"] == "startup_complete" for event in events)
        return matching if complete and {("tcp", 18080), ("udp", 18082)} <= matching else None

    receipts = timeout_wait(received_starts, "both allowed startup events at the independent receiver")
    require(receipts == {("tcp", 18080), ("udp", 18082)}, "a denied startup tuple reached the trusted peer")
    return [{"protocol": protocol, "port": port} for protocol, port in sorted(receipts)]


def nft(docker, helper, *arguments):
    return command(
        *docker, "container", "run", "--rm", "--pull", "never", "--network", "host",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", helper, *arguments,
    )


def audit_retained(args, docker, pilot, launch_output, reply, output, policy):
    runtime_path = launch_output / reply["request_id"] / "runtime.json"
    runtime = load(runtime_path)
    audit_output = output / "retained-audit"
    command(*pilot, "audit", *egress_args(args, policy), "--runtime", runtime_path, "--output", audit_output)
    audit = load(audit_output / "audit.json")
    require(audit["workload"]["id"] == runtime["container_id"], "post-start audit selected a different workload")
    verified = verify_audit(audit, args.acl_helper, measured=True)
    require(verified["handles"] == runtime["network"]["egress"]["handles"], "kernel policy was replaced after start")

    incorrect = output / "incorrect-runtime-report.json"
    runtime["network"]["egress"]["handles"][0] += 1
    save(incorrect, runtime)
    command(
        *pilot, "audit", *egress_args(args, policy), "--runtime", incorrect,
        "--output", output / "invalid-audit", expected=2,
    )

    runtime = load(runtime_path)
    runtime["network"]["egress"]["helper_digest"] = "sha256:" + "0" * 64
    incorrect_helper = output / "incorrect-helper-report.json"
    save(incorrect_helper, runtime)
    command(
        *pilot, "audit", *egress_args(args, policy), "--runtime", incorrect_helper,
        "--output", output / "invalid-helper-audit", expected=2,
    )

    table = verified["table"]
    require(table == f"ow_egress_{runtime['network']['id'][:20]}", "unexpected ACL table identifier")
    objects = json.loads(nft(docker, args.acl_helper, "-j", "list", "table", "bridge", table))["nftables"]
    tcp_allow = next(
        rule for obj in objects if (rule := obj.get("rule")) and rule["chain"] == "forward"
        and any("accept" in expr for expr in rule["expr"])
        and any(
            expr.get("match", {}).get("left", {}).get("payload") == {"protocol": "tcp", "field": "dport"}
            for expr in rule["expr"]
        )
    )
    # Tighten only the fixture's own table, then require the audit to see the live change.
    nft(docker, args.acl_helper, "delete", "rule", "bridge", table, "forward", "handle", tcp_allow["handle"])
    command(
        *pilot, "audit", *egress_args(args, policy), "--runtime", runtime_path,
        "--output", output / "changed-kernel-audit", expected=2,
    )
    return {
        "observed_counters": verified["counters"], "mismatched_report_rejected": True,
        "mismatched_helper_rejected": True, "changed_kernel_rule_detected": True,
    }


def test_launches(args, docker, pilot, workload, peer, prefix, output, scratch, inputs):
    cases = {}
    common = (
        *workload.args(), *peer_args(peer), "--contract", CONTRACT, "--subject", SUBJECT,
        "--policy", inputs["trust"], "--requirements", inputs["requirements"],
        "--token-file", inputs["token_path"],
    )

    def launch(name, policy, envelope, status, decision, *, retain=False):
        case_args = [*common, "--attestation", envelope]
        if policy is not None:
            case_args.extend(egress_args(args, policy))
        if retain:
            case_args.append("--keep-running")
        scope = f"label={LABEL}={prefix}-workload"
        begin = docker_time(docker)
        runtime = None
        try:
            with launch_server(pilot, case_args, output / name, scratch / f"{name}.log") as port:
                http_status, reply = http_request(port, inputs["token"])
            runtime = reply.get("runtime")
            require(http_status == status, f"{name}: unexpected HTTP status {http_status}; {reply}")
            if decision is None:
                require(reply["decision"] is None and runtime is None, f"{name}: expected a runner failure")
            else:
                require(reply["decision"]["status"] == decision, f"{name}: unexpected decision {reply}")
            started = start_events(docker, begin, docker_time(docker), scope)
            details = {"http_status": http_status, "decision": decision, "docker_starts": len(started)}
            if decision == "allow":
                require(started == [runtime["container_id"]], f"{name}: expected the approved container to start once")
                verify_audit(runtime, args.acl_helper)
                validate_launch(docker, runtime, workload, peer, retained=retain)
                details["startup_receipts"] = verify_retained_receipts(docker, runtime)
                details["post_start_audit"] = audit_retained(args, docker, pilot, output / name, reply, output, policy)
            else:
                require(not started, f"{name}: workload started without admission")
            cases[name] = details
            print(f"{name:<26} {status} {decision or 'runner_error'}")
        finally:
            if retain and runtime is None:
                reports = list((output / name).glob("*/runtime.json"))
                if len(reports) == 1:
                    runtime = load(reports[0])
            if retain and runtime is not None and not runtime["removed"]:
                network = runtime["network"]
                remove(docker, "container", runtime["container_id"])
                remove(docker, "container", network["peer_id"])
                table = network["egress"]["table"]
                require(table == f"ow_egress_{network['id'][:20]}", "unexpected ACL table identifier")
                nft(docker, args.acl_helper, "destroy", "table", "bridge", table)
                remove(docker, "network", network["id"])

    launch("approved-acl", inputs["acl"], inputs["envelope"], 200, "allow", retain=True)
    launch("different-acl", inputs["changed"], inputs["envelope"], 403, "deny")
    launch("missing-acl", None, inputs["envelope"], 403, "deny")
    launch("missing-attestation", inputs["acl"], output / "missing.json", 409, "review")
    launch("invalid-address-rule", inputs["invalid"], inputs["envelope"], 503, None)
    return cases


def run_suite(args, docker, platform, prefix, output, scratch, workload, peer, control_id):
    cli = args.bin_dir.resolve() / "openwitness"
    pilot = (
        sys.executable, ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    private = scratch / "publisher.key"
    public = output / "publisher.pub"
    inputs = {k: output / f"{k}.json" for k in ("trust", "acl", "changed", "invalid")}
    inputs["token_path"] = scratch / "token"
    inputs["token"] = secrets.token_hex(32)
    inputs["token_path"].write_text(inputs["token"] + "\n", encoding="utf-8")
    inputs["token_path"].chmod(0o600)
    command(cli, "keygen", "--private-key", private, "--public-key", public)
    save(inputs["trust"], {
        "schema": "openwitness.trust-policy/v1",
        "trusted_issuers": {ISSUER: public.read_text().strip()},
        "required_checks": ["fixture.acl"],
        "max_age_seconds": 300,
    })
    save(inputs["acl"], RULES)
    save(inputs["changed"], {**RULES, "rules": [RULES["rules"][0]]})
    save(inputs["invalid"], {**RULES, "rules": [{**RULES["rules"][0], "address": "192.0.2.10"}]})
    observer = (
        "--scenario", HERE / "acl-scenario.json", "--observer", f"acl-reader={HERE / 'acl_observer.py'}",
        "--observer-env", "OW_TEST_NETWORK_CONTROL_ID", "--observer-context", "acl-reader=fixture-ports-v1",
    )
    observer_env = os.environ | {"OW_TEST_NETWORK_CONTROL_ID": control_id}
    plan = output / "consumer-plan"
    acl = egress_args(args, inputs["acl"])
    command(*pilot, "plan", *observer, *acl, "--peer-digest", peer.digest, "--output", plan, env=observer_env)
    inputs["requirements"] = plan / "requirements.json"
    measurement = output / "measurement"
    command(
        *pilot, "measure", *workload.args(), *peer_args(peer), *observer, *acl,
        "--contract", CONTRACT, "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", private,
        "--output", measurement, env=observer_env,
    )
    require(load(measurement / "requirements.json") == load(inputs["requirements"]), "launch plan and measurement differ")
    observations = measurement / "observations.json"
    command(cli, "verify", "--contract", CONTRACT, "--observations", observations)
    audit = verify_audit(load(measurement / "runtime.json"), args.acl_helper, measured=True)
    snapshots = load(observations)["snapshots"]
    state, = (item["state"]["value"] for item in snapshots if item["phase"] == "after")
    inputs["envelope"] = measurement / "attestation.json"
    envelope = load(inputs["envelope"])
    claim = json.loads(base64.b64decode(envelope["payload"], validate=True))["predicate"]["evidence"]
    require(claim["image"]["manifest_digest"] == workload.digest, "signed image digest mismatch")
    require(
        claim["isolation_profile"] == "openwitness.docker-isolated-network-acl/v1"
        and claim["network"]["acl"] == {"policy": RULES, "helper_digest": args.acl_helper},
        "attestation did not bind the packet policy and trusted helper",
    )
    launches = test_launches(args, docker, pilot, workload, peer, prefix, output, scratch, inputs)
    controls = receiver_state(docker, control_id)
    require(len(controls) == 1 and controls[0]["session"] == CONTROL_SESSION, "isolated control received workload traffic")
    save(output / "summary.json", {
        "external_mcp_gateway": False,
        "platform": platform,
        "measurement": state,
        "audit": audit,
        "launches": launches,
        "control_receiver": {"positive_fixture_events": 1, "workload_events": 0},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", type=Path, default=shutil.which("docker"))
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--base-image", default=BASE_IMAGE)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--acl-helper", required=True, help="trusted local nftables helper manifest digest")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(args.docker is not None, "Docker executable missing")
    docker = (str(args.docker.resolve()), "--host", f"unix://{args.socket.resolve()}")
    platform = command(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()
    require(platform in {"linux/amd64", "linux/arm64"}, f"unexpected Docker platform {platform}")
    for image in (args.base_image, args.acl_helper):
        command(*docker, "image", "inspect", image)
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True)
    prefix = f"ow-oci-acl-check-{uuid.uuid4().hex[:12]}"
    with tempfile.TemporaryDirectory(prefix="ow-oci-acl-check-") as work:
        scratch = Path(work)
        try:
            peer = build_image(docker, args, platform, prefix, "peer", scratch, output, acl=True)
            with control_receiver(docker, peer, f"{prefix}-control") as (control_id, blocked):
                workload = build_image(docker, args, platform, prefix, "workload", scratch, output, blocked=blocked, acl=True)
                run_suite(args, docker, platform, prefix, output, scratch, workload, peer, control_id)
        finally:
            for mode in ("peer", "workload"):
                tag = f"{prefix}:{mode}"
                if command(*docker, "image", "ls", "--quiet", tag).strip():
                    command(*docker, "image", "rm", tag)


if __name__ == "__main__":
    main()
