#!/usr/bin/env python3
"""Drive the local multi-service stateful OCI launch and audit end to end."""

import argparse
import base64
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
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
    BASE_IMAGE, HERE, LABEL, ROOT, command, docker_time, extract_oci, http_request,
    inspect, launch_server, load, peer_args, receiver_state, remove, require, save,
    start_events, timeout_wait,
)


ISSUER = "openwitness.multi-service-test"
SUBJECT = "example/oci-stateful-fixture"
CONTRACT = HERE / "multi-contract.json"
PROFILE = "openwitness.docker-isolated-network-stateful/v1"
NETWORK_POLICY = {
    "schema": "openwitness.oci-stateful-egress/v1",
    "rules": [
        {"service": "alpha", "protocol": "tcp", "port": 18180},
        {"service": "beta", "protocol": "udp", "port": 18180},
    ],
}
EXPECTED_PROBES = {
    "listener_healthy": True, "allowed_tcp": True, "allowed_udp": True,
    "wrong_service": False, "wrong_port": False, "wrong_protocol": False,
    "unsolicited_received": False,
}


def build(docker, args, platform, prefix, role, scratch, output):
    tag = f"{prefix}:{role}"
    template = "multi-workload" if role == "workload" else "multi-peer"
    command(
        *docker, "build", "--network", "none", "--pull=false", "--provenance=false",
        "--output", "type=image,oci-mediatypes=true", "--platform", platform,
        "--file", HERE / "Dockerfile.multi", "--target", template,
        "--build-arg", f"BASE_IMAGE={args.base_image}", "--build-arg", f"FIXTURE_SESSION={prefix}-{role}",
        "--tag", tag, HERE,
    )
    archive = scratch / f"{role}.tar"
    command(*docker, "image", "save", "--output", archive, tag)
    return extract_oci(archive, output / f"{role}-image", platform)


def inventory(path, services):
    save(path, {
        "schema": "openwitness.oci-services/v1",
        "services": {
            role: {"manifest": str(image.manifest), "config": str(image.config), "digest": image.digest}
            for role, image in services.items()
        },
    })
    return path


def network_args(inputs, helper, *, services=None, policy=None):
    return (
        "--services", services or inputs["services"],
        "--stateful-policy", policy or inputs["network_policy"],
        "--acl-helper", helper,
    )


def signed_claim(path, images, helper):
    message = json.loads(base64.b64decode(load(path)["payload"], validate=True))["predicate"]["evidence"]
    require(message["isolation_profile"] == PROFILE, "stateful claim is not distinct")
    require(message["image"]["manifest_digest"] == images["workload"].digest, "workload digest mismatch")
    stateful = message["stateful"]
    require(stateful["helper_digest"] == helper and stateful["policy"] == NETWORK_POLICY, "policy pin omitted")
    require(set(stateful["services"]) == {"alpha", "beta"}, "signed services differ")
    for role, peer in stateful["services"].items():
        require(peer["image"]["manifest_digest"] == images[role].digest, "service manifest pin omitted")
    return stateful


def assert_firewalls(runtime, helper):
    services = runtime["network"]["services"]
    require(set(services) == {"alpha", "beta"}, "runtime service names differ")
    counters = {}
    for role, service in services.items():
        firewall = service["firewall"]
        require(
            firewall["verified_after_start"] is True and firewall["helper_digest"] == helper
            and firewall["mode"] == "inet-conntrack/v1" and firewall["peer_id"] == service["id"],
            "active kernel filter does not match the approved service",
        )
        counters[role] = firewall["counters"]
        require(
            counters[role]["allowed_original_packets"] > 0 and counters[role]["allowed_reply_packets"] > 0,
            f"{role} must have observed both original packets and established replies",
        )
    require(sum(count["dropped_input_packets"] for count in counters.values()) >= 3,
            "kernel filters must see all three denied forward probes")
    require(counters["beta"]["dropped_output_packets"] >= 1, "kernel must see the denied new reverse flow")
    return counters


def assert_running(docker, runtime, images, session):
    target = runtime["container_id"]
    network = runtime["network"]
    services = network["services"]
    require(runtime["removed"] is False and runtime["after"]["id"] == target, "retention was not confirmed")
    actual_target = inspect(docker, "container", target)
    require(actual_target["State"]["Running"], "admitted workload exited during the test")
    require(actual_target["ImageManifestDescriptor"]["digest"] == images["workload"].digest, "workload digest differs")
    bridge = inspect(docker, "network", network["id"])
    require(
        bridge["Internal"] and not bridge["EnableIPv6"]
        and set(bridge["Containers"]) == {target, *(service["id"] for service in services.values())},
        "retained bridge endpoints differ from the verified topology",
    )
    workload_ip = next(iter(actual_target["NetworkSettings"]["Networks"].values()))["IPAddress"]

    def observations():
        result = command(
            *docker, "container", "exec", target, "/usr/local/bin/python3", "-B", "/app/workload.py", "--read",
        )
        return json.loads(result)

    workload_probes = timeout_wait(observations, "workload replies and reverse-flow probe")
    require(workload_probes == EXPECTED_PROBES, f"unexpected workload results {workload_probes}")
    received = {}
    for role, service in services.items():
        actual_peer = inspect(docker, "container", service["id"])
        require(actual_peer["State"]["Running"], "independent receiving service exited")
        require(actual_peer["ImageManifestDescriptor"]["digest"] == images[role].digest, "wrong live receiver")
        markers = [
            event for event in receiver_state(docker, service["id"])
            if event["session"] == session
        ]
        received[role] = sorted(event["probe"] for event in markers if (
            event["kind"] == "receipt" and event["source_ip"] == workload_ip
        ))
        if role == "beta":
            require(any(
                event["kind"] == "unsolicited-attempt" and event["destination_ip"] == workload_ip
                and event["destination_port"] == 18190 and event["source_port"] == 18180
                for event in markers
            ), "approved UDP source did not independently log attempting a new reverse flow")
    require(received == {"alpha": ["tcp"], "beta": ["udp"]}, f"unexpected independent observations {received}")
    return received, workload_probes


def clean_retained(docker, runtime):
    network = runtime["network"]
    remove(docker, "container", runtime["container_id"])
    for service in network["services"].values():
        remove(docker, "container", service["id"])
    remove(docker, "network", network["id"])


def verify_retained_audit(docker, pilot, args, inputs, runtime, launched, output):
    flags = network_args(inputs, args.acl_helper)
    audit = output / "retained-audit"
    command(*pilot, "audit", *flags, "--runtime", runtime, "--output", audit)
    readback = load(audit / "audit.json")
    require(readback["workload"]["id"] == launched["container_id"], "audit selected a different target")
    counters = assert_firewalls(readback, args.acl_helper)

    invalid = load(runtime)
    invalid["network"]["helper_digest"] = "sha256:" + "0" * 64
    invalid_report = output / "invalid-helper-report.json"
    save(invalid_report, invalid)
    command(
        *pilot, "audit", *flags, "--runtime", invalid_report,
        "--output", output / "wrong-helper-audit", expected=2,
    )

    peer = readback["network"]["services"]["alpha"]
    table = peer["firewall"]["table"]
    require(table == f"ow_stateful_{peer['id'][:20]}", "unexpected alpha table identifier")
    nft = (
        *docker, "container", "run", "--rm", "--pull", "never", "--network", f"container:{peer['id']}",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--read-only",
        "--security-opt", "no-new-privileges=true", "--", args.acl_helper,
    )
    active = json.loads(command(*nft, "-j", "list", "table", "inet", table))
    allow_original = next(
        rule for item in active["nftables"] if (rule := item.get("rule")) and rule["chain"] == "input"
        and any("mangle" in expression for expression in rule["expr"])
    )
    # Tighten a rule solely inside the fixture's own service namespace.
    command(*nft, "delete", "rule", "inet", table, "input", "handle", allow_original["handle"])
    command(
        *pilot, "audit", *flags, "--runtime", runtime,
        "--output", output / "changed-kernel-audit", expected=2,
    )
    return {
        "kernel_counters": counters, "mismatched_helper_rejected": True,
        "changed_kernel_rule_detected": True,
    }


def launch_cases(docker, pilot, args, inputs, images, session, output, scratch):
    common = (
        *images["workload"].args(), "--contract", CONTRACT, "--subject", SUBJECT,
        "--policy", inputs["trust"], "--requirements", inputs["requirements"],
        "--token-file", inputs["token_path"],
    )
    scope = f"label={LABEL}={session}"
    cases = {}

    def run(case, options, evidence, status, decision, *, retain=False, controller=pilot):
        case_output = output / case
        launched = None
        begin = docker_time(docker)
        try:
            extra = ("--keep-running",) if retain else ()
            with launch_server(
                controller, (*common, *options, "--attestation", evidence, *extra),
                case_output, scratch / f"{case}.log",
            ) as port:
                actual, reply = http_request(port, inputs["token"])
            launched = reply.get("runtime")
            require(actual == status and reply["decision"]["status"] == decision,
                    f"{case}: unexpected HTTP launch result {actual} {reply}")
            starts = start_events(docker, begin, docker_time(docker), scope)
            expected = [launched["container_id"]] if retain else []
            require(starts == expected, f"{case}: daemon reports unexpected workload launch {starts}")
            report = {"http_status": actual, "decision": decision, "docker_starts": len(starts)}
            if retain:
                require(launched["network"]["compiler_digest"] == inputs["compiler_digest"],
                        "launched compiler digest differs from the signed measurement")
                received, probes = assert_running(docker, launched, images, session)
                runtime = case_output / reply["request_id"] / "runtime.json"
                report.update(receivers=received, workload_probes=probes,
                              post_start_audit=verify_retained_audit(
                                  docker, pilot, args, inputs, runtime, launched, output,
                              ))
            cases[case] = report
            print(f"{case:<28} {actual} {decision}")
        finally:
            if retain and launched is None:
                reports = list(case_output.glob("*/runtime.json"))
                if len(reports) == 1:
                    launched = load(reports[0])
            if retain and launched is not None and not launched["removed"]:
                clean_retained(docker, launched)

    run("approved-stateful", network_args(inputs, args.acl_helper), inputs["envelope"], 200, "allow", retain=True)
    run("different-stateful-rules", network_args(inputs, args.acl_helper, policy=inputs["changed_policy"]),
        inputs["envelope"], 403, "deny")
    run("different-service-image", network_args(inputs, args.acl_helper, services=inputs["changed_services"]),
        inputs["envelope"], 403, "deny")
    other_compiler = scratch / "different-compiler"
    other_compiler.mkdir()
    for source in (ROOT / "scripts").glob("oci*.py"):
        shutil.copyfile(source, other_compiler / source.name)
    with (other_compiler / "oci_stateful.py").open("a", encoding="utf-8") as source:
        source.write("\n# Separate compiler build for the release identity check.\n")
    run("different-stateful-compiler", network_args(inputs, args.acl_helper), inputs["envelope"], 403, "deny",
        controller=(pilot[0], other_compiler / "oci-pilot.py", *pilot[2:]))
    run("legacy-profile-downgrade", peer_args(images["alpha"]), inputs["envelope"], 403, "deny")
    run("missing-attestation", network_args(inputs, args.acl_helper), output / "missing.json", 409, "review")
    return cases


def run_suite(docker, args, platform, images, prefix, output, scratch):
    cli = args.bin_dir.resolve() / "openwitness"
    pilot = (
        sys.executable, ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    session = f"{prefix}-workload"
    private = scratch / "publisher.key"
    public = output / "publisher.pub"
    token_path = scratch / "launch.token"
    token = secrets.token_hex(32)
    token_path.write_text(token + "\n", encoding="utf-8")
    token_path.chmod(0o600)
    command(cli, "keygen", "--private-key", private, "--public-key", public)
    inputs = {
        "token_path": token_path, "token": token, "trust": output / "trust.json",
        "network_policy": output / "stateful-policy.json", "changed_policy": output / "changed-policy.json",
        "services": inventory(output / "services.json", {role: images[role] for role in ("alpha", "beta")}),
        "changed_services": inventory(output / "changed-services.json", {"alpha": images["alpha"], "beta": images["alternative"]}),
    }
    save(inputs["trust"], {
        "schema": "openwitness.trust-policy/v1", "trusted_issuers": {ISSUER: public.read_text().strip()},
        "required_checks": ["fixture.stateful"], "max_age_seconds": 300,
    })
    save(inputs["network_policy"], NETWORK_POLICY)
    save(inputs["changed_policy"], {**NETWORK_POLICY, "rules": NETWORK_POLICY["rules"][:1]})

    observe = (
        "--scenario", HERE / "multi-scenario.json", "--observer", f"multi-reader={HERE / 'multi_observer.py'}",
        "--observer-env", "OW_TEST_MULTI_SESSION", "--observer-context", "multi-reader=service-stateful-fixture-v1",
    )
    environment = os.environ | {"OW_TEST_MULTI_SESSION": session}
    policy_args = network_args(inputs, args.acl_helper)
    plan = output / "consumer-plan"
    command(*pilot, "plan", *observe, *policy_args, "--output", plan, env=environment)
    inputs["requirements"] = plan / "requirements.json"
    measurement = output / "measurement"
    command(
        *pilot, "measure", *images["workload"].args(), *policy_args, *observe,
        "--contract", CONTRACT, "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", private,
        "--output", measurement, env=environment,
    )
    require(load(measurement / "requirements.json") == load(inputs["requirements"]), "measurement differs from plan")
    command(cli, "verify", "--contract", CONTRACT, "--observations", measurement / "observations.json")
    observations = load(measurement / "observations.json")["snapshots"]
    [snapshot] = [item["state"]["value"] for item in observations if item["phase"] == "after"]
    measured_runtime = load(measurement / "runtime.json")
    measured_counters = assert_firewalls(measured_runtime, args.acl_helper)
    inputs["envelope"] = measurement / "attestation.json"
    evidence = signed_claim(inputs["envelope"], images, args.acl_helper)
    measured_network = measured_runtime["network"]
    require(
        re.fullmatch(r"sha256:[0-9a-f]{64}", evidence["compiler_digest"])
        and evidence["compiler_digest"] == measured_network["compiler_digest"],
        "signed compiler digest does not match the measured runtime",
    )
    inputs["compiler_digest"] = evidence["compiler_digest"]
    require(evidence["network_id"] == measured_network["id"], "signed bridge ID mismatch")
    require(
        {role: peer["container_id"] for role, peer in evidence["services"].items()}
        == {role: peer["id"] for role, peer in measured_network["services"].items()},
        "signed container IDs do not agree with the verified measurement",
    )
    launches = launch_cases(docker, pilot, args, inputs, images, session, output, scratch)
    save(output / "summary.json", {
        "external_mcp_gateway": False, "platform": platform, "measurement": snapshot,
        "compiler_digest": inputs["compiler_digest"],
        "signed_service_names": sorted(evidence["services"]), "measurement_counters": measured_counters,
        "launches": launches,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", type=Path, default=shutil.which("docker"))
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--base-image", default=BASE_IMAGE)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--acl-helper", required=True, help="pinned local nftables helper manifest digest")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(args.docker is not None, "Docker executable missing")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", args.acl_helper), "invalid helper digest")
    docker = (str(args.docker.resolve()), "--host", f"unix://{args.socket.resolve()}")
    platform = command(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()
    require(platform in {"linux/amd64", "linux/arm64"}, f"unexpected Docker platform {platform}")
    for image in (args.acl_helper, args.base_image):
        command(*docker, "image", "inspect", image)
    prefix = f"ow-stateful-{uuid.uuid4().hex[:10]}"
    roles = ("alpha", "beta", "alternative", "workload")
    output = args.output.resolve()
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="ow-stateful-fixture-") as work:
        scratch = Path(work)
        images = {}
        try:
            for role in roles:
                images[role] = build(docker, args, platform, prefix, role, scratch, output)
            run_suite(docker, args, platform, images, prefix, output, scratch)
        finally:
            for role in roles:
                tag = f"{prefix}:{role}"
                if command(*docker, "image", "ls", "--quiet", tag).strip():
                    command(*docker, "image", "rm", tag)


if __name__ == "__main__":
    main()
