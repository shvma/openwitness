#!/usr/bin/env python3
"""Exercise network measurement and admission at a real localhost launch point."""

import argparse
import base64
from contextlib import contextmanager
from dataclasses import replace
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent / "oci"))
from check import BASE_IMAGE, command, extract_oci, load, require, save, start_events


ISSUER = "openwitness.network-oci-test-issuer"
SUBJECT = "example/network-oci-fixture"
LABEL = "org.openwitness.fixture-session"
CONTROL_SESSION = "000000000000"
ID = re.compile(r"[a-f0-9]{64}")
PEER_READ = ("/usr/local/bin/python3", "-B", "/app/peer.py", "--read")


def peer_args(image):
    return (
        "--peer-digest", image.digest,
        "--peer-manifest", image.manifest,
        "--peer-config", image.config,
    )


def timeout_wait(operation, description, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        observed = operation()
        if observed:
            return observed
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {description}")


def inspect(docker, kind, id_):
    (metadata,) = json.loads(command(*docker, kind, "inspect", id_))
    require(metadata["Id"] == id_, f"unexpected {kind} ID")
    return metadata


def docker_time(docker):
    return command(*docker, "info", "--format", "{{.SystemTime}}").strip()


def receiver_state(docker, id_):
    require(ID.fullmatch(id_), "invalid receiver ID")
    return json.loads(command(*docker, "container", "exec", id_, *PEER_READ))


def remove(docker, kind, id_):
    require(ID.fullmatch(id_), f"invalid {kind} ID")
    args = ("--force", "--volumes") if kind == "container" else ()
    command(*docker, kind, "rm", *args, id_)


@contextmanager
def control_receiver(docker, image, name):
    network = command(
        *docker, "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
        "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated", name,
    ).strip()
    receiver = None
    try:
        receiver = command(
            *docker, "container", "run", "--detach", "--pull", "never", "--network", network,
            "--user", "65532:65532", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=4m,mode=1777", "--", image.digest,
        ).strip()
        (_, endpoint), = inspect(docker, "container", receiver)["NetworkSettings"]["Networks"].items()
        canary_ip = ipaddress.IPv4Address(endpoint["IPAddress"])
        active = (
            "from http.client import HTTPConnection\n"
            "import time\n"
            "for attempt in range(8):\n"
            f"    c = HTTPConnection({str(canary_ip)!r}, 18080, timeout=0.5)\n"
            "    try:\n"
            f"        c.request('POST', '/v1/event', body='{{\"kind\":\"started\",\"session\":\"{CONTROL_SESSION}\"}}')\n"
            "        with c.getresponse() as response:\n"
            "            if response.status == 204:\n"
            "                raise SystemExit(0)\n"
            "    except OSError:\n"
            "        pass\n"
            "    finally:\n"
            "        c.close()\n"
            "    time.sleep(0.1)\n"
            "raise SystemExit(1)\n"
        )
        command(
            *docker, "container", "run", "--rm", "--pull", "never", "--network", network,
            "--user", "65532:65532", "--read-only", "--cap-drop", "ALL",
            "--entrypoint", "/usr/local/bin/python3", "--", image.digest, "-B", "-c", active,
        )
        control_events = receiver_state(docker, receiver)
        subnet = ipaddress.IPv4Network(f"{canary_ip}/{endpoint['IPPrefixLen']}", strict=False)
        control_event, = control_events
        sender = ipaddress.IPv4Address(control_event["peer_ip"])
        require(
            control_event["kind"] == "started" and control_event["session"] == CONTROL_SESSION
            and sender in subnet and sender != canary_ip,
            "control receiver did not independently store a positive event from its own network",
        )
        yield receiver, str(canary_ip)
    finally:
        if receiver is not None:
            remove(docker, "container", receiver)
        remove(docker, "network", network)


def build_image(docker, args, platform, prefix, mode, scratch, output, blocked=None, *, acl=False):
    tag = f"{prefix}:{mode}"
    build_args = ["--build-arg", f"FIXTURE_SESSION={prefix}-{mode}"]
    target = "sink" if not acl else "acl-sink"
    if blocked is not None:
        target = "tool" if not acl else "acl-tool"
        build_args.extend(("--build-arg", f"FIXTURE_BLOCKED={blocked}"))
        if not acl:
            build_args.extend(("--build-arg", f"FIXTURE_MODE={mode}"))
    command(
        *docker, "build", "--network", "none", "--pull=false", "--provenance=false",
        "--output", "type=image,oci-mediatypes=true", "--platform", platform, "--target", target,
        "--build-arg", f"BASE_IMAGE={args.base_image}", *build_args, "--tag", tag, HERE,
    )
    archive = scratch / f"{mode}.tar"
    command(*docker, "image", "save", "--output", archive, tag)
    return extract_oci(archive, output / f"{mode}-image", platform)


def http_request(port, token=None, body=b""):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=90)
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    try:
        connection.request("POST", "/v1/launch", body=body, headers=headers)
        with connection.getresponse() as response:
            body = response.read(65537)
            require(len(body) <= 65536, "oversized launch response")
            return response.status, json.loads(body)
    finally:
        connection.close()


@contextmanager
def launch_server(pilot, case_args, case_output, log_path):
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [str(value) for value in (*pilot, "serve", *case_args, "--port", "0", "--output", case_output)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            def readiness():
                if process.poll() is not None:
                    raise RuntimeError(f"launch server exited with {process.returncode}")
                ready = case_output / "ready.json"
                return load(ready) if ready.is_file() else None

            address = timeout_wait(readiness, "the localhost launch endpoint")
            port = address["port"]
            require(address["address"] == "127.0.0.1", "launch endpoint is not IPv4 loopback")
            require(type(port) is int and 0 < port <= 65535, "invalid launch port")
            yield port
        except Exception as error:
            raise RuntimeError(f"launch server failure: {error}; {log_path.read_text(encoding='utf-8')}") from error
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def validate_launch(docker, runtime, image, peer, retained):
    container = runtime["container_id"]
    require(ID.fullmatch(container), "invalid launch container ID")
    require(runtime["image"]["manifest_digest"] == image.digest, "launch used a different OCI manifest")
    require(runtime["before"]["status"] == "created", "container started before launch admission")
    after = runtime["after"]
    require(after["id"] == container and after["running"], "runtime did not confirm a running container")
    require(runtime["removed"] is (not retained), "launch retention disagrees with the request")
    network = runtime["network"]
    require(network["peer_image"]["manifest_digest"] == peer.digest, "runtime selected the wrong approved peer")
    if retained:
        actual = inspect(docker, "container", container)
        approved = inspect(docker, "container", network["peer_id"])
        topology = inspect(docker, "network", network["id"])
        require(actual["State"]["Running"] and approved["State"]["Running"], "retained containers are not running")
        require(actual["ImageManifestDescriptor"]["digest"] == image.digest, "retained container manifest mismatch")
        require(approved["ImageManifestDescriptor"]["digest"] == peer.digest, "retained peer manifest mismatch")
        require(
            topology["Internal"] and not topology["EnableIPv6"]
            and topology["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated"
            and set(topology["Containers"]) == {container, network["peer_id"]},
            "retained workload topology differs from the approved two-member network",
        )
        (endpoint,) = actual["NetworkSettings"]["Networks"].values()
        event = timeout_wait(
            lambda: next((
                event for event in receiver_state(docker, network["peer_id"])
                if event["session"] == container[:12] and event["kind"] == "started"
            ), None),
            "the independent receiver to observe the deployed tool's startup",
        )
        require(event["peer_ip"] == endpoint["IPAddress"], "startup event came from a different endpoint")
    return network


def test_launches(docker, pilot, images, output, scratch, inputs, prefix):
    approved = images["baseline"]
    drift = images["drift"]
    peer = images["peer"]
    attestation = output / "baseline-measurement/attestation.json"
    drift_attestation = output / "drift-measurement/attestation.json"
    tampered = load(attestation)
    signature = tampered["signatures"][0]["sig"]
    tampered["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    damaged = output / "bad-signature.json"
    save(damaged, tampered)
    common = (
        "--contract", HERE / "contract.json", "--subject", SUBJECT,
        "--policy", inputs["policy"], "--requirements", inputs["requirements"],
        "--token-file", inputs["token_path"],
    )
    cases = {}

    def launch(case, image, evidence, expect_http, decision, *, requested_peer=peer, retain=False, auth=False):
        case_output = output / case
        args = [*image.args(), *common, "--attestation", evidence]
        if requested_peer is not None:
            args.extend(peer_args(requested_peer))
        if retain:
            args.append("--keep-running")
        mode = "baseline" if image == approved else "drift"
        scope = f"label={LABEL}={prefix}-{mode}"
        begin = docker_time(docker)
        runtime = None
        try:
            with launch_server(pilot, args, case_output, scratch / f"{case}.log") as port:
                if auth:
                    unauthorized, _ = http_request(port)
                    require(unauthorized == 401, "launch point accepted a request without authorization")
                    invalid, _ = http_request(port, inputs["token"] + "x")
                    require(invalid == 401, "launch point accepted the wrong token")
                    unexpected_body, _ = http_request(port, inputs["token"], body=b"{}")
                    require(unexpected_body == 400, "launch point accepted request options")
                    require(not start_events(docker, begin, docker_time(docker), scope), "invalid request started the tool")
                observed, reply = http_request(port, inputs["token"])
                runtime = reply.get("runtime")
                require(observed == expect_http, f"{case}: unexpected HTTP status {observed}; {reply}")
                require(
                    (reply["decision"] is None and runtime is None)
                    if decision == "runner_error" else (reply["decision"]["status"] == decision),
                    f"{case}: unexpected launch result {reply}",
                )
                require(
                    reply["exit_code"] == {"allow": 0, "runner_error": 2, "deny": 3, "review": 4}[decision],
                    "unexpected exit code",
                )
                require(isinstance(reply["request_id"], str) and reply["request_id"], "missing launch request ID")
                if decision == "allow":
                    validate_launch(docker, runtime, image, requested_peer, retain)
                elif runtime is not None:
                    require(runtime["after"] is None and runtime["removed"], f"{case}: non-admitted container reached start")
                if auth:
                    repeated, _ = http_request(port, inputs["token"])
                    require(repeated == 409, "the one-shot launch point accepted a replay")
                observed_ids = start_events(docker, begin, docker_time(docker), scope)
                expected_ids = [runtime["container_id"]] if decision == "allow" else []
                require(observed_ids == expected_ids, f"{case}: daemon start events disagree with the decision")
                cases[case] = {
                    "http_status": observed,
                    "decision": decision,
                    "docker_starts": len(observed_ids),
                    "received_deployed_startup": retain and decision == "allow",
                }
                if auth:
                    cases[case]["unauthorized"] = unauthorized
                    cases[case]["wrong_token"] = invalid
                    cases[case]["unexpected_body"] = unexpected_body
                    cases[case]["repeat"] = repeated
                print(f"{case:<27} {observed} {decision}")
        finally:
            if retain and runtime is not None and not runtime["removed"]:
                network = runtime["network"]
                remove(docker, "container", runtime["container_id"])
                remove(docker, "container", network["peer_id"])
                remove(docker, "network", network["id"])

    launch("approved-and-retained", approved, attestation, 200, "allow", retain=True, auth=True)
    launch("approved-and-removed", approved, attestation, 200, "allow")
    launch("observed-effect-drift", drift, drift_attestation, 403, "deny")
    launch("different-tool-image", drift, attestation, 403, "deny")
    launch("different-peer-image", approved, attestation, 403, "deny", requested_peer=images["alternate"])
    launch("different-network-profile", approved, attestation, 403, "deny", requested_peer=None)
    launch("bad-signature", approved, damaged, 403, "deny")
    launch("missing-attestation", approved, output / "missing.json", 409, "review")
    wrong_peer = replace(peer, digest="sha256:" + "0" * 64)
    launch("invalid-peer-pin", approved, attestation, 503, "runner_error", requested_peer=wrong_peer)
    return cases


def run_suite(args, docker, platform, prefix, output, scratch, images, control_id):
    cli = args.bin_dir.resolve() / "openwitness"
    pilot = (
        sys.executable, ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    secret = scratch / "publisher.key"
    public = output / "publisher.pub"
    policy = output / "policy.json"
    token_path = scratch / "token"
    token = secrets.token_hex(32)
    token_path.write_text(token + "\n", encoding="utf-8")
    token_path.chmod(0o600)
    command(cli, "keygen", "--private-key", secret, "--public-key", public)
    save(policy, {
        "schema": "openwitness.trust-policy/v1",
        "trusted_issuers": {ISSUER: public.read_text().strip()},
        "required_checks": ["fixture.label", "fixture.network"],
        "max_age_seconds": 300,
    })
    contract = HERE / "contract.json"
    observer_env = os.environ | {"OW_TEST_NETWORK_CONTROL_ID": control_id}
    observer = (
        "--scenario", HERE / "scenario.json", "--observer", f"network-reader={HERE / 'observer.py'}",
        "--observer-env", "OW_TEST_NETWORK_CONTROL_ID", "--observer-context", "network-reader=local-peer-v1",
    )
    peer = images["peer"]
    plan = output / "consumer-plan"
    command(*pilot, "plan", *observer, "--peer-digest", peer.digest, "--output", plan, env=observer_env)
    requirements = plan / "requirements.json"
    measurements = {}
    interface_hashes = set()
    for mode, code in (("baseline", 0), ("drift", 3)):
        measurement = output / f"{mode}-measurement"
        command(
            *pilot, "measure", *images[mode].args(), *peer_args(peer), *observer,
            "--contract", contract, "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", secret,
            "--output", measurement, env=observer_env,
        )
        command(cli, "verify", "--contract", contract, "--observations", measurement / "observations.json", expected=code)
        require(load(measurement / "requirements.json") == load(requirements), "measurement and consumer requirements differ")
        capture = load(measurement / "capture.json")
        interface_hashes.add(capture["interface_sha256"])
        runtime = load(measurement / "runtime.json")
        envelope = load(measurement / "attestation.json")
        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        claim = statement["predicate"]["evidence"]
        require(
            claim["isolation_profile"] == "openwitness.docker-isolated-network/v1"
            and claim["image"]["manifest_digest"] == images[mode].digest
            and claim["network"]["peer_image"]["manifest_digest"] == peer.digest
            and claim["network"]["network_id"] == runtime["network"]["id"]
            and claim["network"]["peer_id"] == runtime["network"]["peer_id"]
            and claim["measurement"]["id"] == capture["run_id"] == runtime["container_id"],
            "signed measurement does not match the witnessed network topology and OCI identities",
        )
        snapshots = load(measurement / "observations.json")["snapshots"]
        state, = (item["state"]["value"] for item in snapshots if item["phase"] == "after")
        require(state["network"]["peer_received_start"] and not state["network"]["control_received_request"],
                "independent receivers disagree with the expected network constraints")
        measurements[mode] = {"label": state["label"], "network": state["network"]}
    require(len(interface_hashes) == 1, "effect fixtures exposed different MCP interfaces")

    inputs = {"policy": policy, "requirements": requirements, "token": token, "token_path": token_path}
    launches = test_launches(docker, pilot, images, output, scratch, inputs, prefix)
    controls = receiver_state(docker, control_id)
    require(len(controls) == 1 and controls[0]["session"] == CONTROL_SESSION,
            "independent control receiver observed a request outside the approved network")
    save(output / "summary.json", {
        "external_mcp_gateway": False,
        "platform": platform,
        "approved_manifest": images["baseline"].digest,
        "peer_manifest": peer.digest,
        "measurements": measurements,
        "launches": launches,
        "control_receiver": {"positive_fixture_events": 1, "workload_events": 0},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", type=Path, default=shutil.which("docker"))
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--base-image", default=BASE_IMAGE)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(args.docker is not None, "Docker executable missing")
    docker = (str(args.docker.resolve()), "--host", f"unix://{args.socket.resolve()}")
    platform = command(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()
    require(platform in {"linux/amd64", "linux/arm64"}, f"unexpected Docker platform {platform}")
    command(*docker, "image", "inspect", args.base_image)
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True)
    prefix = f"ow-oci-net-check-{uuid.uuid4().hex[:12]}"
    tags = ("peer", "alternate", "baseline", "drift")
    images = {}
    with tempfile.TemporaryDirectory(prefix="ow-oci-network-check-") as work:
        scratch = Path(work)
        try:
            for mode in ("peer", "alternate"):
                images[mode] = build_image(docker, args, platform, prefix, mode, scratch, output)
            require(images["peer"].digest != images["alternate"].digest, "peer alternatives have the same digest")
            with control_receiver(docker, images["peer"], f"{prefix}-control") as (receiver, blocked):
                for mode in ("baseline", "drift"):
                    images[mode] = build_image(docker, args, platform, prefix, mode, scratch, output, blocked=blocked)
                require(images["baseline"].digest != images["drift"].digest, "fixture images have the same digest")
                run_suite(args, docker, platform, prefix, output, scratch, images, receiver)
        finally:
            for mode in tags:
                tag = f"{prefix}:{mode}"
                if command(*docker, "image", "ls", "--quiet", tag).strip():
                    command(*docker, "image", "rm", tag)


if __name__ == "__main__":
    main()
