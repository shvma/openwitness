#!/usr/bin/env python3
"""Exercise the isolated OCI pilot with local Docker images and MCP over stdio."""

import argparse
import base64
from contextlib import closing
from dataclasses import dataclass, replace
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ISSUER = "openwitness.oci-test-issuer"
SUBJECT = "example/oci-fixture"
SUITE_SUBJECT = "example/oci-suite"
BASE_IMAGE = "python:3.12-alpine@sha256:5789aa194f757888f41fa3d48e14b6feaa1b57c0af0b56fcb1372d6474d3bff0"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
CHECKS = ["fixture.container", "fixture.label", "fixture.sandbox"]
ZERO_TIME = "0001-01-01T00:00:00Z"


@dataclass(frozen=True)
class Image:
    manifest: Path
    config: Path
    digest: str
    platform: str

    def args(self):
        return (
            "--manifest", self.manifest, "--config", self.config,
            "--digest", self.digest, "--platform", self.platform,
        )


def command(*argv, expected=0, env=None):
    done = subprocess.run([str(item) for item in argv], text=True, capture_output=True, timeout=120, env=env)
    if done.returncode != expected:
        executable = " ".join(str(item) for item in argv[:2])
        raise RuntimeError(f"{executable} returned {done.returncode}, expected {expected}\n{done.stdout}{done.stderr}")
    return done.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def extract_oci(bundle, output, platform):
    with tarfile.open(bundle) as archive:
        def read_member(name):
            member = archive.getmember(name)
            require(member.isfile() and member.size < 1024 * 1024, f"invalid image metadata {name}")
            return archive.extractfile(member).read()

        def read_blob(descriptor):
            address = descriptor["digest"]
            require(DIGEST.fullmatch(address), "invalid OCI descriptor digest")
            blob = address.replace(":", "/", 1)
            data = read_member(f"blobs/{blob}")
            require(len(data) == descriptor["size"] and digest(data) == address, "invalid OCI descriptor bytes")
            return data

        desc, = json.loads(read_member("index.json"))["manifests"]
        if desc["mediaType"] == INDEX:
            desc, = json.loads(read_blob(desc))["manifests"]
        require(desc["mediaType"] == MANIFEST, "image store did not export a single OCI platform manifest")
        manifest = read_blob(desc)
        config = read_blob(json.loads(manifest)["config"])
    image_config = json.loads(config)
    require(f"{image_config['os']}/{image_config['architecture']}" == platform, "unexpected fixture platform")
    output.mkdir()
    manifest_file = output / "manifest.json"
    config_file = output / "config.json"
    manifest_file.write_bytes(manifest)
    config_file.write_bytes(config)
    return Image(manifest_file, config_file, desc["digest"], platform)


def start_events(docker, since, until, scope):
    raw = command(
        *docker, "events", "--since", since, "--until", until,
        "--filter", "type=container", "--filter", "event=start", "--filter", scope,
        "--format", "{{json .}}",
    )
    return [json.loads(event)["Actor"]["ID"] for event in raw.splitlines()]


def assert_lifecycle(docker, runtime, allowed, started_at, completed_at, retained):
    container = runtime["container_id"]
    require(re.fullmatch(r"[a-f0-9]{64}", container), "runtime proof does not name a full container ID")
    before = runtime["before"]
    require(before["id"] == container and before["status"] == "created" and not before["running"], "container ran before admission")
    after = runtime["after"]
    if allowed:
        require(after["id"] == container and after["status"] == "running" and after["running"], "admitted container did not run")
    else:
        require(after is None, "a container without admission was started")
    require(runtime["removed"] is (not retained), "test container cleanup disagrees with launch mode")
    events = start_events(docker, started_at, completed_at, f"container={container}")
    expected = [container] if allowed else []
    require(events == expected, "Docker start events disagree with admission")


def fixture_boundaries(snapshots):
    return [
        (snapshot["phase"], snapshot["state"])
        for snapshot in snapshots
        if snapshot["observer"] == "oci-reader" and snapshot["resource"] == "fixture-container"
        and snapshot["phase"] in {"pre_start", "after"} and "call_id" not in snapshot
    ]


def prepare_kubernetes_suite(pilot, output, image, contract, policy, observe, private, trial_env):
    suite_output = output / "kubernetes-suite"
    suite_output.mkdir()
    alternate_scenario = suite_output / "second-scenario.json"
    alternate_contract = suite_output / "second-contract.json"
    scenario = load(HERE / "scenario.json")
    scenario["steps"][0]["id"] = "write-second"
    save(alternate_scenario, scenario)
    alternate = load(contract)
    alternate["steps"][0]["id"] = "write-second"
    for check in alternate["checks"]:
        if check.get("step") == "write":
            check["step"] = "write-second"
    save(alternate_contract, alternate)

    scenarios, attestations = [], {}
    for name, scenario_contract, observer_args in (
        ("initial", contract, observe),
        ("second", alternate_contract, ("--scenario", alternate_scenario, *observe[2:])),
    ):
        measured = suite_output / name
        command(
            *pilot, "measure", *image.args(), *observer_args, "--contract", scenario_contract,
            "--subject", SUITE_SUBJECT, "--issuer", ISSUER, "--private-key", private,
            "--output", measured, env=trial_env,
        )
        scenarios.append({
            "id": name, "contract": str(scenario_contract), "policy": str(policy),
            "requirements": str(measured / "requirements.json"),
        })
        attestations[name] = load(measured / "attestation.json")

    suite = suite_output / "suite.json"
    complete, incomplete = suite_output / "complete.json", suite_output / "incomplete.json"
    save(suite, {"schema": "openwitness.suite/v1", "scenarios": scenarios})
    for path, evidence in ((complete, attestations), (incomplete, {"initial": attestations["initial"]})):
        save(path, {"schema": "openwitness.suite-attestations/v1", "attestations": evidence})
    return suite, complete, incomplete


def pod_spec(approved, image, architecture, container_kind):
    spec = {"nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": architecture},
            "containers": [{"image": approved, "name": "fixture"}]}
    spec[container_kind] = [{"image": image, "name": "candidate"}]
    return spec


def check_kubernetes_admission(cli, output, images, contract, policy, requirements, good, drift, wrong, suite):
    namespace = "ow-fixture"
    registry = "registry.example/fixture"
    catalog = output / "kubernetes-catalog.json"
    approved, candidate = [f"{registry}@{images[mode].digest}" for mode in ("baseline", "drift")]
    mismatched = f"registry.example/other@{images['drift'].digest}"
    arch = images["baseline"].platform.split("/")[1]
    releases = []
    for mode, reference, envelope, ns in (
        ("baseline", approved, good, namespace),
        ("drift", candidate, drift, namespace),
        ("drift", mismatched, good, namespace),
        ("baseline", approved, wrong, "ow-bad-signature"),
    ):
        image = images[mode]
        releases.append({"namespace": ns, "image": reference, "platform": image.platform, "subject": SUBJECT,
                         "manifest": str(image.manifest), "config": str(image.config), "attestation": str(envelope)})
    suite_path, suite_complete, suite_incomplete = suite
    pod_file = output / "kubernetes-pinned-pod.json"
    save(pod_file, {"apiVersion": "v1", "kind": "Pod", "spec": pod_spec(approved, approved, arch, "containers")})
    pod_pin = command(cli, "kubernetes-pod-profile", "--pod", pod_file).strip()
    for namespace_name, attestations in (("ow-suite", suite_complete), ("ow-suite-incomplete", suite_incomplete)):
        image = images["baseline"]
        releases.append({
            "namespace": namespace_name, "image": approved, "platform": image.platform,
            "subject": SUITE_SUBJECT, "manifest": str(image.manifest), "config": str(image.config),
            "scenario_attestations": str(attestations), "pod_profile_sha256": pod_pin,
        })
    save(catalog, {
        "schema": "openwitness.gate/v1",
        "subjects": [
            {"name": SUBJECT, "contract": str(contract), "policy": str(policy), "requirements": str(requirements)},
            {"name": SUITE_SUBJECT, "suite": str(suite_path)},
        ],
        "kubernetes_releases": releases,
    })
    pin = command(cli, "catalog-fingerprint", "--catalog", catalog).strip()
    with subprocess.Popen([str(cli), "serve", "--catalog", str(catalog), "--listen", "127.0.0.1:0",
                           "--expected-catalog-sha256", pin], stderr=subprocess.PIPE, text=True) as gate:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(gate.stderr, selectors.EVENT_READ)
                require(selector.select(timeout=10), "Kubernetes admission server startup timed out")
            line = gate.stderr.readline().strip()
            match = re.fullmatch(r"openwitness listening on 127\.0\.0\.1:(\d+)", line)
            require(match is not None, f"unexpected Kubernetes admission startup: {line}")
            port = int(match[1])
            results = {}
            for name, image, ns, node_arch, container_kind, accepted in (
                ("measured-platform-manifest", approved, namespace, arch, "containers", True),
                ("recorded-drift", candidate, namespace, arch, "containers", False),
                ("mismatched-artifact", mismatched, namespace, arch, "containers", False),
                ("invalid-signature", approved, "ow-bad-signature", arch, "containers", False),
                ("unknown-namespace", approved, "ow-other", arch, "containers", False),
                ("different-platform", approved, namespace, "amd64" if arch == "arm64" else "arm64", "containers", False),
                ("mutable-image", f"{registry}:latest", namespace, arch, "containers", False),
                ("unapproved-init", candidate, namespace, arch, "initContainers", False),
                ("unapproved-ephemeral", candidate, namespace, arch, "ephemeralContainers", False),
                ("suite-and-profile", approved, "ow-suite", arch, "containers", True),
                ("suite-missing-scenario", approved, "ow-suite-incomplete", arch, "containers", False),
                ("profile-command-drift", approved, "ow-suite", arch, "containers", False),
                ("profile-scheduled-update", approved, "ow-suite", arch, "containers", True),
                ("profile-added-ephemeral", approved, "ow-suite", arch, "ephemeralContainers", False),
            ):
                spec = pod_spec(approved, image, node_arch, container_kind)
                if name == "profile-command-drift":
                    spec["containers"][0]["command"] = ["/bin/true"]
                ephemeral = container_kind == "ephemeralContainers"
                if name == "profile-scheduled-update":
                    spec["nodeName"] = "fixture-node"
                if name == "profile-added-ephemeral":
                    spec["containers"][0]["name"] = "candidate"
                review = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {
                    "uid": name, "namespace": ns, "resource": {"group": "", "version": "v1", "resource": "pods"},
                    "operation": "UPDATE" if ephemeral or "nodeName" in spec else "CREATE",
                    "subResource": "ephemeralcontainers" if ephemeral else "",
                    "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": ns}, "spec": spec},
                }}
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                    conn.request("POST", "/v1/kubernetes/admission", json.dumps(review), {"Content-Type": "application/json"})
                    response = conn.getresponse()
                    body = json.loads(response.read())
                    require(response.status == 200 and response.getheader("X-OpenWitness-Catalog-Sha256") == pin,
                            f"Kubernetes review {name} received an invalid response: {body}")
                    decision = body["response"]
                    require(decision["uid"] == name and decision["allowed"] is accepted,
                            f"Kubernetes review {name} returned {decision}")
                    if name in {"profile-command-drift", "profile-added-ephemeral"}:
                        require(decision["status"]["reason"] == "OpenWitnessPodProfileMismatch",
                                "profile drift was not reported")
                results[name] = accepted
            return results
        finally:
            if gate.poll() is None:
                gate.terminate()
                gate.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", default=shutil.which("docker"), type=Path)
    parser.add_argument("--socket", default="/var/run/docker.sock", type=Path)
    parser.add_argument("--base-image", default=BASE_IMAGE)
    parser.add_argument("--pull-base", action="store_true", help="pull the pinned fixture base before testing")
    parser.add_argument("--bin-dir", default=ROOT / "target/debug", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--export-approved-image", action="store_true", help="keep the measured fixture OCI archive for a local Kubernetes test")
    args = parser.parse_args()
    if args.docker is None:
        parser.error("docker was not found")
    docker = [args.docker.resolve(), "--host", f"unix://{args.socket}"]
    binaries = args.bin_dir.resolve()
    cli = binaries / "openwitness"
    pilot = [
        sys.executable, ROOT / "scripts/oci-pilot.py", "--docker", docker[0], "--socket", args.socket,
        "--bin-dir", binaries,
    ]
    platform = command(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()
    require(platform in {"linux/amd64", "linux/arm64"}, f"unexpected Docker platform {platform}")
    if args.pull_base:
        require(re.search(r"@sha256:[a-f0-9]{64}$", args.base_image), "fixture base must be pinned for a pull")
        command(*docker, "image", "pull", "--platform", platform, args.base_image)
    command(*docker, "image", "inspect", args.base_image)
    output = args.output.resolve()
    output.mkdir(parents=True)
    tags = {}
    images = {}
    prefix = "ow-oci-check-" + uuid.uuid4().hex[:12]
    trial_env = os.environ | {"OW_TEST_OBSERVER_CANARY": "ow-test-reader", "OW_TEST_SIGNER_CANARY": "ow-test-signer"}

    with tempfile.TemporaryDirectory(prefix="ow-oci-check-") as temp:
        scratch = Path(temp)
        try:
            for mode in ("baseline", "drift", "volume"):
                tag = f"{prefix}:{mode}"
                tags[mode] = tag
                target = "volume-fixture" if mode == "volume" else "fixture"
                command(
                    *docker, "build", "--network", "none", "--pull=false", "--provenance=false",
                    "--output", "type=image,oci-mediatypes=true", "--platform", platform, "--target", target,
                    "--build-arg", f"BASE_IMAGE={args.base_image}",
                    "--build-arg", f"FIXTURE_MODE={mode}", "--build-arg", f"FIXTURE_SESSION={prefix}",
                    "--tag", tag, HERE,
                )
                archive = scratch / f"{mode}.tar"
                command(*docker, "image", "save", "--output", archive, tag)
                images[mode] = extract_oci(archive, output / f"{mode}-image", platform)
            require(images["baseline"].digest != images["drift"].digest, "fixture manifest digests are identical")
            run_suite(cli, pilot, docker, scratch, output, images, trial_env)
            if args.export_approved_image:
                shutil.copyfile(scratch / "baseline.tar", output / "baseline-image.tar")
        finally:
            for tag in tags.values():
                listed = command(*docker, "image", "ls", "--quiet", tag).strip()
                if listed:
                    command(*docker, "image", "rm", tag)


def run_suite(cli, pilot, docker, scratch, output, images, trial_env):
    private = scratch / "publisher.key"
    public = output / "publisher.pub"
    policy = output / "policy.json"
    contract = HERE / "contract.json"
    command(cli, "keygen", "--private-key", private, "--public-key", public)
    save(
        policy,
        {
            "schema": "openwitness.trust-policy/v1",
            "trusted_issuers": {ISSUER: public.read_text().strip()},
            "required_checks": CHECKS,
            "max_age_seconds": 3600,
        },
    )
    observe = (
        "--scenario", HERE / "scenario.json", "--observer", f"oci-reader={HERE / 'observer.py'}",
        "--observer-env", "OW_TEST_OBSERVER_CANARY",
    )
    pinned = output / "consumer-plan"
    command(*pilot, "plan", *observe, "--output", pinned, env=trial_env)
    requirements = pinned / "requirements.json"
    interfaces = set()
    lifecycle = {}
    for mode, wanted in (("baseline", 0), ("drift", 3)):
        measured = output / f"{mode}-measurement"
        command(
            *pilot, "measure", *images[mode].args(), *observe, "--contract", contract, "--subject", SUBJECT,
            "--issuer", ISSUER, "--private-key", private, "--output", measured, env=trial_env,
        )
        command(cli, "verify", "--contract", contract, "--observations", measured / "observations.json", expected=wanted)
        require(load(measured / "requirements.json") == load(requirements), "publisher and consumer requirements differ")
        envelope = load(measured / "attestation.json")
        payload = json.loads(base64.b64decode(envelope["payload"], validate=True))
        signed_digest = payload["subject"][0]["digest"]["sha256"]
        require(f"sha256:{signed_digest}" == images[mode].digest, "signed subject is not the manifest digest")
        runtime = load(measured / "runtime.json")
        container = runtime["container_id"]
        claim = payload["predicate"]["evidence"]
        observations = load(measured / "observations.json")
        require(observations["run_id"] == container, "observed measurement container differs")
        require(fixture_boundaries(observations["snapshots"]) == [
            ("pre_start", {"status": "observed", "value": {"id": container, "status": "created"}}),
            ("after", {"status": "observed", "value": {"id": container, "status": "running"}}),
        ], "container boundary observations do not match Docker lifecycle")
        expected_signed_state = {"status": "observed", "value": {"id": container}}
        require(fixture_boundaries(claim["evidence"]["snapshots"]) == [
            ("pre_start", expected_signed_state), ("after", expected_signed_state),
        ], "signed boundary observations do not identify the measured container")
        lifecycle[mode] = {"pre_start": "created", "after": "running", "signed_container_id": container}
        measurement = claim["measurement"]
        require(measurement["id"] == container, "signed measurement container differs")
        require(measurement["status"] == "exited" and measurement["exit_code"] == 0, "signed measurement did not exit cleanly")
        for key in ("started_at", "finished_at"):
            require(measurement[key] not in ("", ZERO_TIME), f"signed measurement has no {key}")
            require(measurement[key] == runtime["after"][key], f"signed measurement differs from Docker {key}")
        interfaces.add(load(measured / "capture.json")["interface_sha256"])
    require(len(interfaces) == 1, "fixtures exposed different MCP interfaces")

    good = output / "baseline-measurement/attestation.json"
    drift = output / "drift-measurement/attestation.json"
    baseline = images["baseline"]
    baseline_capture = output / "baseline-measurement/capture.json"
    baseline_observations = output / "baseline-measurement/observations.json"
    legacy_capture = scratch / "legacy-capture.json"
    capture = load(baseline_capture)
    capture["artifact_sha256"] = baseline.digest.split(":", 1)[1]
    save(legacy_capture, capture)
    legacy = output / "legacy-attestation.json"
    artifact_input = ("--contract", contract, "--artifact", baseline.manifest, "--subject", SUBJECT)
    command(
        cli, "issue", *artifact_input, "--observations", baseline_observations, "--capture", legacy_capture,
        "--issuer", ISSUER, "--private-key", private, "--output", legacy,
    )
    command(
        cli, "admit", *artifact_input, "--attestation", legacy, "--policy", policy,
        "--requirements", requirements, "--output", output / "legacy-file-decision.json",
    )

    tampered_env = load(good)
    signature = tampered_env["signatures"][0]["sig"]
    tampered_env["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = output / "tampered.json"
    save(tampered, tampered_env)
    suite = prepare_kubernetes_suite(pilot, output, baseline, contract, policy, observe, private, trial_env)
    kubernetes = check_kubernetes_admission(
        cli, output, images, contract, policy, requirements, good, drift, tampered, suite,
    )
    different_requirements = output / "different-requirements.json"
    different = load(requirements)
    different["configuration_sha256"] = "0" * 64
    save(different_requirements, different)
    tests = {}

    def launch(case, image, attestation, code, status=None, *, selector=None, retain=False, pins=None):
        launch_output = output / case
        started_at = command(*docker, "info", "--format", "{{.SystemTime}}").strip()
        extra_args = ["--image", selector] if selector is not None else []
        if retain:
            extra_args.append("--keep-running")
        command(
            *pilot, "launch", *image.args(), "--contract", contract, "--subject", SUBJECT, "--attestation", attestation,
            "--policy", policy, "--requirements", pins or requirements, "--output", launch_output, *extra_args,
            env=trial_env,
            expected=code,
        )
        completed_at = command(*docker, "info", "--format", "{{.SystemTime}}").strip()
        if status:
            runtime = load(launch_output / "runtime.json")
            container = runtime["container_id"]
            try:
                decision = load(launch_output / "decision.json")
                require(decision["status"] == status, f"unexpected decision for {case}")
                require(runtime["image"]["manifest_digest"] == image.digest, "runtime image digest differs")
                assert_lifecycle(docker, runtime, code == 0, started_at, completed_at, retain)
                if retain:
                    inspected, = json.loads(command(*docker, "container", "inspect", container))
                    require(inspected["State"]["Running"], "retained container is not running")
                    require(inspected["ImageManifestDescriptor"]["digest"] == image.digest, "retained manifest differs")
            finally:
                if retain and re.fullmatch(r"[a-f0-9]{64}", container):
                    command(*docker, "container", "rm", "--force", "--volumes", container)
        else:
            events = start_events(docker, started_at, completed_at, f"image={selector or image.digest}")
            require(not events, f"Docker unexpectedly started the candidate in {case}")
        tests[case] = {"status": status or "runner_error", "exit_code": code}
        print(f"{case:<26} {tests[case]['status']}")

    launch("measured-image", baseline, good, 0, "allow")
    launch("retained-image", baseline, good, 0, "allow", retain=True)
    launch("observed-drift", images["drift"], drift, 3, "deny")
    launch("different-image", images["drift"], good, 3, "deny")
    launch("bad-signature", baseline, tampered, 3, "deny")
    launch("legacy-file-envelope", baseline, legacy, 3, "deny")
    launch("wrong-consumer-pins", baseline, good, 3, "deny", pins=different_requirements)
    launch("missing-attestation", baseline, output / "missing.json", 4, "review")

    bad_manifest = output / "unloaded-manifest.json"
    changed = baseline.manifest.read_bytes() + b"\n"
    bad_manifest.write_bytes(changed)
    launch("wrong-manifest-digest", replace(baseline, manifest=bad_manifest), good, 2)
    launch("unloaded-manifest", replace(baseline, manifest=bad_manifest, digest=digest(changed)), good, 2)
    launch("wrong-config", replace(baseline, config=images["drift"].config), good, 2)
    alternative = "linux/amd64" if baseline.platform == "linux/arm64" else "linux/arm64"
    launch("wrong-platform", replace(baseline, platform=alternative), good, 2)
    launch("wrong-engine-selector", baseline, good, 2, selector=images["drift"].digest)
    launch("image-declared-volume", images["volume"], good, 2)

    save(output / "summary.json", {
        "external_mcp_gateway": False,
        "platform": baseline.platform,
        "baseline_manifest": baseline.digest,
        "drift_manifest": images["drift"].digest,
        "measurement_boundaries": lifecycle,
        "checks": tests,
        "kubernetes_admission_reviews": kubernetes,
    })


if __name__ == "__main__":
    main()
