#!/usr/bin/env python3
"""Check the installed Python SDK against the Helm deployment in a test cluster."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import selectors
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from openwitness_sdk import CatalogMismatch, Client, DecisionStatus, Subject


ROOT = Path(__file__).resolve().parents[2]
SUBJECT = "example/draft-mcp"


def run(*command, input_data=None):
    result = subprocess.run(command, input=input_data, text=True, capture_output=True, timeout=150)
    if result.returncode:
        raise RuntimeError(f"{' '.join(map(str, command))}\n{result.stdout}{result.stderr}")
    return result.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def forward(kube):
    command = [*kube, "port-forward", "--address", "127.0.0.1", "service/ow-delivery", ":8089"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                require(selector.select(timeout=20), "port-forward timed out")
            line = process.stdout.readline()
            found = re.fullmatch(r"Forwarding from 127\.0\.0\.1:(\d+) -> 8089\n", line)
            require(found is not None, f"port-forward failed: {line}")
            yield f"http://127.0.0.1:{found[1]}"
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def decisions(url, demo):
    health_client = Client(url)
    health_client.health()
    fingerprint = health_client.readiness()
    client = Client(url, expected_catalog_sha256=fingerprint)
    cases = {}

    for mode, expected, with_evidence in (
        ("release-baseline", DecisionStatus.ALLOW, True),
        ("release-candidate", DecisionStatus.DENY, True),
        ("release-baseline", DecisionStatus.REVIEW, False),
    ):
        capture = load(demo / "publisher" / mode / "capture.json")
        subject = Subject(SUBJECT, capture["artifact_sha256"])
        envelope = load(demo / "consumer" / f"{mode}.dsse.json") if with_evidence else None
        result = client.admit(subject, envelope)
        require(result.status is expected, f"{mode} returned {result.status} instead of {expected}")
        require(result.subject == subject and result.catalog_sha256 == fingerprint, "response binding")
        require(result.allowed == (expected is DecisionStatus.ALLOW), "only allow can approve")
        cases[expected.value] = [reason.code for reason in result.reasons]

    try:
        Client(url, expected_catalog_sha256="0" * 64).admit(subject, None)
    except CatalogMismatch:
        cases["stale_catalog"] = "rejected"
    else:
        raise RuntimeError("stale pinned catalog was accepted")
    return fingerprint, cases


def catalog_fingerprint(binary, bundle):
    with tempfile.TemporaryDirectory(prefix="ow-catalog-") as temporary:
        directory = Path(temporary)
        for name, value in bundle["data"].items():
            (directory / name).write_text(value, encoding="utf-8")
        return run(binary, "catalog-fingerprint", "--catalog", directory / "catalog.json").strip()


def check_revocation(kube, install, binary, bundle, demo, old_fingerprint):
    mode = "release-baseline"
    capture = load(demo / "publisher" / mode / "capture.json")
    subject = Subject(SUBJECT, capture["artifact_sha256"])
    envelope = load(demo / "consumer" / f"{mode}.dsse.json")
    policy = json.loads(bundle["data"]["policy.json"])
    policy["revoked_subjects"] = [subject.sha256]
    bundle["data"]["policy.json"] = json.dumps(policy)
    bundle["metadata"]["name"] = "ow-demo-catalog-v2"
    run(*kube, "create", "-f", "-", input_data=json.dumps(bundle))
    expected = catalog_fingerprint(binary, bundle)
    run(*install, "--set-string", "catalog.configMapName=ow-demo-catalog-v2",
        "--set-string", f"catalog.expectedSha256={expected}")
    with forward(kube) as url:
        new_fingerprint = Client(url).readiness()
        require(new_fingerprint == expected and new_fingerprint != old_fingerprint,
                "revoked catalog fingerprint does not match the rollout pin")
        try:
            Client(url, expected_catalog_sha256=old_fingerprint).admit(subject, envelope)
        except CatalogMismatch:
            pass
        else:
            raise RuntimeError("previous catalog pin still accepted after replacement")
        result = Client(url, expected_catalog_sha256=new_fingerprint).admit(subject, envelope)
        reasons = [reason.code for reason in result.reasons]
        require(result.status is DecisionStatus.DENY and "revoked_subject" in reasons,
                f"revoked release received {result.status}: {reasons}")
    return {"catalog_sha256": new_fingerprint, "old_pin_rejected": True, "reasons": reasons}


def probe_security():
    return {"runAsNonRoot": True, "runAsUser": 65532, "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}


def probe_container(name, image, url):
    return {
        "name": name, "image": image, "securityContext": probe_security(),
        "command": ["sh", "-ec",
                    'for attempt in 1 2 3; do if wget -q -T 2 -O /dev/null "$1"; then '
                    'echo reachable; exit 0; fi; done; echo unreachable', "network-probe", url],
    }


def create_probe(kube, name, container, *, labels=None, node=None):
    pod = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "labels": labels or {}},
           "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                    "containers": [container]}}
    if node:
        pod["spec"]["nodeSelector"] = {"kubernetes.io/hostname": node}
        pod["spec"]["tolerations"] = [{"key": "node-role.kubernetes.io/control-plane",
                                        "operator": "Exists", "effect": "NoSchedule"}]
    run(*kube, "create", "-f", "-", input_data=json.dumps(pod))


def pod_outcome(kube, name):
    run(*kube, "wait", "--for=jsonpath={.status.phase}=Succeeded", f"pod/{name}", "--timeout=45s")
    return probe_outcome(run(*kube, "logs", name))


def probe_outcome(logs):
    markers = logs.strip().splitlines()
    return markers[-1] if markers else ""


def check_network(kube, other_kube, image, service_ip, gate_pod, gate_node, probe_node):
    outcomes = {}
    if probe_node:
        require(probe_node != gate_node, "choose a probe node different from the Gate node")
    gate_url = f"http://{service_ip}:8089/healthz"
    for access, client, label in (
        ("allowed", kube, "allowed"),
        ("wrong_label", kube, "blocked"),
        ("wrong_namespace", other_kube, "allowed"),
    ):
        name = f"network-{access.replace('_', '-')}"
        create_probe(client, name, probe_container("probe", image, gate_url),
                     labels={"ow-delivery-probe": label}, node=probe_node)
        outcomes[access] = pod_outcome(client, name)

    # Prove the same target is reachable from an ordinary Pod before probing
    # egress from the Gate Pod's own network namespace.
    echo = "network-echo"
    create_probe(other_kube, echo, {
        "name": "echo", "image": image, "securityContext": probe_security(),
        "command": ["python3", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", "/tmp"],
        "readinessProbe": {"httpGet": {"path": "/", "port": 8080}},
    }, node=probe_node)
    run(*other_kube, "wait", "--for=condition=Ready", f"pod/{echo}", "--timeout=45s")
    echo_ip = run(*other_kube, "get", f"pod/{echo}", "-o", "jsonpath={.status.podIP}").strip()
    require(bool(echo_ip), "network control Pod has no IP")
    echo_host = f"[{echo_ip}]" if ":" in echo_ip else echo_ip
    echo_url = f"http://{echo_host}:8080/"
    create_probe(kube, "network-egress-control", probe_container("probe", image, echo_url), node=gate_node)
    outcomes["egress_control"] = pod_outcome(kube, "network-egress-control")
    probe = "network-egress-gate"
    container = probe_container(probe, image, echo_url)
    run(*kube, "patch", f"pod/{gate_pod}", "--subresource=ephemeralcontainers", "--type=merge",
        "-p", json.dumps({"spec": {"ephemeralContainers": [container]}}))
    expires = time.monotonic() + 45
    while time.monotonic() < expires:
        state = load_kube_pod(kube, gate_pod)
        terminals = [entry["state"]["terminated"] for entry in state.get("ephemeralContainerStatuses", [])
                     if entry["name"] == probe and "terminated" in entry.get("state", {})]
        if terminals:
            require(terminals[0]["exitCode"] == 0, "Gate egress probe failed")
            outcomes["gate_egress"] = probe_outcome(run(*kube, "logs", gate_pod, "-c", probe))
            break
        time.sleep(0.5)
    require(outcomes == {"allowed": "reachable", "wrong_label": "unreachable",
                         "wrong_namespace": "unreachable", "egress_control": "reachable",
                         "gate_egress": "unreachable"}, f"NetworkPolicy outcomes differ: {outcomes}")
    return outcomes


def load_kube_pod(kube, name):
    return json.loads(run(*kube, "get", f"pod/{name}", "-o", "json"))["status"]


def test_deployment(args, namespace, base, demo):
    kube = [*base, "--namespace", namespace]
    consumer = demo / "consumer"
    bundle = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "ow-demo-catalog"},
        "immutable": True,
        "data": {
            "catalog.json": json.dumps({
                "schema": "openwitness.gate/v1",
                "subjects": [{"name": SUBJECT, "contract": "contract.json", "policy": "policy.json",
                              "requirements": "requirements.json"}],
            }),
            "contract.json": (ROOT / "examples/draft/effect-contract.json").read_text(encoding="utf-8"),
            "policy.json": (consumer / "policy.json").read_text(encoding="utf-8"),
            "requirements.json": (consumer / "release-baseline.requirements.json").read_text(encoding="utf-8"),
        },
    }
    run(*kube, "create", "-f", "-", input_data=json.dumps(bundle))
    install = [
        args.helm, "upgrade", "--install", "delivery", args.chart, "--kubeconfig", args.kubeconfig,
        "--kube-context", args.context, "--namespace", namespace, "--wait", "--timeout", "100s",
        "--set-string", f"image.reference={args.image}",
    ]
    if args.probe_image:
        peers = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
                  "podSelector": {"matchLabels": {"ow-delivery-probe": "allowed"}}}]
        install.extend(["--set-json", f"networkPolicy.ingressFrom={json.dumps(peers)}"])
    binary = args.bin_dir.resolve() / "openwitness"
    expected = catalog_fingerprint(binary, bundle)
    run(*install, "--set-string", "catalog.configMapName=ow-demo-catalog",
        "--set-string", f"catalog.expectedSha256={expected}")
    service = json.loads(run(*kube, "get", "service/ow-delivery", "-o", "json"))
    require(service["spec"]["type"] == "ClusterIP", "the gate service is not private")
    deployment = json.loads(run(*kube, "get", "deployment/ow-delivery", "-o", "json"))
    spec = deployment["spec"]["template"]["spec"]
    container = spec["containers"][0]
    require(spec["automountServiceAccountToken"] is False, "unexpected service account token")
    require(container["image"] == args.image, "unexpected deployment image")
    require(container["securityContext"]["readOnlyRootFilesystem"] is True, "writable root")
    require(container["volumeMounts"][0]["readOnly"] is True, "writable catalog")
    policies = json.loads(run(*kube, "get", "networkpolicy", "-o", "json"))
    require(len(policies["items"]) == 1 and "Egress" in policies["items"][0]["spec"]["policyTypes"],
            "network policy missing")
    pods = json.loads(run(*kube, "get", "pods", "-l", "app.kubernetes.io/instance=delivery", "-o", "json"))
    [gate] = [pod for pod in pods["items"] if not pod["metadata"].get("deletionTimestamp")]
    [runtime] = [status for status in gate["status"]["containerStatuses"] if status["name"] == "gate"]
    require(runtime["ready"] and runtime["imageID"], "the Gate Pod has no ready runtime image")
    image_id = runtime["imageID"]
    if args.expected_runtime_digest:
        image_digest = image_id.rsplit("@", 1)[-1].rsplit("://", 1)[-1]
        require(image_digest == args.expected_runtime_digest, "the running Gate digest differs from its pin")
    with forward(kube) as url:
        fingerprint, cases = decisions(url, demo)
    require(fingerprint == expected, "the deployed catalog does not match the rollout pin")
    network = None
    if args.probe_image:
        network = check_network(kube, [*base, "--namespace", f"{namespace}-other"],
                                args.probe_image, service["spec"]["clusterIP"],
                                gate["metadata"]["name"], gate["spec"]["nodeName"], args.probe_node)
    revocation = check_revocation(kube, install, binary, bundle, demo, fingerprint)
    return {"kubernetes": json.loads(run(*base, "version", "-o", "json"))["serverVersion"]["gitVersion"],
            "image": args.image, "running_image_id": image_id, "catalog_sha256": fingerprint,
            "namespace_pod_security": "restricted", "external_mcp_gateway": False,
            "decisions": cases, "network": network, "gate_node": gate["spec"]["nodeName"],
            "probe_node": args.probe_node, "revocation": revocation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--image", required=True, help="Approved gate image reference, pinned by digest.")
    parser.add_argument("--probe-image", help="Approved digest-pinned image with Python 3, sh and BusyBox wget.")
    parser.add_argument("--probe-node", help="Place network probes on this node to exercise a second node.")
    parser.add_argument("--expected-runtime-digest", help="Expected digest as reported by this cluster's runtime.")
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--chart", type=Path, default=ROOT / "deploy/helm/openwitness")
    parser.add_argument("--helm", default="helm")
    args = parser.parse_args()
    if args.probe_image and not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", args.probe_image):
        parser.error("--probe-image must be pinned by digest")
    if args.probe_node and not args.probe_image:
        parser.error("--probe-node requires --probe-image")
    if args.expected_runtime_digest and not re.fullmatch(r"sha256:[0-9a-f]{64}", args.expected_runtime_digest):
        parser.error("--expected-runtime-digest must be a SHA-256 digest")
    args.bin_dir = args.bin_dir.resolve()
    base = ["kubectl", "--kubeconfig", args.kubeconfig, "--context", args.context]
    namespace = f"ow-delivery-{uuid4().hex[:12]}"
    namespace_spec = {
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": namespace, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}},
    }
    with tempfile.TemporaryDirectory(prefix="ow-delivery-") as scratch:
        demo = Path(scratch) / "demo"
        run(sys.executable, "-B", ROOT / "scripts/demo.py", "--bin-dir", args.bin_dir, "--output", demo)
        run(*base, "create", "-f", "-", input_data=json.dumps(namespace_spec))
        namespaces = [namespace]
        try:
            if args.probe_image:
                other = f"{namespace}-other"
                namespace_spec["metadata"]["name"] = other
                run(*base, "create", "-f", "-", input_data=json.dumps(namespace_spec))
                namespaces.append(other)
            report = test_deployment(args, namespace, base, demo)
        finally:
            run(*base, "delete", "namespace", *namespaces, "--wait=true", "--timeout=90s")
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"Kubernetes SDK decisions verified: {', '.join(report['decisions'])}")


if __name__ == "__main__":
    main()
