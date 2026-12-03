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


def check_network(kube, image, service_ip):
    outcomes = {}
    for access in ("allowed", "blocked"):
        name = f"network-{access}"
        pod = {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "labels": {"ow-delivery-probe": access}},
            "spec": {
                "restartPolicy": "Never",
                "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                    "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "probe", "image": image, "imagePullPolicy": "IfNotPresent",
                    "command": ["sh", "-ec",
                                'for attempt in 1 2 3; do if wget -q -T 2 -O /dev/null "$1"; then '
                                'echo reachable; exit 0; fi; done; echo unreachable',
                                "network-probe", f"http://{service_ip}:8089/healthz"],
                    "securityContext": {"allowPrivilegeEscalation": False,
                                        "capabilities": {"drop": ["ALL"]}},
                }],
            },
        }
        run(*kube, "create", "-f", "-", input_data=json.dumps(pod))
        run(*kube, "wait", "--for=jsonpath={.status.phase}=Succeeded", f"pod/{name}", "--timeout=45s")
        markers = run(*kube, "logs", name).strip().splitlines()
        outcomes[access] = markers[-1] if markers else ""
    require(outcomes == {"allowed": "reachable", "blocked": "unreachable"},
            f"network policy did not select the intended clients: {outcomes}")
    return outcomes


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
        peers = [{"podSelector": {"matchLabels": {"ow-delivery-probe": "allowed"}}}]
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
    image_id = pods["items"][0]["status"]["containerStatuses"][0]["imageID"]
    with forward(kube) as url:
        fingerprint, cases = decisions(url, demo)
    require(fingerprint == expected, "the deployed catalog does not match the rollout pin")
    network = check_network(kube, args.probe_image, service["spec"]["clusterIP"]) if args.probe_image else None
    revocation = check_revocation(kube, install, binary, bundle, demo, fingerprint)
    return {"kubernetes": json.loads(run(*base, "version", "-o", "json"))["serverVersion"]["gitVersion"],
            "image": args.image, "running_image_id": image_id, "catalog_sha256": fingerprint,
            "namespace_pod_security": "restricted", "external_mcp_gateway": False,
            "decisions": cases, "network": network, "revocation": revocation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--image", required=True, help="Approved gate image reference, pinned by digest.")
    parser.add_argument("--probe-image", help="Approved digest-pinned image with sh and BusyBox wget.")
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--chart", type=Path, default=ROOT / "deploy/helm/openwitness")
    parser.add_argument("--helm", default="helm")
    args = parser.parse_args()
    if args.probe_image and not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", args.probe_image):
        parser.error("--probe-image must be pinned by digest")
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
        try:
            report = test_deployment(args, namespace, base, demo)
        finally:
            run(*base, "delete", "namespace", namespace, "--wait=true", "--timeout=90s")
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"Kubernetes SDK decisions verified: {', '.join(report['decisions'])}")


if __name__ == "__main__":
    main()
