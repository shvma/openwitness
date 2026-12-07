"""Check the rendered Helm deployment boundary without contacting a cluster."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


CHART = Path(__file__).resolve().parents[2] / "deploy/helm/openwitness"
IMAGE = f"registry.example/openwitness/gate@sha256:{'a' * 64}"
CATALOG_SHA256 = "b" * 64
HELM = os.environ.get("OW_HELM") or shutil.which("helm")


@unittest.skipUnless(HELM, "Helm is required")
class HelmBoundaryTests(unittest.TestCase):
    def render(self, *args, image=IMAGE):
        return subprocess.run(
            [
                HELM, "template", "gate", str(CHART),
                "--set-string", f"image.reference={image}",
                "--set-string", "catalog.configMapName=catalog-v1",
                "--set-string", f"catalog.expectedSha256={CATALOG_SHA256}",
                *args,
            ],
            check=False, capture_output=True, text=True, timeout=10,
        )

    def documents(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return {obj["kind"]: obj for obj in yaml.safe_load_all(result.stdout) if obj}

    def test_default_pod_boundary(self):
        objects = self.documents(self.render())
        self.assertEqual(set(objects), {"Deployment", "Service", "NetworkPolicy"})
        spec = objects["Deployment"]["spec"]
        self.assertEqual(spec["strategy"], {"type": "Recreate"})
        pod = spec["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["nodeSelector"]["kubernetes.io/os"], "linux")
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        gate, = pod["containers"]
        self.assertEqual(gate["image"], IMAGE)
        self.assertIn("--allow-non-loopback", gate["args"])
        self.assertNotIn("--metrics", gate["args"])
        self.assertIn(CATALOG_SHA256, gate["args"])
        self.assertFalse(gate["securityContext"]["allowPrivilegeEscalation"])
        self.assertTrue(gate["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(gate["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(gate["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertEqual(gate["livenessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(pod["volumes"][0]["configMap"], {"name": "catalog-v1", "defaultMode": 0o444})
        self.assertTrue(gate["volumeMounts"][0]["readOnly"])
        self.assertEqual(objects["Service"]["spec"]["type"], "ClusterIP")
        network = objects["NetworkPolicy"]["spec"]
        self.assertEqual(network["podSelector"], spec["selector"])
        self.assertEqual(network["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(network["ingress"], [])
        self.assertEqual(network["egress"], [])

    def test_metrics_opt_in_keeps_the_existing_network_boundary(self):
        enabled = self.documents(self.render("--set", "metrics.enabled=true"))
        baseline = self.documents(self.render())
        gate, = enabled["Deployment"]["spec"]["template"]["spec"]["containers"]
        self.assertIn("--metrics", gate["args"])
        for kind in ("NetworkPolicy", "Service"):
            self.assertEqual(enabled[kind], baseline[kind])

    def test_metrics_remain_disabled_without_the_new_values_block(self):
        objects = self.documents(self.render("--set", "metrics=null"))
        gate, = objects["Deployment"]["spec"]["template"]["spec"]["containers"]
        self.assertNotIn("--metrics", gate["args"])

    def test_replica_distribution_and_eviction_use_the_deployment_selector(self):
        objects = self.documents(self.render("--set", "replicaCount=3"))
        deployment = objects["Deployment"]["spec"]
        self.assertEqual(deployment["replicas"], 3)
        spread, = deployment["template"]["spec"]["topologySpreadConstraints"]
        self.assertEqual(spread["labelSelector"], deployment["selector"])
        self.assertEqual(spread["topologyKey"], "kubernetes.io/hostname")
        budget = objects["PodDisruptionBudget"]["spec"]
        self.assertEqual(budget, {"maxUnavailable": 1, "selector": deployment["selector"]})

    def test_catalog_digest_pin_is_mandatory(self):
        result = self.render("--set-string", "catalog.expectedSha256=")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expectedSha256", result.stderr)

    def test_mutable_image_and_unscoped_allow_are_rejected(self):
        result = self.render(image="registry.example/openwitness/gate:latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stderr, r"image[./]reference")
        with tempfile.TemporaryDirectory() as scratch:
            values = Path(scratch) / "values.yaml"
            values.write_text("networkPolicy:\n  ingressFrom:\n    - podSelector: {}\n")
            result = self.render("-f", str(values))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("podSelector", result.stderr)

    def test_cross_namespace_client_port_has_conjunctive_selectors(self):
        with tempfile.TemporaryDirectory() as scratch:
            values = Path(scratch) / "values.yaml"
            values.write_text(
                "networkPolicy:\n"
                "  ingressFrom:\n"
                "    - namespaceSelector:\n"
                "        matchLabels: {role: gateway-namespace}\n"
                "      podSelector:\n"
                "        matchLabels: {role: trusted-gateway}\n"
            )
            network = self.documents(self.render("-f", str(values)))["NetworkPolicy"]["spec"]
        self.assertEqual(network["egress"], [])
        self.assertEqual(network["ingress"], [{
            "ports": [{"port": 8089, "protocol": "TCP"}],
            "from": [{
                "namespaceSelector": {"matchLabels": {"role": "gateway-namespace"}},
                "podSelector": {"matchLabels": {"role": "trusted-gateway"}},
            }],
        }])
