"""Run the installed SDK against the real gate with locally issued evidence."""

from contextlib import ExitStack
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

from openwitness_sdk import AdmissionUnavailable, CatalogMismatch, Client, DecisionStatus, Subject

PROJECT = Path(__file__).resolve().parents[3]
BIN_DIR = os.environ.get("OPENWITNESS_TEST_BIN_DIR")
NAME = "example/draft-mcp"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@unittest.skipUnless(BIN_DIR, "set OPENWITNESS_TEST_BIN_DIR to run the real gate tests")
class LiveGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.output = Path(cls.enter_context())
        for script, label in (("demo.py", "single"), ("suite-demo.py", "suite")):
            subprocess.run(
                [sys.executable, "-B", str(PROJECT / "scripts" / script),
                 "--bin-dir", BIN_DIR, "--output", str(cls.output / label)],
                check=True, capture_output=True, text=True, timeout=60,
            )

    @classmethod
    def enter_context(cls):
        cls.resources = ExitStack()
        cls.addClassCleanup(cls.resources.close)
        return cls.resources.enter_context(tempfile.TemporaryDirectory(prefix="openwitness-sdk-"))

    def gate(self, mode):
        # Reuse the project's gate readiness and teardown helpers for real loopback transport.
        scripts = str(PROJECT / "scripts")
        sys.path.insert(0, scripts)
        try:
            from importlib import import_module

            real_gate = import_module("suite-demo").gate
        finally:
            sys.path.remove(scripts)
        return real_gate(Path(BIN_DIR) / "openwitness", self.output / mode / "consumer" / "catalog.json")

    def test_single_allow_deny_review_and_revision_pin(self):
        with self.gate("single") as (_, origin):
            diagnostic = Client(origin)
            diagnostic.health()
            revision = diagnostic.readiness()
            client = Client(origin, expected_catalog_sha256=revision)
            for label, status in (("baseline", DecisionStatus.ALLOW), ("candidate", DecisionStatus.DENY)):
                release = self.output / "single" / "publisher" / f"release-{label}"
                subject = Subject(NAME, load(release / "capture.json")["artifact_sha256"])
                attestation = load(release / "attestation.json")
                decision = client.admit(subject, attestation)
                self.assertEqual(decision.status, status)
                self.assertEqual(decision.catalog_sha256, revision)
                if status is DecisionStatus.DENY:
                    self.assertIn("drift", [reason.code for reason in decision.reasons])
            self.assertEqual(client.admit(subject).status, DecisionStatus.REVIEW)
            with self.assertRaises(CatalogMismatch):
                Client(origin, expected_catalog_sha256="0" * 64).admit(subject)
            with self.assertRaises(AdmissionUnavailable) as unknown:
                client.admit(Subject("example/not-configured", subject.sha256))
            self.assertEqual(unknown.exception.http_status, 404)

    def test_suite_allow_deny_and_missing_scenario(self):
        with self.gate("suite") as (_, origin):
            client = Client(origin, expected_catalog_sha256=Client(origin).readiness())
            for name, evidence, status in (
                ("complete", "baseline", DecisionStatus.ALLOW),
                ("candidate", "candidate", DecisionStatus.DENY),
                ("partial", "baseline", DecisionStatus.REVIEW),
            ):
                with self.subTest(name=name):
                    trial = self.output / "suite"
                    digest = load(trial / "publisher" / evidence / "acl" / "capture.json")["artifact_sha256"]
                    items = load(trial / "consumer" / f"{name}.attestations.json")["attestations"]
                    result = client.admit_suite(Subject(NAME, digest), items)
                    self.assertEqual(result.status, status)
                    self.assertEqual(result.coverage.missing, 1 if name == "partial" else 0)
