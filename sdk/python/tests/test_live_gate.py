"""Run the installed SDK against the real gate with locally issued evidence."""

from base64 import b64decode, urlsafe_b64encode
from contextlib import ExitStack
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import json
import os
import secrets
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


def fixture_module(name):
    scripts = str(PROJECT / "scripts")
    sys.path.insert(0, scripts)
    try:
        return import_module(name)
    finally:
        sys.path.remove(scripts)


@unittest.skipUnless(BIN_DIR, "set OPENWITNESS_TEST_BIN_DIR to run the real gate tests")
class LiveGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.output = Path(cls.enter_context())
        cls.fixtures = {}
        qualified = os.environ.get("OPENWITNESS_TEST_FIXTURES_DIR")
        for script, label, directory in (
            ("demo.py", "single", "ow-demo"),
            ("suite-demo.py", "suite", "ow-suite"),
            ("provenance-demo.py", "provenance", "ow-provenance"),
        ):
            if qualified:
                # The qualification job already ran the demos with these binaries.
                fixture = Path(qualified) / directory
                if not fixture.is_dir():
                    raise ValueError(f"qualified SDK fixture is missing: {fixture}")
            else:
                fixture = cls.output / label
                subprocess.run(
                    [sys.executable, "-B", str(PROJECT / "scripts" / script),
                     "--bin-dir", BIN_DIR, "--output", str(fixture)],
                    check=True, capture_output=True, text=True, timeout=60,
                )
            cls.fixtures[label] = fixture

    @classmethod
    def enter_context(cls):
        cls.resources = ExitStack()
        cls.addClassCleanup(cls.resources.close)
        return cls.resources.enter_context(tempfile.TemporaryDirectory(prefix="openwitness-sdk-"))

    def gate(self, mode):
        # Reuse the project's gate readiness and teardown helpers for real loopback transport.
        real_gate = fixture_module("suite-demo").gate
        return real_gate(Path(BIN_DIR) / "openwitness", self.fixtures[mode] / "consumer" / "catalog.json")

    def test_single_allow_deny_review_and_revision_pin(self):
        with self.gate("single") as (_, origin):
            diagnostic = Client(origin)
            diagnostic.health()
            revision = diagnostic.readiness()
            client = Client(origin, expected_catalog_sha256=revision)
            for label, status in (("baseline", DecisionStatus.ALLOW), ("candidate", DecisionStatus.DENY)):
                release = self.fixtures["single"] / "publisher" / f"release-{label}"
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
                    trial = self.fixtures["suite"]
                    digest = load(trial / "publisher" / evidence / "acl" / "capture.json")["artifact_sha256"]
                    items = load(trial / "consumer" / f"{name}.attestations.json")["attestations"]
                    result = client.admit_suite(Subject(NAME, digest), items)
                    self.assertEqual(result.status, status)
                    self.assertEqual(result.coverage.missing, 1 if name == "partial" else 0)

    def test_submit_checkpoint_to_live_receiver(self):
        trial = self.fixtures["provenance"]
        signed = trial / "baseline"
        verified = load(signed / "verified-journal.json")
        store = self.output / "sdk-checkpoints"
        store.mkdir(mode=0o700)
        token = secrets.token_hex(32)
        token_file = self.output / "sdk-token"
        token_file.touch(mode=0o600, exist_ok=False)
        token_file.write_text(token + "\n", encoding="utf-8")
        cli = Path(BIN_DIR) / "openwitness"
        receiver = fixture_module("provenance-demo").receiver
        envelope = load(signed / "checkpoint.json")
        envelope["payload"] = urlsafe_b64encode(b64decode(envelope["payload"])).decode().rstrip("=")
        checkpoint = json.dumps(envelope)
        checkpoint_sha256 = sha256(checkpoint.encode()).hexdigest()
        journal = (signed / "journal.jsonl").read_bytes().decode("utf-8")
        with receiver(cli, store, trial / "provenance-policy.json", token_file) as port:
            client = Client(f"http://127.0.0.1:{port}", bearer_token=token)
            client.health()
            receipt = client.submit_checkpoint(
                journal, checkpoint, checkpoint_sha256=checkpoint_sha256,
                run_id=verified["run_id"], artifact_sha256=verified["artifact_sha256"],
            )
        self.assertEqual(receipt.checkpoint_sha256, checkpoint_sha256)
        self.assertEqual(receipt.head_sha256, verified["head_sha256"])
        self.assertEqual(receipt.entry_count, verified["entry_count"])
        self.assertTrue(any(store.glob("*.json")))
