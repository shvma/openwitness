import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import openwitness_keel
from openwitness_keel.archive import (
    ARCHIVE_SCHEMA, SECTION_SCHEMA, Refused, archive, public_ref, references,
)


ROOT = Path(__file__).resolve().parents[4]
SYSTEM = "draft-agent"
DATE = "2026-12-10"
REF = "release-baseline"
KEY = "openwitness"


def example_entry():
    return {
        "system_id": SYSTEM, "date": DATE, "finding_id": None, "finding_root_cause": None,
        "subject": "example/draft-mcp",
        "artifact_sha256": "a" * 64, "scenario_sha256": "b" * 64,
        "historical_policy_sha256": "c" * 64, "attestation_sha256": "d" * 64,
        "evaluated_at": 1,
        "contract": "contract.json", "policy": "policy.json", "requirements": "requirements.json",
        "attestation": "evidence.dsse.json", "recorded_decision": "decision.json",
    }


def write_index(path, entry):
    path.write_text(json.dumps({"schema": ARCHIVE_SCHEMA, "references": {REF: entry}}), encoding="utf-8")


class ReferenceTests(unittest.TestCase):
    def test_native_validation_refuses_unknown_fields_and_assessment_changes(self):
        entry = example_entry()
        report = SimpleNamespace(system_id=SYSTEM, date=DATE, findings=[])
        evidence = public_ref(REF, entry)
        section = {"schema": SECTION_SCHEMA, "references": [evidence]}
        self.assertEqual(references(section, report, {REF: entry}), {REF: evidence})
        for edit in (
            {"status": "allow"}, {"artifact_sha256": "f" * 64},
            {"evaluated_at": True}, {"ref": "unknown-reference"}, {"finding_id": "T-UNRELATED"},
        ):
            with self.subTest(edit=edit), self.assertRaises(Refused):
                references({**section, "references": [evidence | edit]}, report, {REF: entry})
        with self.assertRaisesRegex(Refused, "duplicate"):
            references({**section, "references": [evidence, evidence]}, report, {REF: entry})
        report.date = "2026-12-11"
        with self.assertRaisesRegex(Refused, "another assessment"):
            references(section, report, {REF: entry})

    def test_optional_finding_must_be_present(self):
        entry = example_entry() | {"finding_id": "T-ONE", "finding_root_cause": "first"}
        first = SimpleNamespace(id="T-ONE", root_cause="first")
        second = SimpleNamespace(id="T-ONE", root_cause="second")
        report = SimpleNamespace(system_id=SYSTEM, date=DATE, findings=[first, second])
        evidence = public_ref(REF, entry)
        section = {"schema": SECTION_SCHEMA, "references": [evidence]}
        self.assertEqual(references(section, report, {REF: entry}), {REF: evidence})
        report.findings.append(first)
        with self.assertRaisesRegex(Refused, "ambiguous assessment finding"):
            references(section, report, {REF: entry})
        report.findings = [second]
        with self.assertRaisesRegex(Refused, "missing assessment finding"):
            references(section, report, {REF: entry})

    def test_archive_rejects_noncanonical_paths_and_duplicate_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "index.json"
            with patch.dict(os.environ, {"OPENWITNESS_KEEL_ARCHIVE": str(path)}):
                write_index(path, example_entry())
                self.assertIn(REF, archive()[1])
                for bad_path in ("../outside.json", "/outside.json", "./policy.json", "a//b.json"):
                    with self.subTest(bad_path=bad_path), self.assertRaises(Refused):
                        write_index(path, example_entry() | {"policy": bad_path})
                        archive()
                path.write_text('{"schema":"unused","schema":"unused"}', encoding="utf-8")
                with self.assertRaisesRegex(Refused, "invalid OpenWitness archive manifest"):
                    archive()


@unittest.skipUnless(
    os.environ.get("OPENWITNESS_BIN") and os.environ.get("OPENWITNESS_KEEL_TEST_FIXTURE_ROOT"),
    "requires the installed Keel extension, OpenWitness and the signed local demo output",
)
class NativeReplayTests(unittest.TestCase):
    def setUp(self):
        from keel import extensions
        from keel.config import settings
        from keel.services import report_service

        self.env = tempfile.TemporaryDirectory()
        self.addCleanup(self.env.cleanup)
        self.root = Path(self.env.name)
        self.reports = self.root / "reports"
        self.path = self.reports / SYSTEM / f"{DATE}.yaml"
        self.index = self.root / "index.json"
        patcher = patch.object(settings, "reports_dir", str(self.reports))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.dict(os.environ, {"OPENWITNESS_KEEL_ARCHIVE": str(self.index)})
        patcher.start()
        self.addCleanup(patcher.stop)
        extensions.installed.cache_clear()
        self.addCleanup(extensions.installed.cache_clear)
        self.assertIs(extensions.commands()["openwitness-evidence"], openwitness_keel.main)
        self.service = report_service
        report_service.create_report(SYSTEM, "Draft", "A test assessment.", "Fixture", date=DATE)
        report_service.update_report(SYSTEM, DATE, {
            "extensions": {"another-extension": {"flag": True}},
            "surfaces": [{
                "id": "S1", "kind": "entry", "name": "Fixture", "where": "test stand",
                "note": "The fixture only uses local data.",
            }],
        })
        self.entry = self.prepare_archive()

    def prepare_archive(self):
        demo = Path(os.environ["OPENWITNESS_KEEL_TEST_FIXTURE_ROOT"])
        baseline = json.loads((demo / "publisher/baseline/capture.json").read_text(encoding="utf-8"))
        entry = example_entry()
        sources = {
            "contract": ROOT / "examples/draft/effect-contract.json",
            "policy": demo / "consumer/policy.json",
            "requirements": demo / "consumer/baseline.requirements.json",
            "attestation": demo / "consumer/baseline.dsse.json",
            "recorded_decision": demo / "consumer/baseline.decision.json",
        }
        for key, source in sources.items():
            shutil.copyfile(source, self.root / entry[key])
        fingerprint = subprocess.run(
            [
                os.environ["OPENWITNESS_BIN"], "replay", "fingerprint",
                "--contract", str(self.root / entry["contract"]),
                "--policy", str(self.root / entry["policy"]),
                "--requirements", str(self.root / entry["requirements"]),
            ],
            env={}, text=True, capture_output=True, timeout=15, check=True,
        ).stdout.strip()
        entry.update(
            artifact_sha256=baseline["artifact_sha256"],
            scenario_sha256=baseline["scenario_sha256"],
            historical_policy_sha256=fingerprint,
            attestation_sha256=hashlib.sha256((self.root / entry["attestation"]).read_bytes()).hexdigest(),
            evaluated_at=baseline["completed_at"],
        )
        write_index(self.index, entry)
        return entry

    def test_native_attachment_is_minimized_idempotent_and_rechecked(self):
        with self.assertRaisesRegex(Refused, "not attached"):
            openwitness_keel.run("show", SYSTEM, DATE, REF)
        attached = openwitness_keel.run("attach", SYSTEM, DATE, REF)
        self.assertEqual(attached["historical_status"], "allow")
        self.assertTrue(attached["recorded_decision_matched"])
        revisions = self.service.get_report(SYSTEM, DATE)["report"]["extensions"]
        self.assertEqual(revisions["another-extension"], {"flag": True})
        self.assertEqual(revisions[KEY], {"schema": SECTION_SCHEMA, "references": [public_ref(REF, self.entry)]})
        saved = self.path.read_bytes()
        self.assertEqual(openwitness_keel.run("attach", SYSTEM, DATE, REF), attached)
        self.assertEqual(openwitness_keel.run("show", SYSTEM, DATE, REF), attached)
        self.assertEqual(self.path.read_bytes(), saved)
        payload = self.service.get_report(SYSTEM, DATE)["report"]
        payload["extensions"][KEY]["references"][0]["status"] = "allow"
        self.assertFalse(self.service.check_report(SYSTEM, DATE, payload)["ok"])
        altered = self.entry | {"attestation_sha256": "f" * 64}
        write_index(self.index, altered)
        with self.assertRaisesRegex(Refused, "does not match"):
            openwitness_keel.run("show", SYSTEM, DATE, REF)
        self.assertEqual(self.path.read_bytes(), saved)

    def test_mismatched_pin_and_final_assessment_are_left_unchanged(self):
        before = self.path.read_bytes()
        write_index(self.index, self.entry | {"scenario_sha256": "f" * 64})
        with self.assertRaisesRegex(Refused, "approved scenario"):
            openwitness_keel.run("attach", SYSTEM, DATE, REF)
        write_index(self.index, self.entry | {"attestation_sha256": "f" * 64})
        with self.assertRaisesRegex(Refused, "replay rejected"):
            openwitness_keel.run("attach", SYSTEM, DATE, REF)
        self.assertEqual(self.path.read_bytes(), before)
        write_index(self.index, self.entry)
        self.service.finalize_report(SYSTEM, DATE)
        final = self.path.read_bytes()
        with self.assertRaisesRegex(Refused, "draft assessment"):
            openwitness_keel.run("attach", SYSTEM, DATE, REF)
        self.assertEqual(self.path.read_bytes(), final)
