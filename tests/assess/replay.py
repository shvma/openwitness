#!/usr/bin/env python3
"""Verify Keel attachments against the signed lifecycle cases from scripts/demo.py."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
KEEL = ROOT / "scripts/openwitness-assess.py"
EXTENSION_TESTS = ROOT / "integrations/assess/extension/tests"
STATUSES = ("allow", "review", "deny")
REPORT_ARGS = ("--system-id", "openwitness", "--date", "2026-12-10")


def command(*args, expected=0, **options):
    result = subprocess.run(args, text=True, capture_output=True, timeout=120, **options)
    if result.returncode != expected:
        raise RuntimeError(f"expected exit {expected}, got {result.returncode}\n{result.stderr}")
    return result.stdout


def create_archive(cli, lifecycle, archive):
    archive.mkdir(mode=0o700)
    policy = archive / "policy.json"
    shutil.copyfile(lifecycle / policy.name, policy)
    references = {}
    for status in STATUSES:
        source = lifecycle / status
        destination = archive / status
        destination.mkdir()
        names = {
            "contract": "contract.json",
            "requirements": "requirements.json",
            "attestation": "attestation.json",
            "recorded_decision": "decision.json",
        }
        for name in names.values():
            shutil.copyfile(source / name, destination / name)
        capture = json.loads((source / "capture.json").read_text())
        decision = json.loads((destination / names["recorded_decision"]).read_text())
        assert decision["status"] == status
        fingerprint = command(
            cli, "replay", "fingerprint", "--contract", destination / names["contract"],
            "--policy", policy, "--requirements", destination / names["requirements"],
        ).strip()
        references[status] = {
            "system_id": "openwitness",
            "date": "2026-12-10",
            "finding_id": None,
            "finding_root_cause": None,
            "subject": decision["subject"]["name"],
            "artifact_sha256": capture["artifact_sha256"],
            "scenario_sha256": capture["scenario_sha256"],
            "historical_policy_sha256": fingerprint,
            "attestation_sha256": sha256((destination / names["attestation"]).read_bytes()).hexdigest(),
            "evaluated_at": capture["completed_at"],
            "policy": policy.name,
            **{key: f"{status}/{name}" for key, name in names.items()},
        }
    index = archive / "index.json"
    index.write_text(json.dumps({"schema": "openwitness.keel-archive/v1", "references": references}))
    return index


def check(args, directory):
    workspace = directory / "workspace"
    launcher = (sys.executable, "-B", KEEL)
    setup = ["setup", "--workspace", workspace, "--demo"]
    if args.source:
        setup.extend(("--source", args.source))
    if args.python:
        setup.extend(("--python", args.python))
    if args.offline:
        setup.append("--offline")
    command(*launcher, *setup)
    archive = directory / "archive"
    binary = args.openwitness.absolute()
    index = create_archive(binary, args.demo_output / "lifecycle", archive)
    env = dict(os.environ, OPENWITNESS_BIN=str(binary), OPENWITNESS_ASSESS_ARCHIVE=str(index))
    prefix = (*launcher, "run", "--workspace", workspace, "--", "openwitness-evidence")
    report = workspace / "reports/openwitness/2026-12-10.yaml"

    def evidence(action, status, expected=0):
        return command(*prefix, action, *REPORT_ARGS, "--ref", status, env=env, expected=expected)

    for status in STATUSES:
        attached = json.loads(evidence("attach", status))
        assert attached["recorded_decision_matched"] and attached["historical_status"] == status
        assert json.loads(evidence("show", status)) == attached
    before = report.read_bytes()
    evidence("attach", "allow")
    assert before == report.read_bytes()
    assert b"historical_status" not in before and b"example/draft-mcp" not in before

    envelope = archive / "allow/attestation.json"
    original = envelope.read_bytes()
    envelope.write_bytes(original + b"\n")
    evidence("show", "allow", expected=2)
    envelope.write_bytes(original)
    decision_file = archive / "allow/decision.json"
    decision = json.loads(decision_file.read_text())
    decision["status"] = "deny"
    decision_file.write_text(json.dumps(decision))
    evidence("attach", "allow", expected=2)
    assert before == report.read_bytes()
    assert "Checked 1 report(s)." in command(*launcher, "check", "--workspace", workspace, env=env)
    test_env = dict(os.environ, OPENWITNESS_BIN=str(binary),
                    OPENWITNESS_KEEL_TEST_FIXTURE_ROOT=str(args.demo_output.absolute()))
    test_env.pop("OPENWITNESS_ASSESS_ARCHIVE", None)
    command(
        workspace / "engine/.venv/bin/python", "-B", "-m", "unittest", "discover",
        "-s", EXTENSION_TESTS, env=test_env,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo-output", type=Path, required=True)
    parser.add_argument("--openwitness", type=Path, required=True)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--python")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="openwitness-keel-replay-") as directory:
        check(args, Path(directory))
    print("Keel verified all three signed decisions and rejected a changed envelope and decision.")


if __name__ == "__main__":
    main()
