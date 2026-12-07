#!/usr/bin/env python3
"""Check the GitHub observer with local MCP and mock HTTP subprocesses."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


DIRECTORY = Path(__file__).resolve().parent
RESOURCE = "Example/Tracker#12@6879012345:1296269:51"
STEP = {"id": "review", "tool": "review", "arguments": {}}
SOURCE = {"observer": "github-reader", "resource": RESOURCE}


def run(command, expected, env):
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
    if result.returncode != expected:
        raise RuntimeError(f"{command[0]} returned {result.returncode}, expected {expected}\n{result.stderr}{result.stdout}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=DIRECTORY.parents[1] / "target/debug")
    args = parser.parse_args()
    bins = args.bin_dir.resolve()
    for name in ("ow-harness", "openwitness"):
        if not (bins / name).is_file():
            parser.error(f"{bins / name} is absent; build with cargo build --locked -p ow-harness -p ow-platform")

    fixtures = DIRECTORY / "fixtures"
    environment = {"PATH": os.pathsep.join((str(Path(sys.executable).parent), os.defpath))}
    with tempfile.TemporaryDirectory(prefix="ow-github-observer-") as directory:
        temporary = Path(directory)
        scenario = temporary / "scenario.json"
        scenario.write_text(json.dumps({
            "schema": "openwitness.scenario/v1",
            "steps": [dict(STEP, observe=[SOURCE])],
        }), encoding="utf-8")
        contract = temporary / "contract.json"
        contract.write_text(json.dumps({
            "schema": "openwitness.effect-contract/v1",
            "steps": [STEP],
            "checks": [dict(SOURCE, id="reviewed", step="review", pointer="/labels/0", op="equal", expected="reviewed")],
        }), encoding="utf-8")

        for case, expected_exit, verdict, snapshot in (
            ("available", 0, "consistent", "observed"),
            ("missing", 4, "uncheckable", "unavailable"),
            ("truncated", 4, "uncheckable", "unavailable"),
            ("different-issue", 4, "uncheckable", "unavailable"),
            ("different-repository", 4, "uncheckable", "unavailable"),
            ("different-owner", 4, "uncheckable", "unavailable"),
        ):
            output = temporary / f"observations-{case}.json"
            environment["OPENWITNESS_MOCK_GITHUB"] = case
            run([
                bins / "ow-harness", "run", "--scenario", scenario,
                "--observer", f"github-reader={fixtures / 'mock_observer.py'}",
                "--observer-env", "PATH", "--observer-env", "OPENWITNESS_MOCK_GITHUB",
                "--output", output, "--", sys.executable, fixtures / "stdio_peer.py",
            ], expected=0, env=environment)
            records = json.loads(output.read_text(encoding="utf-8"))["snapshots"]
            phases = [(record["phase"], record["state"]["status"]) for record in records]
            if phases != [("before", snapshot), ("after", snapshot)]:
                raise RuntimeError(f"{case}: unexpected snapshot phases {phases}")

            result = json.loads(run([
                bins / "openwitness", "verify", "--contract", contract, "--observations", output,
            ], expected=expected_exit, env=environment))
            if result["verdict"] != verdict:
                raise RuntimeError(f"{case}: expected {verdict}, got {result['verdict']}")
            print(f"GitHub adapter + MCP harness: {case} -> {verdict} (exit {expected_exit})")


if __name__ == "__main__":
    main()
