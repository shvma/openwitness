#!/usr/bin/env python3
"""Qualify one release against two independently planned local MCP scenarios."""

import argparse
import contextlib
import json
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from demo import ROOT, command, load, require, save

EXAMPLES = ROOT / "examples/draft/suite"
SUBJECT = "example/draft-mcp"
ISSUER = "openwitness.suite-demo"
CASES = {"acl": "draft.private", "label": "draft.label"}
CATALOG_HEADER = "X-OpenWitness-Catalog-Sha256"


def wait_for_gate(child, prefix):
    with selectors.DefaultSelector() as selector:
        selector.register(child.stderr, selectors.EVENT_READ)
        require(selector.select(timeout=10), f"gate did not report {prefix}")
    line = child.stderr.readline().strip()
    require(line.startswith(prefix), f"unexpected gate status: {line}")
    return line


@contextlib.contextmanager
def gate(cli, catalog):
    with subprocess.Popen(
        [str(cli), "serve", "--catalog", str(catalog), "--listen", "127.0.0.1:0"],
        stderr=subprocess.PIPE, text=True,
    ) as child:
        try:
            line = wait_for_gate(child, "openwitness listening on 127.0.0.1:")
            yield child, "http://" + line.split()[-1]
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=10)


def run(bins, output):
    publisher = output / "publisher"
    consumer = output / "consumer"
    publisher.mkdir(parents=True)
    consumer.mkdir()
    cli = bins / "openwitness"
    harness = bins / "ow-harness"
    fixtures = {
        release: bins / f"ow-fixture-release-{release}" for release in ("baseline", "candidate")
    }

    with tempfile.TemporaryDirectory(prefix="ow-suite-issuer-") as keys:
        private = Path(keys) / "issuer.key"
        public = consumer / "issuer.pub"
        command(cli, "keygen", "--private-key", private, "--public-key", public)
        definitions = []
        for case, check in CASES.items():
            suite_case = {
                "id": case,
                "contract": str(EXAMPLES / f"{case}.contract.json"),
                "policy": f"{case}.policy.json",
                "requirements": f"{case}.requirements.json",
            }
            definitions.append(suite_case)
            save(consumer / suite_case["policy"], {
                "schema": "openwitness.trust-policy/v1",
                "trusted_issuers": {ISSUER: public.read_text().strip()},
                "required_checks": [check],
                "max_age_seconds": 3600,
            })
            command(
                harness, "demo-plan", "--mode", "release", "--fixture", fixtures["baseline"],
                "--stand", bins / "ow-stand", "--scenario", EXAMPLES / f"{case}.scenario.json",
                "--output", consumer / suite_case["requirements"],
            )

        suite = consumer / "suite.json"
        save(suite, {"schema": "openwitness.suite/v1", "scenarios": definitions})

        envelopes = {}
        digests = {}
        for release, fixture in fixtures.items():
            envelopes[release] = {}
            for case in CASES:
                evidence = publisher / release / case
                evidence.mkdir(parents=True)
                observations = evidence / "observations.json"
                capture = evidence / "capture.json"
                envelope = evidence / "attestation.json"
                command(
                    harness, "demo", "--mode", "release", "--fixture", fixture,
                    "--stand", bins / "ow-stand", "--scenario", EXAMPLES / f"{case}.scenario.json",
                    "--output", observations, "--capture", capture,
                )
                command(
                    cli, "issue", "--contract", EXAMPLES / f"{case}.contract.json",
                    "--observations", observations, "--capture", capture, "--artifact", fixture,
                    "--subject", SUBJECT, "--issuer", ISSUER, "--private-key", private,
                    "--ttl-seconds", 3600, "--output", envelope,
                )
                envelopes[release][case] = load(envelope)
                digests[release] = load(capture)["artifact_sha256"]

    decisions = {}

    def qualify(name, release, items, expected):
        arguments = [
            cli, "qualify", "--suite", suite, "--subject", SUBJECT,
            "--artifact-sha256", digests[release],
        ]
        if items is not None:
            evidence = consumer / f"{name}.attestations.json"
            save(evidence, {"schema": "openwitness.suite-attestations/v1", "attestations": items})
            arguments += ["--attestations", evidence]
        result = consumer / f"{name}.decision.json"
        command(*arguments, "--output", result, expected=expected)
        if expected != 2:
            decisions[name] = load(result)
        else:
            require(not result.exists(), f"invalid suite request {name} published a decision")

    baseline = envelopes["baseline"]
    candidate = envelopes["candidate"]
    qualify("complete", "baseline", baseline, 0)
    qualify("partial", "baseline", {"acl": baseline["acl"]}, 4)
    qualify("missing", "baseline", None, 4)
    qualify("candidate", "candidate", candidate, 3)
    qualify("violation-without-other-case", "candidate", {"label": candidate["label"]}, 3)
    qualify("swapped", "baseline", {"acl": baseline["label"], "label": baseline["acl"]}, 3)
    qualify("wrong-artifact", "baseline", candidate, 3)
    qualify("unexpected-case", "baseline", {**baseline, "unreviewed": baseline["acl"]}, 2)

    expected_status = {
        "complete": {"acl": "allow", "label": "allow"},
        "partial": {"acl": "allow", "label": "review"},
        "missing": {"acl": "review", "label": "review"},
        "candidate": {"acl": "allow", "label": "deny"},
        "violation-without-other-case": {"acl": "review", "label": "deny"},
        "swapped": {"acl": "deny", "label": "deny"},
        "wrong-artifact": {"acl": "deny", "label": "deny"},
    }
    for name, statuses in expected_status.items():
        decision = decisions[name]
        actual = {key: value["status"] for key, value in decision["scenarios"].items()}
        expected = "deny" if "deny" in statuses.values() else "review" if "review" in statuses.values() else "allow"
        require(actual == statuses and decision["status"] == expected, f"unexpected suite result {name}")
    require(decisions["partial"]["coverage"]["missing"] == 1, "partial coverage not reported")
    require(decisions["missing"]["coverage"]["missing"] == 2, "fully missing coverage not reported")
    require(decisions["candidate"]["scenarios"]["label"]["reasons"][0]["code"] == "drift", "candidate label did not fail")
    for decision in decisions["swapped"]["scenarios"].values():
        require(decision["reasons"][0]["code"] == "contract_mismatch", "swapping scenarios did not fail the contract binding")

    catalog = consumer / "catalog.json"
    save(catalog, {"schema": "openwitness.gate/v1", "subjects": [{"name": SUBJECT, "suite": "suite.json"}]})
    statuses = {}
    opener = build_opener(ProxyHandler({}))
    with gate(cli, catalog) as (child, base_url):
        def request(name, release, body, expected):
            payload = {"subject": {"name": SUBJECT, "sha256": digests[release]}, **body}
            http = Request(base_url + "/v1/admit", data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
            try:
                response = opener.open(http, timeout=10)
            except HTTPError as error:
                response = error
            with response:
                require(response.status == expected, f"{name}: unexpected HTTP {response.status}")
                require(response.headers.get("Cache-Control") == "no-store", f"{name}: response allows caching")
                statuses[name] = response.status
                return json.load(response), response.headers.get(CATALOG_HEADER)

        base_revision = None
        for name, release, body, expected in (
            ("complete", "baseline", {"scenario_attestations": baseline}, 200),
            ("partial", "baseline", {"scenario_attestations": {"acl": baseline["acl"]}}, 409),
            ("missing", "baseline", {}, 409),
            ("candidate", "candidate", {"scenario_attestations": candidate}, 403),
            ("single-attestation", "baseline", {"attestation": baseline["acl"]}, 400),
            ("mixed-forms", "baseline", {"attestation": baseline["acl"], "scenario_attestations": baseline}, 400),
            ("unexpected-case", "baseline", {"scenario_attestations": {"unreviewed": baseline["acl"]}}, 400),
        ):
            result, revision = request(name, release, body, expected)
            if name == "complete":
                base_revision = revision
                require(base_revision is not None and len(base_revision) == 64, "missing catalog revision")
            if expected != 400:
                require(result == decisions[name], f"{name}: CLI and HTTP results differ")
                require(revision == base_revision, f"{name}: unexpected catalog revision")

        if hasattr(signal, "SIGHUP"):
            def check_readiness(name, expected, revision):
                try:
                    response = opener.open(base_url + "/readyz", timeout=10)
                except HTTPError as error:
                    response = error
                with response:
                    require(response.status == expected, f"readiness: unexpected HTTP {response.status}")
                    require(response.headers.get("Cache-Control") == "no-store", "readiness response allows caching")
                    require(response.headers.get(CATALOG_HEADER) == revision, "readiness catalog revision differs")
                    statuses[name] = response.status

            policy_path = consumer / "acl.policy.json"
            original = policy_path.read_bytes()

            def replace_policy(data, expected_status):
                replacement = consumer / "acl.policy.pending"
                replacement.write_bytes(data)
                replacement.replace(policy_path)
                child.send_signal(signal.SIGHUP)
                wait_for_gate(child, expected_status)

            check_readiness("ready-before-reload", 204, base_revision)
            replace_policy(b'{"schema":"invalid"}', "openwitness catalog reload failed")
            request("invalid-catalog", "baseline", {"scenario_attestations": baseline}, 503)
            check_readiness("not-ready-after-invalid-catalog", 503, None)

            revoked = json.loads(original)
            revoked["revoked_subjects"] = [digests["baseline"]]
            replace_policy(json.dumps(revoked).encode(), "openwitness catalog reloaded")
            result, revoked_revision = request("revoked-after-reload", "baseline", {"scenario_attestations": baseline}, 403)
            require(revoked_revision is not None and revoked_revision != base_revision, "revocation did not change catalog revision")
            require(result["scenarios"]["acl"]["reasons"][0]["code"] == "revoked_subject", "rule did not revoke the artifact")
            check_readiness("ready-after-revocation", 204, revoked_revision)
            _, revision = request("stale-policy-pin", "baseline", {
                "scenario_attestations": baseline,
                "expected_catalog_sha256": base_revision,
            }, 412)
            require(revision == revoked_revision, "precondition response did not identify the active catalog")
            request("expected-policy-pin", "baseline", {
                "scenario_attestations": baseline,
                "expected_catalog_sha256": revoked_revision,
            }, 403)

            replace_policy(original, "openwitness catalog reloaded")
            result, restored_revision = request("restored-catalog", "baseline", {
                "scenario_attestations": baseline,
                "expected_catalog_sha256": base_revision,
            }, 200)
            require(restored_revision == base_revision and result == decisions["complete"], "restored policy differs from the initial policy")

    summary = {
        "subject": SUBJECT,
        "suite_sha256": decisions["complete"]["suite_sha256"],
        "cases": list(CASES),
        "decisions": {name: row["status"] for name, row in decisions.items()},
        "http": statuses,
    }
    save(output / "summary.json", summary)
    for name, status in summary["decisions"].items():
        print(f"{name:32} {status}")
    print(f"{len(statuses)} HTTP cases passed; verification used no external MCP gateway")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path, help="new empty output directory")
    options = parser.parse_args()
    if options.output is not None and options.output.exists():
        parser.error("--output must be a new directory")
    directory = (
        contextlib.nullcontext(options.output)
        if options.output is not None
        else tempfile.TemporaryDirectory(prefix="openwitness-suite-")
    )
    with directory as output:
        run(options.bin_dir.resolve(), Path(output).resolve())


if __name__ == "__main__":
    main()
