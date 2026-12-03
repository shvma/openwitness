#!/usr/bin/env python3
"""Qualify one release against two independently planned local MCP scenarios."""

import argparse
import contextlib
from hashlib import sha256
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


def verify_replay(cli, suite, archive, recorded, artifact, evaluated_at):
    directory = suite.parent
    historical = load(recorded)
    archive_digest = sha256(archive.read_bytes()).hexdigest()
    suite_digest = command(cli, "replay", "suite-fingerprint", "--suite", suite).strip()
    require(suite_digest == historical["suite_sha256"], "suite fingerprint differs from the original decision")
    results = {}

    def replay(
        name, *options, expected=0, source=archive, policy_digest=suite_digest,
        decision=recorded, output=None,
    ):
        output = output or directory / f"replay-{name}.json"
        original_output = output.read_bytes() if output.exists() else None
        command(
            cli, "replay", "suite-evaluate", "--suite", suite,
            "--attestations", source, "--attestations-sha256", archive_digest,
            "--historical-suite-sha256", policy_digest, "--evaluated-at", evaluated_at,
            "--subject", SUBJECT, "--artifact-sha256", artifact,
            "--recorded-decision", decision, *options, "--output", output, expected=expected,
        )
        results[name] = expected
        if expected == 2:
            resulting_output = output.read_bytes() if output.exists() else None
            require(resulting_output == original_output, f"replay {name} changed the output after rejecting the input")
            return None
        report = load(output)
        require(report["schema"] == "openwitness.suite-policy-replay/v1", "unexpected replay report schema")
        require(report["evaluated_at"] == evaluated_at, f"replay {name} lost the evaluation time")
        require(report["attestations_sha256"] == archive_digest, f"replay {name} lost the archive fingerprint")
        require(report["recorded_decision_matched"] is True, f"replay {name} did not confirm the archived decision")
        require(report["historical"] == historical, f"replay {name} differs from the recorded decision")
        return report

    def candidate(name, change_acl=None, rename_label=False):
        value = load(suite)
        for scenario in value["scenarios"]:
            if scenario["id"] == "acl" and change_acl is not None:
                scenario["policy"] = change_acl.name
            if scenario["id"] == "label" and rename_label:
                scenario["id"] = "replacement-label"
        path = directory / f"replay-{name}.suite.json"
        save(path, value)
        return path

    archived = replay("historical")
    require(archived.get("what_if") is None, "historical replay unexpectedly ran a candidate")

    acl_policy = directory / "acl.policy.json"
    equivalent_policy = directory / "replay-equivalent-acl.policy.json"
    equivalent_policy.write_bytes(acl_policy.read_bytes() + b"\n")
    equivalent = candidate("equivalent", change_acl=equivalent_policy)
    what_if = replay("equivalent-gate", "--candidate-suite", equivalent, "--require-same-decisions")["what_if"]
    require(what_if["decision"]["suite_sha256"] != suite_digest, "equivalent policy did not change the fingerprint")
    require(what_if["decision"]["scenarios"] == historical["scenarios"], "equivalent policy altered decisions")
    require(not what_if["differences"]["scenarios_changed"], "equivalent policy reported a scenario change")

    revoked_policy = directory / "replay-revoked-acl.policy.json"
    policy = load(acl_policy)
    policy["revoked_subjects"] = [artifact]
    save(revoked_policy, policy)
    revoked = candidate("revoked", change_acl=revoked_policy)
    changed = replay("revocation", "--candidate-suite", revoked)
    blocked = replay("revocation-gate", "--candidate-suite", revoked, "--require-same-decisions", expected=3)
    replay("nested-policy-output", "--candidate-suite", revoked, expected=2, output=revoked_policy)
    require(blocked == changed, "the comparison gate altered the revocation report")
    what_if = changed["what_if"]
    require(what_if["decision"]["scenarios"]["acl"]["reasons"][0]["code"] == "revoked_subject", "replay missed the new revocation")
    require(what_if["decision"]["scenarios"]["label"] == historical["scenarios"]["label"], "revocation leaked across scenarios")
    differences = what_if["differences"]
    require((differences["historical_status"], differences["what_if_status"]) == ("allow", "deny"), "replay missed the suite status change")
    require(set(differences["scenarios_changed"]) == {"acl"}, "replay did not report the changed ACL scenario")

    revoked_record = directory / "replay-archived-revocation.decision.json"
    command(
        cli, "qualify", "--suite", revoked, "--attestations", archive, "--subject", SUBJECT,
        "--artifact-sha256", artifact, "--record-evaluation-time", "--output", revoked_record, expected=3,
    )
    denied = load(revoked_record)
    grant_report = directory / "replay-grant-gate.json"
    command(
        cli, "replay", "suite-evaluate", "--suite", revoked,
        "--attestations", archive, "--attestations-sha256", archive_digest,
        "--historical-suite-sha256", denied["suite_sha256"], "--evaluated-at", denied["evaluated_at"],
        "--subject", SUBJECT, "--artifact-sha256", artifact, "--recorded-decision", revoked_record,
        "--candidate-suite", suite, "--require-same-decisions", "--output", grant_report, expected=3,
    )
    grant = load(grant_report)
    require(grant["historical"] == denied, "grant replay lost the prior denial")
    require(grant["what_if"]["decision"]["status"] == "allow", "grant replay missed a new allow")
    results["grant-gate"] = 3

    replacement = candidate("replacement", rename_label=True)
    what_if = replay("replacement-gate", "--candidate-suite", replacement, "--require-same-decisions", expected=3)["what_if"]
    require(what_if["differences"]["scenarios_removed"] == ["label"], "replay missed a removed scenario")
    require(what_if["differences"]["scenarios_added"] == ["replacement-label"], "replay missed an added scenario")
    replacement_decision = what_if["decision"]["scenarios"]["replacement-label"]
    require(replacement_decision["status"] == "review", "new scenario inherited evidence from a different ID")
    require(replacement_decision["reasons"][0]["code"] == "missing_attestation", "new scenario did not report missing evidence")

    different_archive = directory / "replay-altered.attestations.json"
    different_archive.write_bytes(archive.read_bytes() + b"\n")
    replay("archive-pin-mismatch", source=different_archive, expected=2)
    replay("suite-pin-mismatch", policy_digest=what_if["decision"]["suite_sha256"], expected=2)

    different_decision = directory / "replay-altered.decision.json"
    save(different_decision, {**historical, "status": "review"})
    replay("recorded-decision-mismatch", decision=different_decision, expected=2)
    different_time = directory / "replay-altered-time.decision.json"
    save(different_time, {**historical, "evaluated_at": evaluated_at + 1})
    replay("recorded-time-mismatch", decision=different_time, expected=2)
    return results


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

    archive = consumer / "complete.attestations.json"
    archived_decision = consumer / "archived-complete.decision.json"
    command(
        cli, "qualify", "--suite", suite, "--attestations", archive, "--subject", SUBJECT,
        "--artifact-sha256", digests["baseline"], "--record-evaluation-time", "--output", archived_decision,
    )
    receipt = load(archived_decision)
    evaluated_at = receipt.pop("evaluated_at")
    require(type(evaluated_at) is int and evaluated_at > 0, "qualification did not record its evaluation time")
    require(receipt == decisions["complete"], "recording time changed the admission decision")
    replay_results = verify_replay(
        cli, suite, archive, archived_decision,
        artifact=digests["baseline"], evaluated_at=evaluated_at,
    )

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
        "replay_exit_codes": replay_results,
        "http": statuses,
    }
    save(output / "summary.json", summary)
    for name, status in summary["decisions"].items():
        print(f"{name:32} {status}")
    print(f"{len(statuses)} HTTP cases and {len(replay_results)} replay cases passed without an external MCP gateway")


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
