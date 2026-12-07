#!/usr/bin/env python3
"""Exercise automatic shutdown of an admitted workload on a disposable local OCI bridge."""

import argparse
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
fixture_spec = spec_from_file_location("openwitness_stateful_fixture", HERE / "check-stateful.py")
fixture = module_from_spec(fixture_spec)
sys.modules[fixture_spec.name] = fixture
fixture_spec.loader.exec_module(fixture)


def prepare_evidence(pilot, args, images, session, output, scratch):
    cli = args.bin_dir.resolve() / "openwitness"
    private = scratch / "publisher.key"
    public = output / "publisher.pub"
    token_path = scratch / "launch.token"
    token = secrets.token_hex(32)
    token_path.write_text(token + "\n", encoding="utf-8")
    token_path.chmod(0o600)
    fixture.command(cli, "keygen", "--private-key", private, "--public-key", public)
    inputs = {
        "token_path": token_path, "token": token, "trust": output / "trust.json",
        "network_policy": output / "stateful-policy.json",
        "services": fixture.inventory(output / "services.json", {
            role: images[role] for role in ("alpha", "beta")
        }),
    }
    fixture.save(inputs["trust"], {
        "schema": "openwitness.trust-policy/v1",
        "trusted_issuers": {fixture.ISSUER: public.read_text().strip()},
        "required_checks": ["fixture.stateful"], "max_age_seconds": 600,
    })
    fixture.save(inputs["network_policy"], fixture.NETWORK_POLICY)
    observe = (
        "--scenario", HERE / "multi-scenario.json", "--observer", f"multi-reader={HERE / 'multi_observer.py'}",
        "--observer-env", "OW_TEST_MULTI_SESSION", "--observer-context", "multi-reader=service-stateful-fixture-v1",
    )
    environment = os.environ | {"OW_TEST_MULTI_SESSION": session}
    policy_args = fixture.network_args(inputs, args.acl_helper)
    plan = output / "consumer-plan"
    fixture.command(*pilot, "plan", *observe, *policy_args, "--output", plan, env=environment)
    inputs["requirements"] = plan / "requirements.json"
    measurement = output / "measurement"
    fixture.command(
        *pilot, "measure", *images["workload"].args(), *policy_args, *observe,
        "--contract", fixture.CONTRACT, "--subject", fixture.SUBJECT,
        "--issuer", fixture.ISSUER, "--private-key", private, "--output", measurement, env=environment,
    )
    fixture.command(cli, "verify", "--contract", fixture.CONTRACT, "--observations", measurement / "observations.json")
    inputs["envelope"] = measurement / "attestation.json"
    fixture.signed_claim(inputs["envelope"], images, args.acl_helper)
    return inputs


def present(docker, kind, identifier):
    fixture.require(re.fullmatch(r"[a-f0-9]{64}", identifier), f"invalid {kind} ID")
    flags = ("--all",) if kind == "container" else ()
    listed = fixture.command(*docker, kind, "ls", *flags, "--no-trunc", "--quiet", "--filter", f"id={identifier}")
    return identifier in listed.splitlines()


def clean_runtime(docker, runtime):
    network = runtime["network"]
    containers = [runtime["container_id"], *(service["id"] for service in network["services"].values())]
    for identifier in containers:
        if present(docker, "container", identifier):
            fixture.remove(docker, "container", identifier)
    if present(docker, "network", network["id"]):
        fixture.remove(docker, "network", network["id"])


def tighten_owned_rule(docker, helper, runtime):
    service = runtime["network"]["services"]["alpha"]
    table = service["firewall"]["table"]
    fixture.require(table == f"ow_stateful_{service['id'][:20]}", "unexpected fixture table")
    command = (
        *docker, "container", "run", "--rm", "--pull", "never", "--network", f"container:{service['id']}",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--read-only",
        "--security-opt", "no-new-privileges=true", "--", helper,
    )
    active = json.loads(fixture.command(*command, "-j", "list", "table", "inet", table))
    rule = next(
        rule for item in active["nftables"] if (rule := item.get("rule")) and rule["chain"] == "input"
        and any("mangle" in expression for expression in rule["expr"])
    )
    # Tighten an allowance solely in the fixture's own service namespace.
    fixture.command(*command, "delete", "rule", "inet", table, "input", "handle", rule["handle"])


def container_events(docker, start, end, identifier, action):
    raw = fixture.command(
        *docker, "events", "--since", start, "--until", end, "--filter", "type=container",
        "--filter", f"event={action}", "--filter", f"container={identifier}", "--format", "{{json .}}",
    )
    return [json.loads(line) for line in raw.splitlines()]


def events(docker, start, end, identifier, action):
    return [record["Actor"]["ID"] for record in container_events(docker, start, end, identifier, action)]


@contextmanager
def unrelated_container(docker, image):
    identifier = fixture.command(
        *docker, "container", "run", "--detach", "--pull", "never", "--network", "none",
        "--cap-drop", "ALL", "--read-only", "--entrypoint", "/bin/sleep", "--", image, "180",
    ).strip()
    try:
        yield identifier
    finally:
        if present(docker, "container", identifier):
            fixture.remove(docker, "container", identifier)


@contextmanager
def pilot_process(arguments, log_path):
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [str(value) for value in arguments],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            yield process
        except Exception as error:
            raise RuntimeError(f"supervised fixture failed: {error}\n{log_path.read_text(encoding='utf-8')}") from error
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=25)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


@contextmanager
def supervised_server(pilot, arguments, output, log_path):
    with pilot_process((*pilot, "serve", *arguments, "--port", "0", "--output", output), log_path) as process:
        def readiness():
            fixture.require(process.poll() is None, f"server exited before readiness with {process.returncode}")
            path = output / "ready.json"
            return fixture.load(path) if path.is_file() else None

        ready = fixture.timeout_wait(readiness, "supervised loopback admission", seconds=15)
        fixture.require(ready["address"] == "127.0.0.1", "server is not restricted to IPv4 loopback")
        fixture.require(type(ready["port"]) is int and 0 < ready["port"] <= 65535, "invalid launch port")
        yield process, ready["port"]


def wait_for_audit(process, path, container, *, after=0):
    def progress():
        fixture.require(process.poll() is None, f"supervisor exited early with {process.returncode}")
        if not path.is_file():
            return None
        report = fixture.load(path)
        fixture.require(report["schema"] == "openwitness.oci-watch/v1", "unexpected supervision report schema")
        fixture.require(report["container_id"] == container, "supervision selected a different workload")
        fixture.require(report["status"] == "watching" and report["reason"] is None,
                        f"unchanged workload failed supervision: {report}")
        fixture.require(report["workload_removed"] is False, "unchanged workload was removed")
        return report if report["checks"] > after else None

    return fixture.timeout_wait(progress, "a successful periodic audit", seconds=25)


def restart_owned_service(docker, runtime):
    identifier = runtime["network"]["services"]["alpha"]["id"]
    before = fixture.inspect(docker, "container", identifier)["State"]["StartedAt"]
    begin = fixture.docker_time(docker)
    restarted = subprocess.run(
        (*docker, "container", "restart", "--timeout", "0", identifier),
        text=True, capture_output=True, timeout=15,
    )
    if restarted.returncode == 0:
        fixture.require(restarted.stdout.strip() == identifier, "daemon restarted a different service")
    # A fast event consumer may stop the workload and remove the service during restart.
    end = fixture.docker_time(docker)
    departed = events(docker, begin, end, identifier, "die")
    fixture.require(departed and set(departed) == {identifier},
                    f"daemon did not confirm service termination during restart: {restarted.stderr}")
    return {"service_id": identifier, "before": before, "restart_completed": restarted.returncode == 0,
            "daemon_service_die": True}


def stopped_report(process, path, runtime, before, reason, exit_code):
    def completed():
        exit_status = process.poll()
        if path.is_file():
            report = fixture.load(path)
            if report["status"] != "watching":
                return report
        fixture.require(exit_status is None, f"supervisor exited with {exit_status} before publishing containment")
        return None

    report = fixture.timeout_wait(completed, "confirmed workload termination", seconds=30)
    fixture.require(process.wait(timeout=10) == exit_code, f"unexpected supervisor exit {process.returncode}")
    reasons = {reason} if isinstance(reason, str) else set(reason)
    fixture.require(
        report["schema"] == "openwitness.oci-watch/v1" and report["status"] == "stopped"
        and report["reason"] in reasons and report["container_id"] == runtime["container_id"]
        and report["started_at"] == before["started_at"] and report["checks"] >= before["checks"]
        and report["workload_removed"] is True,
        f"invalid containment status: {report}",
    )
    return report


def verify_removal(docker, runtime, trigger_time, control):
    container = runtime["container_id"]
    fixture.require(not present(docker, "container", container), "the workload still exists after containment")
    completed = fixture.docker_time(docker)
    for transition in ("die", "destroy"):
        fixture.require(events(docker, trigger_time, completed, container, transition) == [container],
                        f"daemon did not confirm exact workload {transition}")
    network = runtime["network"]
    fixture.require(not present(docker, "network", network["id"]), "owned bridge remained after shutdown")
    fixture.require(all(not present(docker, "container", item["id"]) for item in network["services"].values()),
                    "owned services remained after shutdown")
    fixture.require(fixture.inspect(docker, "container", control)["State"]["Running"],
                    "unrelated container was disturbed")


def direct_exit_case(docker, pilot, common, images, session, control, output, name, *, abrupt=False):
    case_output = output / name
    started = fixture.docker_time(docker)
    runtime_path = case_output / "runtime.json"
    runtime = None
    try:
        with pilot_process(
            (*pilot, "launch", *common, "--watch-interval-ms", "3000", "--output", case_output),
            output / f"{name}.log",
        ) as process:
            def launched():
                fixture.require(process.poll() is None, f"launch exited early with {process.returncode}")
                return fixture.load(runtime_path) if runtime_path.is_file() else None

            runtime = fixture.timeout_wait(launched, "direct supervised launch", seconds=25)
            container = runtime["container_id"]
            starts = fixture.start_events(
                docker, started, fixture.docker_time(docker), f"label={fixture.LABEL}={session}",
            )
            fixture.require(starts == [container], "daemon did not confirm exactly one direct launch")
            received, _ = fixture.assert_running(docker, runtime, images, session)
            path = case_output / "watch.json"
            healthy = wait_for_audit(process, path, container)
            healthy = wait_for_audit(process, path, container, after=healthy["checks"])
            trigger_time = fixture.docker_time(docker)
            transition = ("kill",) if abrupt else ("stop", "--timeout", "1")
            stopped = fixture.command(*docker, "container", *transition, container).strip()
            fixture.require(stopped == container, "daemon stopped a different workload")
            reason, supervisor_exit = ("workload_failed", 5) if abrupt else ("workload_exited", 0)
            report = stopped_report(process, path, runtime, healthy, reason, supervisor_exit)
            verify_removal(docker, runtime, trigger_time, control)
            [terminal_event] = container_events(docker, trigger_time, fixture.docker_time(docker), container, "die")
            daemon_exit = int(terminal_event["Actor"]["Attributes"]["exitCode"])
            fixture.require(daemon_exit == (137 if abrupt else 0), f"unexpected workload exit {daemon_exit}")
            print(f"{name:<26} {report['status']} {report['reason']}")
            return {
                "docker_starts": len(starts), "receivers": received, "healthy_audits": healthy["checks"],
                "terminal": report, "daemon_exit": daemon_exit,
                "daemon_die_and_destroy": True, "unrelated_container_running": True,
            }
    finally:
        if runtime is None and runtime_path.is_file():
            runtime = fixture.load(runtime_path)
        if runtime is not None:
            clean_runtime(docker, runtime)


def supervised_cases(docker, pilot, args, inputs, images, session, control, output):
    common = (
        *images["workload"].args(), *fixture.network_args(inputs, args.acl_helper),
        "--contract", fixture.CONTRACT, "--subject", fixture.SUBJECT,
        "--policy", inputs["trust"], "--requirements", inputs["requirements"],
        "--attestation", inputs["envelope"],
        "--keep-running", "--watch", "--watch-timeout-ms", "15000",
    )
    scope = f"label={fixture.LABEL}={session}"
    cases = {}

    def run(name, interval, reason, exit_code):
        case_output = output / name
        runtime = None
        trust_path = output / f"{name}-policy.json"
        arguments = common
        if reason == "admission_rejected":
            fixture.save(trust_path, fixture.load(inputs["trust"]))
            arguments = tuple(trust_path if arg == inputs["trust"] else arg for arg in common)
            arguments += ("--watch-admission",)
        try:
            with supervised_server(
                pilot, (*arguments, "--token-file", inputs["token_path"], "--watch-interval-ms", interval),
                case_output, output / f"{name}.log",
            ) as (process, port):
                started = fixture.docker_time(docker)
                unauthenticated, _ = fixture.http_request(port)
                fixture.require(unauthenticated == 401, "unauthenticated request was not denied")
                denied_starts = fixture.start_events(docker, started, fixture.docker_time(docker), scope)
                fixture.require(not denied_starts, "workload started before authorization")
                status, reply = fixture.http_request(port, inputs["token"])
                fixture.require(status == 200 and reply["decision"]["status"] == "allow", f"unexpected admission {reply}")
                runtime = reply["runtime"]
                container = runtime["container_id"]
                approved = fixture.start_events(docker, started, fixture.docker_time(docker), scope)
                fixture.require(approved == [container], "daemon did not confirm exactly one authorized start")
                path = case_output / reply["request_id"] / "watch.json"
                received, _ = fixture.assert_running(docker, runtime, images, session)
                healthy = wait_for_audit(process, path, container)
                if reason == "service_restarted":
                    # Start the controlled restart immediately after a completed audit.
                    healthy = wait_for_audit(process, path, container, after=healthy["checks"])
                fixture.require(fixture.inspect(docker, "container", container)["State"]["Running"],
                                "healthy audit did not leave the workload running")
                trigger_time = fixture.docker_time(docker)
                trigger = None
                if reason == "rules_changed":
                    tighten_owned_rule(docker, args.acl_helper, runtime)
                elif reason == "service_restarted":
                    trigger = restart_owned_service(docker, runtime)
                elif reason == "supervisor_shutdown":
                    process.terminate()
                elif reason == "admission_rejected":
                    revoked = fixture.load(trust_path)
                    revoked["revoked_subjects"] = [images["workload"].digest.split(":", 1)[1]]
                    staged = trust_path.with_suffix(".tmp")
                    fixture.save(staged, revoked)
                    staged.replace(trust_path)
                allowed_reasons = ("service_restarted", "service_unavailable") if reason == "service_restarted" else reason
                report = stopped_report(process, path, runtime, healthy, allowed_reasons, exit_code)
                verify_removal(docker, runtime, trigger_time, control)
                cases[name] = {
                    "http_status": status, "unauthenticated_status": unauthenticated, "unauthenticated_starts": 0,
                    "docker_starts": len(approved), "receivers": received, "healthy_audits": healthy["checks"],
                    "terminal": report, "daemon_die_and_destroy": True, "unrelated_container_running": True,
                }
                if trigger is not None:
                    cases[name]["restart"] = trigger
                print(f"{name:<26} {report['status']} {report['reason']}")
        finally:
            if runtime is None:
                reports = list(case_output.glob("*/runtime.json"))
                if len(reports) == 1:
                    runtime = fixture.load(reports[0])
            if runtime is not None:
                clean_runtime(docker, runtime)

    run("kernel-rule-change", 500, "rules_changed", 5)
    run("trusted-service-restart", 4000, "service_restarted", 5)
    run("supervisor-sigterm", 500, "supervisor_shutdown", 130)
    run("revoked-admission", 500, "admission_rejected", 5)
    for name, abrupt in (("direct-launch-workload-exit", False), ("direct-launch-workload-failure", True)):
        cases[name] = direct_exit_case(docker, pilot, common, images, session, control, output, name, abrupt=abrupt)
    return cases


def run_suite(docker, args, platform, images, prefix, output, scratch):
    pilot = (
        sys.executable, fixture.ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    session = f"{prefix}-workload"
    inputs = prepare_evidence(pilot, args, images, session, output, scratch)
    with unrelated_container(docker, args.base_image) as control:
        cases = supervised_cases(docker, pilot, args, inputs, images, session, control, output)
    fixture.save(output / "summary.json", {
        "external_mcp_gateway": False, "platform": platform, "cases": cases,
    })


def main(run=run_suite, description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--docker", type=Path, default=shutil.which("docker"))
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--base-image", default=fixture.BASE_IMAGE)
    parser.add_argument("--bin-dir", type=Path, default=fixture.ROOT / "target/debug")
    parser.add_argument("--acl-helper", required=True, help="pinned local nftables helper manifest digest")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    fixture.require(args.docker is not None, "Docker executable missing")
    fixture.require(re.fullmatch(r"sha256:[a-f0-9]{64}", args.acl_helper), "invalid helper digest")
    docker = (str(args.docker.resolve()), "--host", f"unix://{args.socket.resolve()}")
    platform = fixture.command(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()
    fixture.require(platform in {"linux/amd64", "linux/arm64"}, f"unexpected Docker platform {platform}")
    for image in (args.acl_helper, args.base_image):
        fixture.command(*docker, "image", "inspect", image)
    prefix = f"ow-supervised-{uuid.uuid4().hex[:10]}"
    roles = ("alpha", "beta", "workload")
    output = args.output.resolve()
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="ow-supervised-fixture-") as work:
        scratch = Path(work)
        images = {}
        try:
            for role in roles:
                images[role] = fixture.build(docker, args, platform, prefix, role, scratch, output)
            run(docker, args, platform, images, prefix, output, scratch)
        finally:
            for role in roles:
                tag = f"{prefix}:{role}"
                if fixture.command(*docker, "image", "ls", "--quiet", tag).strip():
                    fixture.command(*docker, "image", "rm", tag)


if __name__ == "__main__":
    main()
