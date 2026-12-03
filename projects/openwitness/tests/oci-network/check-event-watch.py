#!/usr/bin/env python3
"""Show that transient local network changes trigger containment between audit snapshots."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
supervised_spec = spec_from_file_location("openwitness_supervision_fixture", HERE / "check-supervised.py")
supervised = module_from_spec(supervised_spec)
sys.modules[supervised_spec.name] = supervised
supervised_spec.loader.exec_module(supervised)
fixture = supervised.fixture
INTERVAL_MS = 60000


def mutate_and_restore_rule(docker, helper, runtime):
    service = runtime["network"]["services"]["alpha"]
    table = service["firewall"]["table"]
    fixture.require(table == f"ow_stateful_{service['id'][:20]}", "unexpected fixture table")
    owner = (
        *docker, "container", "run", "--rm", "--pull", "never", "--network", f"container:{service['id']}",
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--read-only",
        "--security-opt", "no-new-privileges=true",
    )
    baseline = json.loads(fixture.command(*owner, "--", helper, "-j", "list", "table", "inet", table))
    rule = next(
        rule for item in baseline["nftables"] if (rule := item.get("rule")) and rule["chain"] == "input"
        and any("mangle" in expression for expression in rule["expr"])
    )
    tighter = {**rule, "expr": [{"drop": None}]}
    batch = json.dumps({"nftables": [
        {"replace": {"rule": tighter}}, {"replace": {"rule": rule}},
    ]})
    # Only the fixture's table is touched. Both operations commit in a single transaction.
    program = 'nft -j -f - && nft -j list table inet "$1"'
    updated = subprocess.run(
        (*owner, "--interactive", "--entrypoint", "/bin/sh", "--", helper, "-eu", "-c", program, "nft", table),
        input=batch, text=True, capture_output=True, timeout=15, check=True,
    )
    fixture.require(json.loads(updated.stdout) == baseline, "the atomic transaction did not restore the exact policy")
    return {"policy_restored": True, "rule_handle_unchanged": True}


def stop_monitor(docker, helper, runtime, ready):
    subscription = next(item for item in ready["subscriptions"]["nftables"] if item["service"] == "alpha")
    identifier = subscription["id"]
    service = runtime["network"]["services"]["alpha"]["id"]
    metadata = fixture.inspect(docker, "container", identifier)
    fixture.require(
        metadata["Id"] == identifier and metadata["State"]["Running"]
        and metadata["ImageManifestDescriptor"]["digest"] == helper
        and metadata["HostConfig"]["NetworkMode"] == f"container:{service}"
        and metadata.get("Path") == "/usr/local/bin/ow-nft-events",
        "unexpected monitor ownership or executable",
    )
    # Induce cleanly scoped stream loss using the exact verified owned monitor ID.
    stopped = fixture.command(*docker, "container", "kill", "--signal", "KILL", identifier).strip()
    fixture.require(stopped == identifier, "daemon stopped a different container")
    return {"monitor_stopped": True, "monitor_id": identifier}


def ready_without_polling(path, runtime):
    first = fixture.load(path)
    fixture.require(
        first["schema"] == "openwitness.oci-watch/v1" and first["status"] == "watching"
        and first["reason"] is None and first["container_id"] == runtime["container_id"]
        and first["interval_ms"] == INTERVAL_MS and first["checks"] == 0,
        f"missing unpolled event supervision: {first}",
    )
    subscriptions = first["subscriptions"]
    names = {item["service"] for item in subscriptions["nftables"]}
    fixture.require(subscriptions["docker"] is True and names == set(runtime["network"]["services"]),
                    "event subscriptions were not ready at HTTP approval")
    return first


def assert_healthy_for_events(docker, runtime, images, session, path, control):
    receivers, _ = fixture.assert_running(docker, runtime, images, session)
    restarted = fixture.command(*docker, "container", "restart", "--timeout", "0", control).strip()
    fixture.require(restarted == control, "failed to exercise unrelated Docker events")
    fixture.require(fixture.inspect(docker, "container", runtime["container_id"])["State"]["Running"],
                    "unrelated Docker events disturbed the workload")
    return receivers, ready_without_polling(path, runtime)


def event_cases(docker, pilot, args, inputs, images, session, control, output):
    common = (
        *images["workload"].args(), *fixture.network_args(inputs, args.acl_helper),
        "--contract", fixture.CONTRACT, "--subject", fixture.SUBJECT,
        "--policy", inputs["trust"], "--requirements", inputs["requirements"],
        "--attestation", inputs["envelope"], "--token-file", inputs["token_path"],
        "--keep-running", "--watch", "--watch-interval-ms", str(INTERVAL_MS), "--watch-timeout-ms", "15000",
    )
    scope = f"label={fixture.LABEL}={session}"
    results = {}

    def run(name, trigger, reason, source):
        case_output = output / name
        runtime = None
        try:
            with supervised.supervised_server(
                pilot, common, case_output, output / f"{name}.log",
            ) as (process, port):
                begin = fixture.docker_time(docker)
                unauthenticated, _ = fixture.http_request(port)
                fixture.require(unauthenticated == 401, "unauthenticated request was not denied")
                denied = fixture.start_events(docker, begin, fixture.docker_time(docker), scope)
                fixture.require(not denied, "workload started before authorization")
                status, reply = fixture.http_request(port, inputs["token"])
                accepted_at = time.monotonic()
                fixture.require(status == 200 and reply["decision"]["status"] == "allow", f"unexpected admission {reply}")
                runtime = reply["runtime"]
                path = case_output / reply["request_id"] / "watch.json"
                starts = fixture.start_events(docker, begin, fixture.docker_time(docker), scope)
                fixture.require(starts == [runtime["container_id"]], "daemon did not confirm exactly one authorized start")
                receivers, healthy = assert_healthy_for_events(docker, runtime, images, session, path, control)
                trigger_time = fixture.docker_time(docker)
                result = trigger(runtime, healthy)
                terminal = supervised.stopped_report(process, path, runtime, healthy, reason, 5)
                elapsed = int((time.monotonic() - accepted_at) * 1000)
                fixture.require(terminal["checks"] == 0 and elapsed < INTERVAL_MS,
                                f"workload terminated only after a periodic check: {terminal}")
                fixture.require(terminal["event_source"] == source, f"unexpected event source: {terminal}")
                if name == "atomic-nft-rule-restore":
                    fixture.require(type(terminal["event_operation"]) is int
                                    and terminal["event_actor"] == runtime["network"]["services"]["alpha"]["id"],
                                    f"event was not an nftables mutation for the affected service: {terminal}")
                elif name == "docker-service-restart":
                    fixture.require(terminal["event_operation"] in {"die", "stop", "kill", "restart", "start"}
                                    and terminal["event_actor"] == result["service_id"],
                                    f"unexpected service lifecycle event: {terminal}")
                supervised.verify_removal(docker, runtime, trigger_time, control)
                results[name] = {
                    "http_status": status, "unauthenticated_status": unauthenticated, "unauthenticated_starts": 0,
                    "docker_starts": 1, "receivers": receivers, "unrelated_container_running": True,
                    "daemon_die_and_destroy": True, "terminal": terminal, "elapsed_after_launch_ms": elapsed,
                    **result,
                }
                print(f"{name:<26} {terminal['status']} {terminal['reason']}")
        finally:
            if runtime is None:
                reports = list(case_output.glob("*/runtime.json"))
                if len(reports) == 1:
                    runtime = fixture.load(reports[0])
            if runtime is not None:
                supervised.clean_runtime(docker, runtime)

    run("atomic-nft-rule-restore", lambda runtime, _: mutate_and_restore_rule(docker, args.acl_helper, runtime),
        "rules_changed", "nftables")
    run("docker-service-restart", lambda runtime, _: supervised.restart_owned_service(docker, runtime),
        ("service_unavailable", "service_restarted"), "docker")
    run("nft-stream-loss", lambda runtime, ready: stop_monitor(docker, args.acl_helper, runtime, ready),
        "event_stream_lost", "nftables")
    return results


def run_suite(docker, args, platform, images, prefix, output, scratch):
    pilot = (
        sys.executable, fixture.ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    session = f"{prefix}-workload"
    inputs = supervised.prepare_evidence(pilot, args, images, session, output, scratch)
    with supervised.unrelated_container(docker, args.base_image) as control:
        cases = event_cases(docker, pilot, args, inputs, images, session, control, output)
    fixture.save(output / "summary.json", {
        "external_mcp_gateway": False, "platform": platform, "cases": cases,
    })


if __name__ == "__main__":
    supervised.main(run=run_suite, description=__doc__)
