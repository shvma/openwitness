#!/usr/bin/env python3
"""Verify watched OCI recovery in local Docker and optionally an isolated live-restore daemon."""

import json
import os
import signal
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("openwitness_supervised_recovery_fixture", HERE / "check-supervised.py")
watch = module_from_spec(spec)
sys.modules[spec.name] = watch
spec.loader.exec_module(watch)
fixture = watch.fixture


def results(text):
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def journal(directory, runtime):
    return fixture.load(directory / (runtime["recovery_session"] + ".json"))


def verify_removal(docker, runtime, control):
    scope = f"label=org.openwitness.pilot-session={runtime['recovery_session']}"
    for kind in ("container", "network"):
        all_flag = ("--all",) if kind == "container" else ()
        found = fixture.command(*docker, kind, "ls", *all_flag, "--quiet", "--filter", scope).strip()
        fixture.require(not found, f"{kind} remained after recovery")
    fixture.require(not watch.present(docker, "container", runtime["container_id"]), "exact workload survived")
    fixture.require(fixture.inspect(docker, "container", control)["State"]["Running"], "unrelated container disturbed")


@contextmanager
def watched_run(pilot, common, output, directory):
    directory.mkdir(mode=0o700)
    with watch.pilot_process(
        (*pilot, "launch", *common, "--recovery-dir", directory, "--output", output), output.with_suffix(".log"),
    ) as process:
        def ready():
            fixture.require(process.poll() is None, "launch exited before readiness")
            return (output / "runtime.json").is_file() and (output / "watch.json").is_file()

        fixture.timeout_wait(ready, "recoverable supervised launch", seconds=35)
        runtime = fixture.load(output / "runtime.json")
        record = journal(directory, runtime)
        fixture.require(
            record["state"] == "pending" and record["workload_id"] == runtime["container_id"],
            "watch readiness did not have a durable workload identity",
        )
        yield process, runtime


def supervisor_crash(docker, pilot, common, output, control, directory):
    recovery = (*pilot, "recover", "--recovery-dir", directory)
    runtime = None
    try:
        with watched_run(pilot, common, output / "supervisor-crash", directory) as (process, runtime):
            [busy] = results(fixture.command(*recovery))
            fixture.require(busy["status"] == "busy", "recover did not respect the live supervisor lock")
            process.kill()
            fixture.require(process.wait(timeout=8) == -signal.SIGKILL, "supervisor was not killed")
            fixture.require(
                fixture.inspect(docker, "container", runtime["container_id"])["State"]["Running"],
                "workload did not survive the supervisor crash",
            )
        [closed] = results(fixture.command(*recovery))
        verify_removal(docker, runtime, control)
        [repeated] = results(fixture.command(*recovery))
        fixture.require(closed["status"] == repeated["status"] == "closed", "recovery was not idempotent")
        return {"busy": busy, "recovery": closed, "repeated": repeated, "workload_survived_sigkill": True}
    finally:
        if runtime is not None and journal(directory, runtime)["state"] != "closed":
            fixture.command(*recovery)


def daemon_crash(docker, pilot, common, output, control, manage, directory):
    recovery = (*pilot, "recover", "--recovery-dir", directory)
    runtime = None
    offline = False
    daemon_id = fixture.command(*docker, "info", "--format", "{{.ID}}").strip()
    fixture.require(
        fixture.command(*docker, "info", "--format", "{{.LiveRestoreEnabled}}").strip() == "true",
        "daemon fixture must use live-restore",
    )
    try:
        with watched_run(pilot, common, output / "daemon-crash", directory) as (process, runtime):
            running = fixture.inspect(docker, "container", runtime["container_id"])["State"]
            fixture.require(running["Running"] and running["Pid"] > 0, "workload was not running")
            offline = True
            fixture.command(manage, "stop")
            response = subprocess.run([*docker, "info"], capture_output=True, timeout=8, check=False)
            fixture.require(response.returncode != 0, "the isolated daemon is still answering")
            fixture.command(manage, "alive", running["Pid"])
            fixture.require(process.wait(timeout=45) == 2, "supervisor failed to record unconfirmed containment")
            watch_report = fixture.load(output / "daemon-crash" / "watch.json")
            fixture.require(
                watch_report["status"] == "stop_failed" and not watch_report["workload_removed"],
                "daemon outage was misreported as containment",
            )
            [pending] = results(fixture.command(*recovery, expected=2))
            fixture.require(pending["status"] == "pending", "offline recovery lost its pending session")

        log = output / "recovery-follow.log"
        with watch.pilot_process((*recovery, "--follow", "--interval", "0.5"), log):
            fixture.timeout_wait(
                lambda: any(entry["status"] == "pending" for entry in results(log.read_text())),
                "recovery follower to observe outage", seconds=10,
            )
            fixture.command(manage, "start")
            offline = False
            fixture.require(
                fixture.command(*docker, "info", "--format", "{{.ID}}").strip() == daemon_id,
                "the original isolated engine did not return",
            )
            fixture.timeout_wait(
                lambda: journal(directory, runtime)["state"] == "closed",
                "automatic recovery after daemon restart", seconds=35,
            )
        verify_removal(docker, runtime, control)
        return {
            "engine_id": daemon_id, "workload_survived_daemon_crash": True,
            "supervisor": watch_report, "offline": pending, "automatic_recovery": "closed",
        }
    finally:
        if offline:
            fixture.command(manage, "start")
        if runtime is not None and journal(directory, runtime)["state"] != "closed":
            fixture.command(*recovery)


def run_suite(docker, args, platform, images, prefix, output, scratch):
    pilot = (
        sys.executable, fixture.ROOT / "scripts/oci-pilot.py", "--docker", docker[0],
        "--socket", args.socket, "--bin-dir", args.bin_dir.resolve(),
    )
    control_path = os.environ.get("OW_TEST_ISOLATED_DAEMON_CONTROL")
    if control_path:
        manage = Path(control_path).resolve(strict=True)
        fixture.require(
            args.socket.resolve() != Path("/var/run/docker.sock").resolve(),
            "daemon crash testing needs an explicit isolated socket",
        )
    session = f"{prefix}-workload"
    inputs = watch.prepare_evidence(pilot, args, images, session, output, scratch)
    common = (
        *images["workload"].args(), *fixture.network_args(inputs, args.acl_helper),
        "--contract", fixture.CONTRACT, "--subject", fixture.SUBJECT,
        "--policy", inputs["trust"], "--requirements", inputs["requirements"],
        "--attestation", inputs["envelope"], "--keep-running", "--watch", "--watch-interval-ms", "60000",
    )
    with tempfile.TemporaryDirectory(prefix="ow-recovery-journals-") as directory, \
            watch.unrelated_container(docker, args.base_image) as control:
        spool = Path(directory)
        cases = {"supervisor_sigkill": supervisor_crash(docker, pilot, common, output, control, spool / "supervisor")}
        if control_path:
            cases["daemon_sigkill_with_live_restore"] = daemon_crash(
                docker, pilot, common, output, control, manage, spool / "daemon",
            )
    fixture.save(output / "summary.json", {
        "external_mcp_gateway": False, "platform": platform, "cases": cases,
    })
    for name in cases:
        print(f"{name}: recovered")


if __name__ == "__main__":
    watch.main(run_suite, __doc__)
