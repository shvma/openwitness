#!/usr/bin/env python3
"""Run the trusted local Docker issuer or deployment controller."""

import argparse
import copy
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, nullcontext
from functools import partial
from pathlib import Path

from oci_events import DOCKER_ACTIONS, EventStreams, WatchEvent, run_interruptible
from oci_firewall import EgressFirewall, create_nft_helper
from oci_launch_http import serve
from oci_network import PilotNetwork
from oci_recovery import (
    EngineMismatch, RecoverySession, RecoveryStore, SESSION_LABEL, check_engine, guarded_cli, mutates,
    recover, settle,
)
from oci_services import PilotServices, read_inventory
from oci_watch import RuntimeWatch, WatchViolation, finish_without_interruptions


PROFILE = [
    "--read-only", "--user", "65532:65532",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
    "--runtime", "runc", "--cgroupns", "private", "--ipc", "private",
    "--pids-limit", "64", "--memory", "128m", "--memory-swap", "128m", "--cpus", "1",
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777", "--shm-size", "16m",
    "--log-driver", "none", "--no-healthcheck", "--restart", "no", "--stop-timeout", "2",
    "--interactive",
]
OBSERVER_ENV = ("OW_OCI_CONTAINER_ID", "OW_OCI_DOCKER", "OW_OCI_SOCKET")
PEER_ENV = "OW_OCI_PEER_ID"
SERVICES_ENV = "OW_OCI_SERVICE_IDS"
DOCKER_TIMEOUT = 15
COMMAND_ERRORS = (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run_command(
    command, *, timeout=DOCKER_TIMEOUT, capture=False, env=None, codes=(0,),
    input_data=None, interrupt=None, pass_fds=(),
):
    environment = {} if env is None else env
    executable = Path(command[0]).name
    if pass_fds:
        command = guarded_cli(command, timeout)
        timeout += 3
        interrupt = interrupt or (lambda: None)
    if interrupt is None:
        completed = subprocess.run(
            command, stdin=subprocess.DEVNULL if input_data is None else None,
            input=input_data, stdout=subprocess.PIPE if capture else None,
            env=environment, timeout=timeout, check=False, pass_fds=pass_fds,
        )
    else:
        completed = run_interruptible(
            command, timeout, interrupt, capture=capture, env=environment, input_data=input_data,
            pass_fds=pass_fds,
        )
    require(completed.returncode in codes, f"{executable} returned {completed.returncode}")
    return completed


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_report(path, report):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    pending.replace(path)


def safe_id(value):
    return re.fullmatch(r"[0-9a-f]{64}", value) is not None


def check_workload_exit(state):
    if not (
        state["Status"] == "exited" and state["Running"] is False
        and state["Restarting"] is False
    ):
        return False
    if not (
        state["OOMKilled"] is False and state["Dead"] is False and state["Paused"] is False
        and state["Error"] == "" and type(state["ExitCode"]) is int and state["ExitCode"] == 0
        and type(state["Pid"]) is int and state["Pid"] == 0
    ):
        raise WatchViolation("workload_failed", "the watched workload did not exit cleanly")
    return True


class Controller:
    def __init__(self, options):
        self.options = options
        self.docker = options.docker.resolve(strict=True)
        planning = options.action == "plan"
        self.socket = options.socket.resolve(strict=not planning)
        if not planning:
            require(stat.S_ISSOCK(self.socket.stat().st_mode), "Docker endpoint must be a local Unix socket")
        self.endpoint = f"unix://{self.socket}"
        self.harness = (options.bin_dir / "ow-harness").resolve()
        self.platform = (options.bin_dir / "openwitness").resolve()
        self.output = options.output.resolve()
        self.output.mkdir(mode=0o700)
        self.network = None
        self.docker_config = None
        self.normalized_policy = None
        self.normalized_stateful = None
        self.service_inventory = None
        self.audit_deadline = None
        self.pending_firewall_helpers = []
        self.events = None
        self.interrupt_events = False
        self.monitor_helpers = {}
        self.subscriptions = None
        self.recovery = None

    def command_timeout(self, timeout=DOCKER_TIMEOUT):
        if self.audit_deadline is None:
            return timeout
        remaining = self.audit_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the supervised audit deadline expired")
        return min(timeout, remaining)

    def docker_command(self, *args):
        return [self.docker, "--config", self.docker_config, "--host", self.endpoint, *args]

    def event_check(self):
        return self.events.check if getattr(self, "interrupt_events", False) else None

    def check_recovery_engine(self, timeout=DOCKER_TIMEOUT):
        recovery = getattr(self, "recovery", None)
        if recovery is not None:
            check_engine(recovery.record, self.endpoint, partial(self.engine, timeout=timeout))

    def engine(self, *args, capture=False, codes=(0,), input_data=None, timeout=DOCKER_TIMEOUT):
        recovery = getattr(self, "recovery", None)
        pass_fds = ()
        if recovery is not None and mutates(args):
            self.check_recovery_engine(timeout)
            pass_fds = (recovery.fd,)
        result = run_command(
            self.docker_command(*args),
            capture=capture, codes=codes, input_data=input_data, timeout=self.command_timeout(timeout),
            interrupt=self.event_check(),
            pass_fds=pass_fds,
        )
        return result.stdout if capture else result.returncode

    def oci(self, *args, codes=(0,)):
        return run_command(
            [self.platform, "oci", *args], codes=codes, timeout=self.command_timeout(),
            interrupt=self.event_check(),
        ).returncode

    @staticmethod
    def checked_id(response):
        identifier = response.decode("ascii").strip()
        require(safe_id(identifier), "Docker did not return a complete object ID")
        return identifier

    def create_container(self, platform, selector, name, session, network_flags):
        response = self.engine(
            "container", "create", "--pull", "never", "--platform", platform,
            "--name", name, "--label", f"{SESSION_LABEL}={session}",
            *PROFILE, *network_flags, "--", selector, capture=True,
        )
        return self.checked_id(response)

    def harness_args(self):
        options = self.options
        environment_names = options.observer_env
        require(
            all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in environment_names)
            and len(set(environment_names)) == len(environment_names)
            and not set(environment_names).intersection((*OBSERVER_ENV, PEER_ENV, SERVICES_ENV)),
            "--observer-env takes unique environment names outside the reserved Docker variables",
        )
        flags = ["--docker-socket", self.socket, "--docker-attach-running", "--scenario", options.scenario]
        reserved = list(OBSERVER_ENV)
        if options.services is not None:
            reserved.append(SERVICES_ENV)
        elif options.peer_digest:
            reserved.append(PEER_ENV)
        for flag, values in [
            ("--observer", options.observer),
            ("--observer-context", options.observer_context),
            ("--observer-env", [*reserved, *environment_names]),
        ]:
            for value in values:
                flags.extend([flag, value])
        return flags

    def plan(self):
        run_command([
            self.harness, "plan", *self.harness_args(),
            "--output", self.output / "requirements.json", "--", self.docker,
        ])

    def identify(self):
        options = self.options
        path = self.output / "image.json"
        self.oci(
            "identify", "--manifest", options.manifest, "--config", options.config,
            "--digest", options.digest, "--platform", options.platform, "--output", path,
        )
        return read_json(path)

    def checked_inspect(self, container_id, scratch, phase, *, inspection=None):
        raw = scratch / f"{phase}-inspect.json"
        if inspection is None:
            inspection = self.engine("container", "inspect", container_id, capture=True)
        raw.write_bytes(inspection)
        checked = scratch / f"{phase}.json"
        runtime = ["--image", self.output / "image.json", "--inspect", raw, "--container-id", container_id]
        if self.network is not None:
            runtime.extend(self.network.runtime_args(phase))
        self.oci("inspect", *runtime, "--output", checked)
        if self.network is not None:
            self.network.verify_firewalls(after_start=phase == "after")
        return runtime, read_json(checked)

    def measure(self, container_id, scratch):
        deadline = time.monotonic() + 125

        def remaining():
            seconds = deadline - time.monotonic()
            require(seconds > 0, "OCI measurement deadline expired")
            return seconds

        options = self.options
        observer_env = {name: os.environ[name] for name in options.observer_env}
        observer_env.update(dict(zip(OBSERVER_ENV, (container_id, str(self.docker), str(self.socket)))))
        if self.network is not None:
            observer_env.update(self.network.observer_environment())
        observer_input = json.dumps(observer_env).encode("utf-8")
        harness_args = [
            *self.harness_args(), "--observer-env-stdin", "--docker-container-id", container_id,
        ]
        pre_start = scratch / "pre-start.json"
        run_command([
            self.harness, "pre-start", *harness_args,
            "--output", pre_start, "--", self.docker,
        ], timeout=remaining(), input_data=observer_input)
        _, before = self.checked_inspect(container_id, scratch, "measure-pre-start")
        require(before["status"] == "created", "measurement container started before the baseline was collected")
        self.engine("container", "start", container_id, capture=True, timeout=remaining())
        _, running = self.checked_inspect(container_id, scratch, "measure-running")
        require(running["status"] == "running", "measurement container did not remain running for attachment")
        run_command([
            self.harness, "run", *harness_args,
            "--pre-start-evidence", pre_start,
            "--output", self.output / "observations.json",
            "--capture", self.output / "capture.json", "--", self.docker,
        ], timeout=remaining(), input_data=observer_input)
        require(
            self.engine("container", "wait", container_id, capture=True, timeout=remaining()).strip() == b"0",
            "measurement container did not exit with status zero",
        )
        runtime, after = self.checked_inspect(container_id, scratch, "after")
        require(
            after["status"] == "exited" and after["started_at"] == running["started_at"],
            "measurement ended in a different container invocation",
        )
        remaining()
        return runtime, after

    def issue(self, runtime):
        options = self.options
        self.oci(
            "issue", *runtime,
            "--launcher", self.docker, "--observations", self.output / "observations.json",
            "--capture", self.output / "capture.json", "--contract", options.contract,
            "--subject", options.subject, "--issuer", options.issuer,
            "--private-key", options.private_key, "--ttl-seconds", options.ttl_seconds,
            "--output", self.output / "attestation.json",
        )

    def admit(self, runtime, decision, started_at=None):
        options = self.options
        invocation = ("--running-started-at", started_at) if started_at is not None else ()
        return self.oci(
            "admit", *runtime, *invocation,
            "--contract", options.contract, "--subject", options.subject,
            "--attestation", options.attestation, "--policy", options.policy,
            "--requirements", options.requirements, "--output", decision, codes=(0, 3, 4),
        )

    def deploy(self, container_id, runtime, scratch):
        options = self.options
        decision = scratch / "decision.json"
        status = self.admit(runtime, decision)
        if status != 0:
            return status, None, decision
        if options.watch:
            self.arm_events(container_id)
            armed_runtime, armed = self.checked_inspect(container_id, scratch, "events-armed")
            require(armed["status"] == "created", "workload started before event subscriptions armed")
            # Arming may outlast the validity of the initial decision.
            status = self.admit(armed_runtime, decision)
            if status != 0:
                return status, None, decision
            self.check_recovery_engine()
            self.events.allow_start()
        self.engine("container", "start", container_id, capture=True)
        if options.watch:
            self.events.await_start(DOCKER_TIMEOUT)
        _, after = self.checked_inspect(container_id, scratch, "after")
        require(
            after["status"] == "running" or (after["status"] == "exited" and after["exit_code"] == 0),
            "qualified container did not start successfully",
        )
        require(not options.keep_running or after["running"], "qualified container has already exited")
        return status, after, decision

    def arm_events(self, container_id):
        network = self.network
        marker = f"ow-monitor-{network.session}-{uuid.uuid4().hex[:10]}"
        since = self.engine("info", "--format", "{{.SystemTime}}", capture=True).decode("ascii").strip()
        require(bool(since), "Docker did not provide its event clock")
        self.events = EventStreams(container_id, network.ids, network.id, SESSION_LABEL, network.session, marker)
        actions = tuple(value for action in DOCKER_ACTIONS for value in ("--filter", f"event={action}"))
        self.events.start_reader(self.docker_command(
            "events", "--since", since, "--format", "{{json .}}",
            "--filter", "type=container", "--filter", "type=network", *actions,
        ), "docker")
        self.interrupt_events = True
        self.audit_deadline = time.monotonic() + DOCKER_TIMEOUT
        try:
            sources = []
            for service, firewall in network.firewalls.items():
                firewall.verify_namespace_owner()
                name = marker if not sources else f"ow-monitor-{network.session}-{uuid.uuid4().hex[:10]}"
                self.monitor_helpers[name] = None
                identifier = create_nft_helper(
                    network, firewall.helper, f"container:{firewall.peer_id}", name,
                    entrypoint="/usr/local/bin/ow-nft-events",
                )
                self.monitor_helpers[name] = identifier
                sources.append({"service": service, "id": identifier})
                self.check_recovery_engine()
                self.events.start_reader(
                    self.docker_command("container", "start", "--attach", identifier),
                    "nftables", firewall.peer_id,
                )
            require(bool(sources), "event supervision requires a trusted service")
            self.events.await_armed(sources[0]["id"], self.command_timeout())
            self.subscriptions = {"docker": True, "nftables": sources}
        finally:
            self.audit_deadline = None

    def find_owned(self, kind, name, session):
        listing = ["--all"] if kind == "container" else []
        # A timed-out create may have completed without delivering its ID.
        for attempt in range(5):
            found = self.engine(
                kind, "ls", *listing, "--quiet", "--no-trunc",
                "--filter", f"label={SESSION_LABEL}={session}", "--filter", f"name={name}",
                capture=True,
            ).decode("ascii").split()
            if found:
                [identifier] = found
                require(safe_id(identifier), "unsafe object ID during cleanup")
                return identifier
            if attempt < 4:
                time.sleep(0.25)
        return None

    def remove(self, container_id, name, session):
        container_id = container_id or self.find_owned("container", name, session)
        if container_id is not None:
            self.engine("container", "rm", "--force", "--volumes", container_id, capture=True)

    def remove_firewall_helper(self, identifier, name, session, *, failed):
        # On cancellation or a command timeout, the supervisor stops the workload first.
        supervised = self.audit_deadline is not None or getattr(self, "interrupt_events", False)
        if supervised and failed:
            self.pending_firewall_helpers.append((identifier, name, session))
            return
        try:
            self.remove(identifier, name, session)
        except COMMAND_ERRORS:
            if supervised:
                self.pending_firewall_helpers.append((identifier, name, session))
            raise
        except KeyboardInterrupt:
            if supervised:
                self.pending_firewall_helpers.append((identifier, name, session))
            raise

    def audit_cycle(self, container_id, started_at, scratch, timeout_ms):
        self.audit_deadline = time.monotonic() + timeout_ms / 1000
        try:
            raw = self.engine("container", "inspect", container_id, capture=True)
            [actual] = json.loads(raw)
            require(actual["Id"] == container_id, "Docker returned a different watched workload")
            state = actual["State"]
            if state["StartedAt"] != started_at:
                raise WatchViolation("workload_restarted", "the watched workload restarted")
            if check_workload_exit(state):
                return False
            runtime, current = self.checked_inspect(container_id, scratch, "watch", inspection=raw)
            require(current["running"] and current["started_at"] == started_at, "watched workload is no longer running")
            if getattr(self.options, "watch_admission", False):
                status = self.admit(runtime, scratch / "watch-decision.json", started_at)
                if status != 0:
                    raise WatchViolation("admission_rejected", "admission no longer allows the watched invocation")
            self.command_timeout()
            return True
        finally:
            self.audit_deadline = None

    def stop_watched(self, container_id):
        require(safe_id(container_id), "unsafe supervised container ID")
        for attempt in range(3):
            try:
                self.engine("container", "rm", "--force", "--volumes", container_id, capture=True, timeout=5)
                return
            except EngineMismatch:
                raise
            except COMMAND_ERRORS:
                # A failed rm may mean Docker already removed the exact container.
                try:
                    self.check_recovery_engine(timeout=5)
                    present = self.engine(
                        "container", "ls", "--all", "--no-trunc", "--quiet",
                        "--filter", f"id={container_id}", capture=True, timeout=5,
                    )
                    if not present.strip():
                        return
                except EngineMismatch:
                    raise
                except COMMAND_ERRORS:
                    pass
                if attempt == 2:
                    raise
                time.sleep(0.25)

    def stop_supervised(self, container_id):
        self.interrupt_events = False
        self.check_recovery_engine()
        self.stop_watched(container_id)

    def confirm_workload_exit(self, container_id, started_at):
        # Docker can publish disconnect before its terminal container event.
        self.interrupt_events = False
        deadline = time.monotonic() + 0.25
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                [actual] = json.loads(self.engine("container", "inspect", container_id, capture=True, timeout=remaining))
                state = actual["State"]
                if actual["Id"] != container_id or state["StartedAt"] != started_at:
                    return False
                if check_workload_exit(state):
                    return True
            except WatchViolation:
                raise
            except COMMAND_ERRORS:
                return False
            time.sleep(min(0.02, max(0, deadline - time.monotonic())))
        return False

    def cleanup_watched(self):
        failures = []
        if self.events is not None:
            self.events.close()
        if getattr(self, "recovery", None) is not None:
            settle(self.recovery.store, self.recovery.record, self.endpoint, self.engine)
            return
        monitors = [(identifier, name, self.network.session) for name, identifier in self.monitor_helpers.items()]
        for identifier, name, session in [*self.pending_firewall_helpers, *monitors]:
            try:
                identifier = identifier or self.find_owned("container", name, session)
                if identifier is not None:
                    self.stop_watched(identifier)
            except COMMAND_ERRORS as error:
                failures.append(error)
        try:
            self.network.cleanup()
        except COMMAND_ERRORS as error:
            failures.append(error)
        if failures:
            raise ValueError(f"supervised resource cleanup had {len(failures)} failures") from failures[0]

    def normalize_policy(self, source):
        self.normalized_policy = self.output / "egress-policy.json"
        self.oci("egress-policy", "--input", source, "--output", self.normalized_policy)

    def prepare_stateful(self):
        self.service_inventory = read_inventory(self.options.services)
        self.normalized_stateful = self.output / "stateful-policy.json"
        self.oci("stateful-policy", "--input", self.options.stateful_policy, "--output", self.normalized_stateful)
        require(
            all(rule["service"] in self.service_inventory for rule in read_json(self.normalized_stateful)["rules"]),
            "stateful rule refers to an unknown service",
        )

    def configure_docker(self, scratch):
        self.docker_config = scratch / "docker-config"
        self.docker_config.mkdir(mode=0o700)

    def audit_stateful(self, runtime, container_id):
        self.prepare_stateful()
        with tempfile.TemporaryDirectory(prefix=".trusted-", dir=self.output) as work:
            scratch = Path(work)
            self.configure_docker(scratch)
            [actual] = json.loads(self.engine("container", "inspect", container_id, capture=True))
            session = actual["Config"]["Labels"][SESSION_LABEL]
            require(re.fullmatch(r"[0-9a-f]{32}", session) is not None, "invalid runtime session label")
            self.network = PilotServices(self, scratch, session, SESSION_LABEL)
            self.network.restore(runtime["image"], runtime["network"])
            write_report(self.output / "image.json", runtime["image"])
            _, current = self.checked_inspect(container_id, scratch, "after")
            require(
                current["running"] and current["started_at"] == runtime["after"]["started_at"],
                "the verified workload process is no longer running",
            )
            write_report(self.output / "audit.json", {
                "schema": "openwitness.docker-stateful-audit/v1",
                "workload": current, "network": self.network.report(),
            })
        return 0

    def audit_runtime(self):
        runtime = read_json(self.options.runtime)
        require(runtime["schema"] == "openwitness.docker-runtime/v1" and runtime["removed"] is False,
                "audit requires a retained Docker runtime report")
        container_id = runtime["container_id"]
        require(safe_id(container_id), "invalid runtime container ID")
        if self.options.services is not None:
            return self.audit_stateful(runtime, container_id)
        network = runtime["network"]
        egress = network["egress"]
        require(
            all(safe_id(value) for value in (container_id, network["id"], network["peer_id"]))
            and egress["helper_digest"] == self.options.acl_helper
            and egress["verified_after_start"] is True,
            "runtime report does not match the approved helper or verified egress state",
        )
        self.normalize_policy(self.options.egress_policy)
        require(read_json(self.normalized_policy) == egress["policy"],
                "runtime report does not match the approved egress policy")
        with tempfile.TemporaryDirectory(prefix=".trusted-", dir=self.output) as work:
            scratch = Path(work)
            self.configure_docker(scratch)
            [actual] = json.loads(self.engine("container", "inspect", container_id, capture=True))
            session = actual["Config"]["Labels"][SESSION_LABEL]
            require(re.fullmatch(r"[0-9a-f]{32}", session) is not None, "invalid runtime session label")
            self.network = PilotNetwork(self, scratch, session, SESSION_LABEL)
            self.network.id = network["id"]
            self.network.peer_id = network["peer_id"]
            self.network.peer_address = network["peer_address"]
            self.network.image = network["peer_image"]
            write_report(self.network.image_file, self.network.image)
            write_report(self.output / "image.json", runtime["image"])
            firewall = EgressFirewall(self.network, egress["peer_mac"], read_json(self.normalized_policy))
            require(
                firewall.table == egress["table"] and firewall.bridge == egress["bridge"],
                "runtime report refers to a different bridge table",
            )
            firewall.initial = firewall.latest = (egress["handles"], egress["rule_packets"], egress["counters"])
            self.network.acl = firewall
            _, current = self.checked_inspect(container_id, scratch, "after")
            require(
                current["running"] and current["started_at"] == runtime["after"]["started_at"],
                "the verified workload process is no longer running",
            )
            write_report(self.output / "audit.json", {
                "schema": "openwitness.docker-egress-audit/v1",
                "workload": current, "network": self.network.report(),
            })
        return 0

    def run(self, on_started=None):
        options = self.options
        if options.action == "audit":
            return self.audit_runtime()
        if options.services is not None:
            self.prepare_stateful()
        elif options.egress_policy is not None:
            self.normalize_policy(options.egress_policy)
        if options.action in ("plan", "measure"):
            self.plan()
        if options.action == "plan":
            return 0
        image = self.identify()
        selector = options.image or image["manifest_digest"]
        require(
            re.fullmatch(r"sha256:[0-9a-f]{64}", selector) is not None,
            "--image must be a local immutable Docker digest",
        )
        session = uuid.uuid4().hex
        name = f"ow-oci-{session}"
        container_id = None
        retained = False
        watcher = None
        startup_fault = None
        with tempfile.TemporaryDirectory(prefix=".trusted-", dir=self.output) as work, ExitStack() as stack:
            scratch = Path(work)
            self.configure_docker(scratch)
            network_flags = ["--network", "none"]
            if getattr(options, "recovery_dir", None) is not None:
                store = stack.enter_context(RecoveryStore(options.recovery_dir))
                fd = stack.enter_context(store.lock(session, create=True))
                require(fd is not None, "new recovery session is unexpectedly locked")
                self.recovery = RecoverySession(store, session, fd, self.endpoint, self.engine)
            try:
                if options.peer_digest or options.services is not None:
                    network_type = PilotServices if options.services is not None else PilotNetwork
                    self.network = network_type(self, scratch, session, SESSION_LABEL)
                    self.network.setup(image)
                    network_flags = self.network.flags(workload=True)
                container_id = self.create_container(
                    image["platform"], selector, name, session, network_flags,
                )
                if self.recovery is not None:
                    self.recovery.workload(container_id)
                runtime_before, before = self.checked_inspect(container_id, scratch, "before")
                require(before["status"] == "created", "container started before qualification")
                if options.action == "measure":
                    runtime_after, after = self.measure(container_id, scratch)
                else:
                    status, after, decision = self.deploy(container_id, runtime_before, scratch)
                report = {
                    "schema": "openwitness.docker-runtime/v1", "image": image,
                    "container_id": container_id, "before": before, "after": after,
                    "removed": True,
                }
                if self.network is not None:
                    report["network"] = self.network.report()
                if self.recovery is not None:
                    report["recovery_session"] = session
                if options.action == "launch" and options.keep_running and status == 0:
                    report["removed"] = False
                    write_report(self.output / "runtime.json", report)
                    decision.replace(self.output / "decision.json")
                    if options.watch:
                        def announce_watch():
                            self.events.check()
                            if on_started is not None:
                                on_started(read_json(self.output / "decision.json"), report)

                        watcher = RuntimeWatch(
                            container_id, after["started_at"],
                            options.watch_interval_ms, options.watch_timeout_ms,
                            lambda state: write_report(self.output / "watch.json", state), self.subscriptions,
                        )
                        return watcher.run(
                            lambda timeout: self.audit_cycle(container_id, after["started_at"], scratch, timeout),
                            lambda: self.stop_supervised(container_id),
                            self.cleanup_watched,
                            announce_watch,
                            wait=self.events.wait,
                            resolve_exit=lambda: self.confirm_workload_exit(container_id, after["started_at"]),
                            audit_fault=self.events.audit_fault,
                        )
                    retained = True
                    return status
            except WatchEvent as error:
                startup_fault = error
                raise
            finally:
                self.interrupt_events = False
                workload_removed = False
                try:
                    if not retained and (watcher is None or not watcher.stop_attempted):
                        # Never disable enforcement while workload removal is unconfirmed.
                        with (finish_without_interruptions() if getattr(options, "watch", False) else nullcontext()):
                            if self.recovery is not None:
                                self.cleanup_watched()
                                workload_removed = True
                            elif self.events is not None and container_id is not None:
                                self.stop_watched(container_id)
                                workload_removed = True
                                self.cleanup_watched()
                            else:
                                self.remove(container_id, name, session)
                                if self.network is not None:
                                    self.network.cleanup()
                finally:
                    if self.events is not None:
                        self.events.close()
                    if startup_fault is not None:
                        write_report(self.output / "watch-launch-error.json", {
                            "schema": "openwitness.oci-watch-launch-error/v1",
                            "container_id": container_id,
                            "reason": startup_fault.reason,
                            "workload_removed": workload_removed,
                            **startup_fault.evidence,
                        })
            write_report(self.output / "runtime.json", report)
            if options.action == "measure":
                self.issue(runtime_after)
                return 0
            decision.replace(self.output / "decision.json")
            return status


def observer_options(parser):
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--observer", action="append", default=[])
    parser.add_argument("--observer-env", action="append", default=[])
    parser.add_argument("--observer-context", action="append", default=[])


def artifact_options(parser):
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--image", help="local immutable image index digest when the approved manifest is not a root image")
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--subject", required=True)


def peer_options(parser):
    parser.add_argument("--peer-digest", help="approved platform manifest digest of the isolated peer")
    parser.add_argument("--peer-manifest", type=Path)
    parser.add_argument("--peer-config", type=Path)
    parser.add_argument("--egress-policy", type=Path)
    parser.add_argument("--acl-helper", help="approved platform manifest digest of the nftables helper")
    stateful_options(parser)


def stateful_options(parser):
    parser.add_argument("--services", type=Path)
    parser.add_argument("--stateful-policy", type=Path)


def launch_options(parser):
    artifact_options(parser)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--requirements", type=Path, required=True)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--watch", action="store_true", help="retain ownership and continuously audit a stateful workload")
    parser.add_argument("--watch-admission", action="store_true", help="recheck current admission policy during each audit")
    parser.add_argument("--watch-interval-ms", type=int, default=1000)
    parser.add_argument("--watch-timeout-ms", type=int, default=10000)
    parser.add_argument("--recovery-dir", type=Path, help="private journal directory for watched launches")


def serve_launch(options):
    def launch(output, on_started=None):
        request = copy.copy(options)
        request.action = "launch"
        request.output = output
        try:
            code = Controller(request).run(on_started)
            return code, read_json(output / "decision.json"), read_json(output / "runtime.json")
        except COMMAND_ERRORS as error:
            print(f"OpenWitness OCI launch: {error}", file=sys.stderr)
            return 2, None, None

    return serve(options, launch, write_report)


def recover_sessions(options):
    docker = options.docker.resolve(strict=True)
    socket = options.socket.resolve()
    endpoint = f"unix://{socket}"
    with tempfile.TemporaryDirectory(prefix="ow-recover-docker-") as config:
        def engine_for(fd):
            def engine(*args, capture=False):
                require(stat.S_ISSOCK(socket.stat().st_mode), "Docker endpoint must be a local Unix socket")
                if fd is None:
                    require(args[:2] in (("container", "ls"), ("network", "ls")),
                            "unlocked Docker recovery calls are limited to read-only inventory")
                mutation = mutates(args)
                result = run_command(
                    [docker, "--config", config, "--host", endpoint, *args],
                    capture=capture, pass_fds=(fd,) if mutation else (),
                )
                return result.stdout
            return engine

        return recover(options, endpoint, engine_for, COMMAND_ERRORS, lambda state: print(json.dumps(state), flush=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", type=Path, required=True)
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    commands = parser.add_subparsers(dest="action", required=True)
    plan = commands.add_parser("plan", help="compute consumer execution requirements without starting Docker")
    measure = commands.add_parser("measure", help="measure and attest an isolated MCP image")
    launch = commands.add_parser("launch", help="start only a verified, qualified container")
    server = commands.add_parser("serve", help="expose a preconfigured launch on IPv4 loopback")
    recovery = commands.add_parser("recover", help="stop and remove abandoned watched sessions from a private journal")
    recovery.add_argument("--recovery-dir", type=Path, required=True)
    recovery.add_argument("--follow", action="store_true", help="keep retrying abandoned sessions as Docker becomes available")
    recovery.add_argument("--interval", type=float, default=1.0, help="seconds between recovery sweeps")
    audit = commands.add_parser("audit", help="recheck a retained workload and its live nftables policy")
    audit.add_argument("--runtime", type=Path, required=True)
    audit.add_argument("--output", type=Path, required=True)
    audit.add_argument("--egress-policy", type=Path)
    audit.add_argument("--acl-helper", required=True)
    stateful_options(audit)
    for command in (plan, measure, launch, server):
        command.add_argument("--output", type=Path, required=True)
        peer_options(command)
    observer_options(plan)
    observer_options(measure)
    artifact_options(measure)
    launch_options(launch)
    launch_options(server)
    measure.add_argument("--issuer", required=True)
    measure.add_argument("--private-key", type=Path, required=True)
    measure.add_argument("--ttl-seconds", default="86400")
    server.add_argument("--port", type=int, default=0)
    server.add_argument("--token-file", type=Path, required=True)
    options = parser.parse_args()
    if options.action == "recover":
        if not 0.1 <= options.interval <= 60:
            parser.error("recovery interval must be between 0.1 and 60 seconds")
        return run_options(options)
    stateful = options.services is not None or options.stateful_policy is not None
    if stateful and not (
        options.services is not None and options.stateful_policy is not None
        and options.egress_policy is None and options.acl_helper
        and re.fullmatch(r"sha256:[0-9a-f]{64}", options.acl_helper)
    ):
        parser.error("stateful filtering requires --services, --stateful-policy and a pinned --acl-helper")
    if options.action == "audit":
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", options.acl_helper):
            parser.error("audit requires a pinned --acl-helper digest")
        if not stateful and options.egress_policy is None:
            parser.error("audit requires --egress-policy or the stateful profile")
        return run_options(options)
    if options.peer_digest is not None and not re.fullmatch(
        r"sha256:[0-9a-f]{64}", options.peer_digest,
    ):
        parser.error("--peer-digest must be a SHA-256 manifest digest")
    have_digest, have_manifest, have_config = map(
        bool, (options.peer_digest, options.peer_manifest, options.peer_config),
    )
    if stateful and (have_digest or have_manifest or have_config):
        parser.error("stateful filtering and the single peer profile are mutually exclusive")
    if options.action == "plan":
        if have_manifest or have_config:
            parser.error("plan accepts only --peer-digest for networked requirements")
    elif not have_digest == have_manifest == have_config:
        parser.error("use --peer-digest, --peer-manifest and --peer-config together")
    if not stateful and (options.egress_policy is not None or options.acl_helper is not None):
        if not (
            have_digest and options.egress_policy is not None and options.acl_helper
            and re.fullmatch(r"sha256:[0-9a-f]{64}", options.acl_helper)
        ):
            parser.error("egress rules require a peer, --egress-policy and a pinned --acl-helper")
    if getattr(options, "watch", False):
        if not stateful or not options.keep_running:
            parser.error("--watch requires the stateful profile and --keep-running")
        if not 100 <= options.watch_interval_ms <= 60000 or not 250 <= options.watch_timeout_ms <= 60000:
            parser.error("watch interval must be 100–60000 ms and watch timeout must be 250–60000 ms")
    elif getattr(options, "recovery_dir", None) is not None:
        parser.error("--recovery-dir requires --watch")
    if getattr(options, "watch_admission", False) and not options.watch:
        parser.error("--watch-admission requires --watch")
    if options.action == "serve" and not 0 <= options.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    return run_options(options)


def run_options(options):
    os.umask(0o077)

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        if options.action == "serve":
            return serve_launch(options)
        if options.action == "recover":
            return recover_sessions(options)
        return Controller(options).run()
    except COMMAND_ERRORS as error:
        print(f"OpenWitness OCI pilot: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
