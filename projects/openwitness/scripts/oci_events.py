"""Drain scoped Docker and kernel notifications without waiting for a snapshot."""

import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from contextlib import suppress

from oci_watch import TERMINAL_EVENTS, WatchViolation

MAX_LINE = 65536
DOCKER_ACTIONS = (
    "create", "start", "restart", "die", "stop", "kill", "destroy",
    "pause", "unpause", "oom", "update", "rename", "connect", "disconnect", "remove",
)


class WatchEvent(WatchViolation):
    def __init__(self, reason, source, operation, actor=None):
        super().__init__(reason, f"{source} {operation}" + (f" for {actor}" if actor else ""))
        self.evidence = {"event_source": source, "event_operation": operation, "event_actor": actor}


def run_interruptible(command, timeout, interrupt, *, capture, env, input_data, pass_fds=()):
    interrupt()
    deadline = time.monotonic() + timeout
    payload = None
    try:
        if input_data is not None:
            payload = tempfile.TemporaryFile()
            payload.write(input_data)
            payload.seek(0)
        process = subprocess.Popen(
            command, env=env, stdin=payload if payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else None, pass_fds=pass_fds,
            start_new_session=bool(pass_fds),
        )
    finally:
        if payload is not None:
            payload.close()
    try:
        while True:
            interrupt()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                stdout, stderr = process.communicate(timeout=min(0.05, remaining))
            except subprocess.TimeoutExpired:
                continue
            else:
                interrupt()
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    except BaseException:
        if pass_fds:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
        with suppress(OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait(timeout=2)
        raise
    finally:
        for pipe in (process.stdin, process.stdout):
            if pipe is not None:
                pipe.close()


class EventStreams:
    def __init__(self, workload, services, network, session_label, session, marker_name):
        self.workload = workload
        self.peers = set(services.values())
        self.network = network
        self.session_label = session_label
        self.session = session
        self.marker_name = marker_name
        self.marker_id = None
        self.ready_peers = set()
        self.condition = threading.Condition()
        self.fault = None
        self.terminal = None
        self.closing = False
        self.expected_start = False
        self.expected_connect = False
        self.processes = []

    def check(self):
        with self.condition:
            event = self.fault or self.terminal
            if event is not None:
                raise event

    def audit_fault(self):
        with self.condition:
            return self.fault

    def _record(self, event):
        with self.condition:
            if self.closing:
                return
            if event.reason in TERMINAL_EVENTS:
                if self.terminal is None:
                    self.terminal = event
            elif self.fault is None:
                self.fault = event
            self.condition.notify_all()

    def wait(self, seconds):
        with self.condition:
            event = self.condition.wait_for(lambda: self.fault or self.terminal, timeout=seconds)
            if event is not None:
                raise event

    def allow_start(self):
        with self.condition:
            self.check()
            self.expected_start = self.expected_connect = True

    def await_start(self, seconds):
        with self.condition:
            self.condition.wait_for(
                lambda: self.fault or self.terminal or not self.expected_start and not self.expected_connect,
                timeout=seconds,
            )
            self.check()
            if self.expected_start or self.expected_connect:
                raise WatchEvent("event_stream_lost", "docker", "initial start or connect acknowledgement missing")

    def await_armed(self, marker_id, seconds):
        with self.condition:
            self.condition.wait_for(
                lambda: self.fault or self.terminal or self.marker_id is not None and self.ready_peers == self.peers,
                timeout=seconds,
            )
            self.check()
            if self.marker_id != marker_id:
                raise WatchEvent("event_stream_lost", "docker", "arming marker missing or mismatched")
            if self.ready_peers != self.peers:
                raise WatchEvent("event_stream_lost", "nftables", "arming acknowledgement missing")

    def start_reader(self, command, source, peer_id=None):
        process = subprocess.Popen(
            command, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        reader = threading.Thread(target=self._read, args=(process, source, peer_id), daemon=True)
        self.processes.append((process, reader))
        reader.start()

    def _read(self, process, source, peer_id):
        try:
            while True:
                line = process.stdout.readline(MAX_LINE + 1)
                if not line:
                    self._record(WatchEvent("event_stream_lost", source, "EOF", peer_id))
                    return
                if len(line) > MAX_LINE or not line.endswith(b"\n"):
                    raise ValueError("invalid event framing")
                document = json.loads(line)
                if source == "docker":
                    self._docker(document)
                else:
                    self._nft(document, peer_id)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self._record(WatchEvent("event_stream_lost", source, "invalid event or read failure", peer_id))

    def _nft(self, document, peer_id):
        with self.condition:
            if peer_id not in self.peers:
                raise ValueError("unexpected nftables service")
            if document == {"kind": "ready"}:
                if peer_id in self.ready_peers:
                    raise ValueError("duplicate nftables acknowledgement")
                self.ready_peers.add(peer_id)
                self.condition.notify_all()
                return
            if (
                not isinstance(document, dict) or set(document) != {"kind", "operation"}
                or document["kind"] != "mutation" or type(document["operation"]) is not int
                or not 0 <= document["operation"] <= 255 or peer_id not in self.ready_peers
            ):
                raise ValueError("invalid nftables event")
        self._record(WatchEvent("rules_changed", "nftables", document["operation"], peer_id))

    def _docker(self, document):
        kind, action, actor = document["Type"], document["Action"], document["Actor"]
        identifier = actor["ID"]
        attributes = actor.get("Attributes", {})
        if not (
            kind in {"container", "network"} and isinstance(action, str)
            and isinstance(identifier, str) and identifier and isinstance(attributes, dict)
        ):
            raise ValueError("invalid Docker event")
        if kind == "container" and action == "create" and attributes.get("name") == self.marker_name:
            if attributes.get(self.session_label) != self.session or not re.fullmatch(r"[0-9a-f]{64}", identifier):
                raise ValueError("untrusted Docker arming marker")
            with self.condition:
                if self.marker_id is not None and self.marker_id != identifier:
                    raise ValueError("ambiguous Docker arming marker")
                self.marker_id = identifier
                self.condition.notify_all()
            return
        if kind == "container" and identifier in self.peers:
            if action in {"start", "restart"}:
                self._record(WatchEvent("service_restarted", "docker", action, identifier))
            elif action in {"die", "stop", "kill", "destroy", "pause", "unpause", "oom", "update", "rename"}:
                self._record(WatchEvent("service_unavailable", "docker", action, identifier))
        elif kind == "container" and identifier == self.workload:
            if action == "start":
                with self.condition:
                    allowed = self.expected_start
                    self.expected_start = False
                    self.condition.notify_all()
                if not allowed:
                    self._record(WatchEvent("workload_restarted", "docker", action, identifier))
            elif action in {"die", "stop", "destroy"}:
                self._record(WatchEvent("workload_exited", "docker", action, identifier))
            elif action in {"restart", "pause", "unpause", "oom", "update", "rename"}:
                self._record(WatchEvent("workload_changed", "docker", action, identifier))
        elif kind == "network" and action in {"connect", "disconnect", "destroy", "remove", "update"}:
            endpoint = attributes.get("container")
            if identifier != self.network:
                if action in {"connect", "disconnect"} and (endpoint == self.workload or endpoint in self.peers):
                    self._record(WatchEvent("network_changed", "docker", action, endpoint))
                return
            if action == "connect" and endpoint == self.workload:
                with self.condition:
                    allowed = self.expected_connect
                    self.expected_connect = False
                    self.condition.notify_all()
                if allowed:
                    return
            if action == "disconnect" and endpoint == self.workload:
                self._record(WatchEvent("workload_disconnected", "docker", action, endpoint))
                return
            self._record(WatchEvent("network_changed", "docker", action, identifier))

    def close(self):
        with self.condition:
            self.closing = True
        for process, _ in self.processes:
            with suppress(ProcessLookupError):
                process.kill()
        for process, reader in self.processes:
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2)
            reader.join(timeout=2)
            if not reader.is_alive():
                process.stdout.close()
        self.processes.clear()
