"""Exercise the event audit without Docker, using only local synthetic events."""

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from oci_events import MAX_LINE, EventStreams, WatchEvent, run_interruptible
from oci_watch import RuntimeWatch


WORKLOAD = "a" * 64
SERVICE = "b" * 64
NETWORK = "c" * 64
OTHER = "d" * 64
MARKER = "e" * 64
SESSION = "f" * 32
LABEL = "org.openwitness.pilot-session"
MARKER_NAME = "ow_event_marker"


def docker_event(action, actor, *, kind="container", **attributes):
    return {
        "Type": kind, "Action": action, "Actor": {"ID": actor, "Attributes": attributes},
        "scope": "local", "timeNano": 1,
    }


class EventStreamsTests(unittest.TestCase):
    def setUp(self):
        self.stream = EventStreams(WORKLOAD, {"alpha": SERVICE}, NETWORK, LABEL, SESSION, MARKER_NAME)
        self.addCleanup(self.stream.close)

    def test_ignores_unrelated_actor_and_service_exec_activity(self):
        self.stream._docker(docker_event("die", OTHER, name=SERVICE, **{LABEL: SESSION}))
        self.stream._docker(docker_event("exec_start: nft list ruleset", SERVICE))
        self.stream._docker(docker_event("connect", OTHER, kind="network", container=OTHER))
        self.stream.check()

    def test_only_one_workload_start_is_authorized(self):
        self.stream.allow_start()
        self.stream._docker(docker_event("start", WORKLOAD))
        self.stream.check()
        self.stream._docker(docker_event("start", WORKLOAD))
        with self.assertRaises(WatchEvent) as caught:
            self.stream.check()
        self.assertEqual(caught.exception.evidence["event_actor"], WORKLOAD)
        self.assertEqual(caught.exception.evidence["event_operation"], "start")

    def test_startup_requires_both_owned_lifecycle_acknowledgements(self):
        self.stream.allow_start()
        self.stream._docker(docker_event("start", WORKLOAD))
        self.stream._docker(docker_event("connect", OTHER, kind="network", container=OTHER))
        with self.assertRaises(WatchEvent) as caught:
            self.stream.await_start(0)
        self.assertEqual(caught.exception.reason, "event_stream_lost")

        self.stream._docker(docker_event("connect", NETWORK, kind="network", container=WORKLOAD))
        self.stream.await_start(0)
        self.stream._docker(docker_event("connect", NETWORK, kind="network", container=WORKLOAD))
        with self.assertRaises(WatchEvent) as caught:
            self.stream.check()
        self.assertEqual(caught.exception.reason, "network_changed")
        self.assertEqual(caught.exception.evidence["event_actor"], NETWORK)

    def test_protected_endpoint_on_a_foreign_bridge_triggers_containment(self):
        for action, endpoint in (("connect", WORKLOAD), ("disconnect", SERVICE)):
            with self.subTest(action=action, endpoint=endpoint):
                stream = EventStreams(WORKLOAD, {"alpha": SERVICE}, NETWORK, LABEL, SESSION, MARKER_NAME)
                self.addCleanup(stream.close)
                stream.allow_start()
                stream._docker(docker_event(action, OTHER, kind="network", container=endpoint))
                with self.assertRaises(WatchEvent) as caught:
                    stream.check()
                self.assertEqual(caught.exception.reason, "network_changed")
                self.assertEqual(caught.exception.evidence["event_operation"], action)
                self.assertEqual(caught.exception.evidence["event_actor"], endpoint)

    def test_first_fault_is_preserved_when_the_rules_are_restored(self):
        self.stream._nft({"kind": "ready"}, SERVICE)
        self.stream._nft({"kind": "mutation", "operation": 8}, SERVICE)
        self.stream._nft({"kind": "mutation", "operation": 6}, SERVICE)
        self.stream._docker(docker_event("restart", SERVICE))
        with self.assertRaises(WatchEvent) as caught:
            self.stream.check()
        self.assertEqual(caught.exception.reason, "rules_changed")
        self.assertEqual(caught.exception.evidence["event_actor"], SERVICE)
        self.assertEqual(caught.exception.evidence["event_operation"], 8)

    def test_audit_fault_takes_precedence_over_a_preceding_workload_exit(self):
        self.stream._nft({"kind": "ready"}, SERVICE)
        reports = []
        watch = RuntimeWatch(WORKLOAD, "started-at", 0, 5000, reports.append)

        def finish_audit(_timeout):
            self.stream._docker(docker_event("die", WORKLOAD))
            self.stream.check()

        def confirm_exit():
            self.stream._nft({"kind": "mutation", "operation": 8}, SERVICE)
            return True

        self.assertEqual(watch.run(
            finish_audit, lambda: None, self.stream.close, wait=self.stream.wait,
            resolve_exit=confirm_exit, audit_fault=self.stream.audit_fault,
        ), 5)
        self.assertEqual(reports[-1]["status"], "stopped")
        self.assertEqual(reports[-1]["reason"], "rules_changed")
        self.assertEqual(reports[-1]["event_actor"], SERVICE)

    def test_teardown_keeps_both_the_audit_fault_and_the_cleanup_error(self):
        reports = []
        watch = RuntimeWatch(WORKLOAD, "started-at", 0, 5000, reports.append)

        def finish_audit(_timeout):
            self.stream._docker(docker_event("die", WORKLOAD))
            self.stream.check()

        def stop():
            self.stream._docker(docker_event("restart", SERVICE))

        def cleanup():
            self.stream.close()
            raise OSError("fixture cleanup failed")

        self.assertEqual(watch.run(
            finish_audit, stop, cleanup, wait=self.stream.wait,
            resolve_exit=lambda: True, audit_fault=self.stream.audit_fault,
        ), 2)
        self.assertEqual(reports[-1]["status"], "cleanup_failed")
        self.assertEqual(reports[-1]["reason"], "service_restarted")
        self.assertEqual(reports[-1]["cleanup_error"], "fixture cleanup failed")

    def test_readiness_requires_the_actual_owned_marker_and_every_peer(self):
        stream = EventStreams(WORKLOAD, {"alpha": SERVICE, "beta": OTHER}, NETWORK, LABEL, SESSION, MARKER_NAME)
        self.addCleanup(stream.close)
        stream._docker(docker_event("create", MARKER, name=MARKER_NAME, **{LABEL: SESSION}))
        stream._nft({"kind": "ready"}, SERVICE)
        with self.assertRaises(WatchEvent) as caught:
            stream.await_armed(MARKER, 0)
        self.assertEqual(caught.exception.evidence["event_source"], "nftables")

        stream._nft({"kind": "ready"}, OTHER)
        with self.assertRaises(WatchEvent) as caught:
            stream.await_armed(OTHER, 0)
        self.assertEqual(caught.exception.evidence["event_source"], "docker")
        stream.await_armed(MARKER, 0)

    def test_mutation_before_namespace_readiness_is_invalid(self):
        with self.assertRaises(ValueError):
            self.stream._nft({"kind": "mutation", "operation": 6}, SERVICE)

    def test_reader_eof_is_an_actionable_failure(self):
        self.stream.start_reader([sys.executable, "-c", "pass"], "docker")
        with self.assertRaises(WatchEvent) as caught:
            self.stream.wait(3)
        self.assertEqual(caught.exception.evidence["event_source"], "docker")

    def test_oversized_stream_record_fails_closed(self):
        self.stream.start_reader([sys.executable, "-c", f"print('x' * {MAX_LINE + 1})"], "nftables", SERVICE)
        with self.assertRaises(WatchEvent) as caught:
            self.stream.wait(3)
        self.assertEqual(caught.exception.reason, "event_stream_lost")
        self.assertEqual(caught.exception.evidence["event_actor"], SERVICE)

    def test_fault_before_announcement_stops_without_reporting_readiness(self):
        for actor, reason in ((SERVICE, "service_unavailable"), (WORKLOAD, "workload_exited")):
            with self.subTest(actor=actor):
                stream = EventStreams(WORKLOAD, {"alpha": SERVICE}, NETWORK, LABEL, SESSION, MARKER_NAME)
                self.addCleanup(stream.close)
                stream._docker(docker_event("die", actor))
                reports = []
                phases = []
                watch = RuntimeWatch(WORKLOAD, "started-at", 60000, 5000, reports.append)
                code = watch.run(
                    lambda _: self.fail("early event reached periodic audit"),
                    lambda: phases.append("stop"),
                    lambda: phases.append("cleanup"),
                    lambda: self.fail("early event announced a successful launch"),
                    wait=stream.wait,
                )
                self.assertEqual(code, 5)
                self.assertEqual(phases, ["stop", "cleanup"])
                [terminal] = reports
                self.assertEqual(terminal["status"], "stopped")
                self.assertEqual(terminal["reason"], reason)
                self.assertEqual(terminal["event_actor"], actor)

    def test_event_interrupts_an_in_progress_audit_command(self):
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / "audit-started"

            def trigger_when_running():
                deadline = time.monotonic() + 2
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                if ready.exists():
                    self.stream._docker(docker_event("restart", SERVICE))

            trigger = threading.Thread(target=trigger_when_running, daemon=True)
            trigger.start()
            start = time.monotonic()
            try:
                with self.assertRaises(WatchEvent) as caught:
                    run_interruptible(
                        [sys.executable, "-c",
                         "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); time.sleep(5)",
                         str(ready)],
                        10, self.stream.check, capture=True, env={}, input_data=None,
                    )
            finally:
                trigger.join(timeout=3)
            self.assertTrue(ready.exists())
            self.assertLess(time.monotonic() - start, 4)
            self.assertEqual(caught.exception.evidence["event_operation"], "restart")

    def test_slow_reader_receives_entire_audit_input(self):
        payload = b"fixture" * (128 * 1024)
        completed = run_interruptible(
            [sys.executable, "-c", "import sys, time; time.sleep(0.2); print(len(sys.stdin.buffer.read()))"],
            3, self.stream.check, capture=True, env={}, input_data=payload,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(int(completed.stdout), len(payload))


if __name__ == "__main__":
    unittest.main()
