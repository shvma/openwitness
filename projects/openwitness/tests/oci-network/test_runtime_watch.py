import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from oci_events import WatchEvent
from oci_watch import RuntimeWatch, WatchViolation

spec = importlib.util.spec_from_file_location("openwitness_oci_pilot", SCRIPTS / "oci-pilot.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)

TARGET = "a" * 64
STARTED_AT = "2026-11-30T08:00:00Z"


class RuntimeWatchTests(unittest.TestCase):
    def setUp(self):
        self.reports = []
        self.actions = Mock()
        self.watch = RuntimeWatch(TARGET, STARTED_AT, 0, 250, self.reports.append)

    def assert_stopped(self, reason):
        self.assertEqual(self.actions.mock_calls, [call.stop(), call.cleanup()])
        self.assertEqual(self.reports[-1]["status"], "stopped")
        self.assertEqual(self.reports[-1]["reason"], reason)
        self.assertEqual(self.reports[-1]["container_id"], TARGET)
        self.assertIs(self.reports[-1]["workload_removed"], True)

    def test_rule_change_stops_before_cleanup(self):
        check = Mock(side_effect=WatchViolation("rules_changed", "fixture firewall changed"))
        self.assertEqual(self.watch.run(check, self.actions.stop, self.actions.cleanup), 5)
        check.assert_called_once_with(250)
        self.assert_stopped("rules_changed")

    def test_unconfirmed_stop_leaves_protection_in_place(self):
        self.actions.stop.side_effect = OSError("fixture Docker daemon unavailable")
        check = Mock(side_effect=WatchViolation("service_restarted", "fixture peer restarted"))
        self.assertEqual(self.watch.run(check, self.actions.stop, self.actions.cleanup), 2)
        self.assertEqual(self.actions.mock_calls, [call.stop()])
        self.assertEqual(self.reports[-1]["status"], "stop_failed")
        self.assertEqual(self.reports[-1]["reason"], "service_restarted")
        self.assertIs(self.reports[-1]["workload_removed"], False)

    def test_report_write_failure_does_not_prevent_stop(self):
        def publish(report):
            if report["status"] == "watching":
                raise OSError("fixture cannot write the report")
            self.reports.append(report)

        self.watch.publish = publish
        check = Mock()
        self.assertEqual(self.watch.run(check, self.actions.stop, self.actions.cleanup), 5)
        check.assert_not_called()
        self.assert_stopped("audit_failed")

    def test_timeout_triggers_containment(self):
        check = Mock(side_effect=TimeoutError("fixture expired its audit budget"))
        self.assertEqual(self.watch.run(check, self.actions.stop, self.actions.cleanup), 5)
        self.assert_stopped("audit_timeout")

    def test_normal_exit_after_healthy_audit(self):
        check = Mock(side_effect=[True, False])
        self.assertEqual(self.watch.run(check, self.actions.stop, self.actions.cleanup), 0)
        self.assert_stopped("workload_exited")
        self.assertEqual(self.reports[-1]["checks"], 1)

    def test_event_exit_needs_a_verified_clean_exit(self):
        wait = Mock(side_effect=[None, WatchEvent("workload_exited", "docker", "die", TARGET)])
        confirm = Mock(return_value=False)
        self.assertEqual(self.watch.run(
            Mock(), self.actions.stop, self.actions.cleanup, wait=wait, resolve_exit=confirm,
        ), 5)
        confirm.assert_called_once_with()
        self.assert_stopped("workload_exit_unconfirmed")
        self.assertEqual(self.reports[-1]["event_actor"], TARGET)

    def test_disconnect_followed_by_confirmed_exit_succeeds(self):
        wait = Mock(side_effect=[None, WatchEvent("workload_disconnected", "docker", "disconnect", TARGET)])
        self.assertEqual(self.watch.run(
            Mock(), self.actions.stop, self.actions.cleanup, wait=wait, resolve_exit=Mock(return_value=True),
        ), 0)
        self.assert_stopped("workload_exited")

    def test_docker_exit_event_with_abnormal_status_fails(self):
        wait = Mock(side_effect=[None, WatchEvent("workload_exited", "docker", "die", TARGET)])
        confirm = Mock(side_effect=WatchViolation("workload_failed", "fixture workload exited abnormally"))
        self.assertEqual(self.watch.run(
            Mock(), self.actions.stop, self.actions.cleanup, wait=wait, resolve_exit=confirm,
        ), 5)
        self.assert_stopped("workload_failed")
        self.assertEqual(self.reports[-1]["event_operation"], "die")


class ControllerWatchTests(unittest.TestCase):
    def setUp(self):
        self.controller = pilot.Controller.__new__(pilot.Controller)
        self.controller.audit_deadline = None
        self.controller.options = SimpleNamespace(watch_admission=False)

    def configure_recovery(self):
        controller = self.controller
        controller.docker = Path("/fixture/docker")
        controller.docker_config = Path("/fixture/config")
        controller.endpoint = "unix:///fixture.sock"
        controller.recovery = SimpleNamespace(
            fd=42, record={"engine_id": "original-engine", "endpoint": controller.endpoint},
        )
        return controller

    def test_recovery_mutations_preflight_engine_and_carry_the_lock(self):
        controller = self.configure_recovery()
        original = SimpleNamespace(stdout=b"original-engine", returncode=0)
        switched = SimpleNamespace(stdout=b"different-engine", returncode=0)
        started = SimpleNamespace(stdout=TARGET.encode(), returncode=0)
        with patch.object(pilot, "run_command", side_effect=[original, started, switched]) as run:
            self.assertEqual(controller.engine("container", "start", TARGET, capture=True), started.stdout)
            with self.assertRaises(pilot.EngineMismatch):
                controller.engine("container", "rm", TARGET, capture=True)

        calls = run.call_args_list
        self.assertEqual([entry.args[0][5:7] for entry in calls], [
            ["info", "--format"], ["container", "start"], ["info", "--format"],
        ])
        self.assertEqual([entry.kwargs["pass_fds"] for entry in calls], [(), (42,), ()])

    def test_failed_stop_does_not_confirm_absence_on_a_different_engine(self):
        controller = self.configure_recovery()
        original = SimpleNamespace(stdout=b"original-engine", returncode=0)
        switched = SimpleNamespace(stdout=b"different-engine", returncode=0)
        with patch.object(pilot, "run_command", side_effect=[
            original, OSError("fixture: the original daemon disconnected"), switched,
        ]) as run:
            with self.assertRaises(pilot.EngineMismatch):
                controller.stop_watched(TARGET)
        self.assertEqual([entry.args[0][5:7] for entry in run.call_args_list], [
            ["info", "--format"], ["container", "rm"], ["info", "--format"],
        ])

    def test_final_admission_uses_armed_snapshot_and_can_block_start(self):
        self.controller.options = SimpleNamespace(
            watch=True, contract="contract", subject="tool", attestation="statement",
            policy="policy", requirements="requirements",
        )
        steps = Mock()
        self.controller.engine = steps.engine
        self.controller.oci = steps.oci
        self.controller.arm_events = steps.arm_events
        self.controller.checked_inspect = steps.checked_inspect
        self.controller.events = steps.events
        self.controller.oci.side_effect = [0, 3]
        self.controller.checked_inspect.return_value = ["armed"], {"status": "created"}
        decision = Path("/unused/decision.json")
        self.assertEqual(self.controller.deploy(TARGET, ["before"], decision.parent), (3, None, decision))
        arguments = [
            "--contract", "contract", "--subject", "tool", "--attestation", "statement",
            "--policy", "policy", "--requirements", "requirements", "--output", decision,
        ]
        self.assertEqual(steps.mock_calls, [
            call.oci("admit", "before", *arguments, codes=(0, 3, 4)),
            call.arm_events(TARGET),
            call.checked_inspect(TARGET, decision.parent, "events-armed"),
            call.oci("admit", "armed", *arguments, codes=(0, 3, 4)),
        ])

    def exit_inspect(self, **overrides):
        return json.dumps([{
            "Id": TARGET,
            "State": {
                "Status": "exited", "Running": False, "Restarting": False, "StartedAt": STARTED_AT,
                "ExitCode": 0, "OOMKilled": False, "Dead": False, "Paused": False, "Error": "", "Pid": 0,
                **overrides,
            },
        }]).encode()

    def test_snapshot_and_event_confirmation_agree_on_exit_status(self):
        for overrides in ({}, {"ExitCode": 42}, {"OOMKilled": True}, {"Error": "fixture exit failed"}):
            with self.subTest(overrides=overrides):
                self.controller.engine = Mock(return_value=self.exit_inspect(**overrides))
                if overrides:
                    with self.assertRaisesRegex(WatchViolation, "did not exit cleanly"):
                        self.controller.audit_cycle(TARGET, STARTED_AT, Path("/unused"), 250)
                    with self.assertRaisesRegex(WatchViolation, "did not exit cleanly"):
                        self.controller.confirm_workload_exit(TARGET, STARTED_AT)
                else:
                    self.assertFalse(self.controller.audit_cycle(TARGET, STARTED_AT, Path("/unused"), 250))
                    self.assertTrue(self.controller.confirm_workload_exit(TARGET, STARTED_AT))

    def configure_measurement(self):
        controller = self.controller
        controller.options = SimpleNamespace(observer_env=[])
        controller.socket, controller.docker = Path("/docker.sock"), Path("/docker")
        controller.harness, controller.output = Path("/harness"), Path("/unused")
        controller.network = None
        controller.harness_args = Mock(return_value=["--docker-attach-running"])
        return controller

    def test_measurement_collects_baseline_before_start_with_private_observer_input(self):
        controller = self.configure_measurement()
        steps = Mock()
        controller.engine = steps.engine
        controller.checked_inspect = steps.inspect
        controller.engine.side_effect = [b"", b"0\n"]
        expected = {"status": "exited", "started_at": STARTED_AT}
        controller.checked_inspect.side_effect = [
            (None, {"status": "created"}),
            (None, {"status": "running", "started_at": STARTED_AT}),
            ("terminal-runtime", expected),
        ]
        scratch = Path("/unused/private")
        with (
            patch.object(pilot, "run_command", steps.harness),
            patch.object(pilot.time, "monotonic", side_effect=[100, 100, 105, 110, 125, 126]),
        ):
            self.assertEqual(controller.measure(TARGET, scratch), ("terminal-runtime", expected))

        self.assertEqual([entry[0] for entry in steps.mock_calls], [
            "harness", "inspect", "engine", "inspect", "harness", "engine", "inspect",
        ])
        self.assertEqual(controller.engine.call_args_list, [
            call("container", "start", TARGET, capture=True, timeout=120),
            call("container", "wait", TARGET, capture=True, timeout=100),
        ])
        self.assertEqual(controller.checked_inspect.call_args_list, [
            call(TARGET, scratch, "measure-pre-start"),
            call(TARGET, scratch, "measure-running"),
            call(TARGET, scratch, "after"),
        ])
        baseline, measurement = steps.harness.call_args_list
        shared = ["--docker-attach-running", "--observer-env-stdin", "--docker-container-id", TARGET]
        self.assertEqual(baseline.args[0], [
            controller.harness, "pre-start", *shared,
            "--output", scratch / "pre-start.json", "--", controller.docker,
        ])
        self.assertEqual(measurement.args[0], [
            controller.harness, "run", *shared, "--pre-start-evidence", scratch / "pre-start.json",
            "--output", controller.output / "observations.json",
            "--capture", controller.output / "capture.json", "--", controller.docker,
        ])
        self.assertEqual(baseline.kwargs["timeout"], 125)
        self.assertEqual(measurement.kwargs["timeout"], 115)
        self.assertEqual(baseline.kwargs["input_data"], measurement.kwargs["input_data"])
        self.assertNotIn("env", baseline.kwargs)
        self.assertEqual(json.loads(baseline.kwargs["input_data"]), {
            "OW_OCI_CONTAINER_ID": TARGET, "OW_OCI_DOCKER": "/docker", "OW_OCI_SOCKET": "/docker.sock",
        })

    def test_measurement_does_not_start_when_baseline_command_fails(self):
        controller = self.configure_measurement()
        controller.engine = Mock()
        controller.checked_inspect = Mock()
        with patch.object(pilot, "run_command", side_effect=ValueError("fixture baseline command failed")):
            with self.assertRaisesRegex(ValueError, "baseline command failed"):
                controller.measure(TARGET, Path("/unused/private"))
        controller.engine.assert_not_called()
        controller.checked_inspect.assert_not_called()

    def test_measurement_requires_created_state_after_the_baseline(self):
        controller = self.configure_measurement()
        controller.engine = Mock()
        controller.checked_inspect = Mock(return_value=(None, {"status": "running"}))
        with patch.object(pilot, "run_command"):
            with self.assertRaisesRegex(ValueError, "started before the baseline"):
                controller.measure(TARGET, Path("/unused/private"))
        controller.engine.assert_not_called()

    def test_measurement_does_not_start_after_its_baseline_exhausts_the_budget(self):
        controller = self.configure_measurement()
        controller.engine = Mock()
        controller.checked_inspect = Mock(return_value=(None, {"status": "created"}))
        with (
            patch.object(pilot, "run_command"),
            patch.object(pilot.time, "monotonic", side_effect=[100, 100, 225]),
            self.assertRaisesRegex(ValueError, "measurement deadline expired"),
        ):
            controller.measure(TARGET, Path("/unused/private"))
        controller.engine.assert_not_called()

    def test_measurement_rejects_a_different_terminal_start(self):
        controller = self.configure_measurement()
        controller.engine = Mock(side_effect=[b"", b"0\n"])
        controller.checked_inspect = Mock(side_effect=[
            (None, {"status": "created"}),
            (None, {"status": "running", "started_at": STARTED_AT}),
            ("terminal-runtime", {"status": "exited", "started_at": "2026-11-30T08:00:01Z"}),
        ])

        with patch.object(pilot, "run_command"), self.assertRaisesRegex(ValueError, "different container invocation"):
            controller.measure(TARGET, Path("/unused"))

    def test_event_confirmation_requires_the_same_workload_invocation(self):
        self.controller.engine = Mock(return_value=self.exit_inspect(StartedAt="2026-11-30T08:00:01Z"))
        self.assertFalse(self.controller.confirm_workload_exit(TARGET, STARTED_AT))

    def test_cycle_timeout_clears_deadline_before_containment(self):
        self.controller.engine = Mock(return_value=json.dumps([{
            "Id": TARGET,
            "State": {"Status": "running", "Running": True, "Restarting": False, "StartedAt": STARTED_AT},
        }]).encode())

        def expired_inspection(*args, **kwargs):
            self.assertLessEqual(self.controller.command_timeout(), 0.25)
            raise TimeoutError("fixture inspection expired")

        self.controller.checked_inspect = Mock(side_effect=expired_inspection)
        with self.assertRaises(TimeoutError):
            self.controller.audit_cycle(TARGET, STARTED_AT, Path("/unused"), 250)
        self.assertIsNone(self.controller.audit_deadline)
        self.assertEqual(self.controller.command_timeout(), pilot.DOCKER_TIMEOUT)

    def test_interrupted_prestart_snapshot_defers_helper_cleanup_without_a_deadline(self):
        self.controller.interrupt_events = True
        self.controller.pending_firewall_helpers = []
        self.controller.remove = Mock()
        helper = (None, "ow-test-snapshot", "fixture-session")

        self.controller.remove_firewall_helper(*helper, failed=True)

        self.assertEqual(self.controller.pending_firewall_helpers, [helper])
        self.controller.remove.assert_not_called()

    def test_retry_only_removes_the_exact_container(self):
        self.controller.engine = Mock(side_effect=[OSError("temporary daemon failure"), TARGET.encode(), b""])
        with patch.object(pilot.time, "sleep"):
            self.controller.stop_watched(TARGET)
        self.assertEqual(self.controller.engine.call_args_list, [
            call("container", "rm", "--force", "--volumes", TARGET, capture=True, timeout=5),
            call(
                "container", "ls", "--all", "--no-trunc", "--quiet",
                "--filter", f"id={TARGET}", capture=True, timeout=5,
            ),
            call("container", "rm", "--force", "--volumes", TARGET, capture=True, timeout=5),
        ])


if __name__ == "__main__":
    unittest.main()
