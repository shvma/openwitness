import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from oci_recovery import RecoverySession, RecoveryStore, SESSION_LABEL, guarded_cli, recover, settle


SESSION = "a" * 32
ENDPOINT = "unix:///fixture.sock"


class FixtureEngine:
    def __init__(self):
        self.identity = b"fixture-engine-id"
        self.workload = "1" * 64
        self.helper = "2" * 64
        self.service = "3" * 64
        self.network = "4" * 64
        self.control = "5" * 64
        self.containers = {
            self.workload: (f"ow-oci-{SESSION}", SESSION),
            self.helper: (f"ow-monitor-{SESSION}-{'b' * 10}", SESSION),
            self.service: (f"ow-svc-{SESSION}-alpha", SESSION),
            self.control: ("unrelated", "c" * 32),
        }
        self.networks = {self.network: (f"ow-net-{SESSION}", SESSION)}
        self.removed = []
        self.inventory = []
        self.report_removal_without_effect = False
        self.fail_remove = None

    def __call__(self, kind, action, *options, capture):
        self.assert_capture(capture)
        if kind == "info":
            return self.identity
        objects = self.containers if kind == "container" else self.networks
        if action == "ls":
            if "--format" in options:
                options = list(options)
                self.assert_inventory(kind, options)
                self.inventory.append(kind)
                return "\n".join(json.dumps(session) for _, session in objects.values()).encode()
            field, value = options[-1].split("=", 1)
            if field == "label":
                ids = [key for key, (_, session) in objects.items() if value == f"{SESSION_LABEL}={session}"]
            else:
                ids = [value] if value in objects else []
            return "\n".join(ids).encode()
        identifier = options[-1]
        if action == "inspect":
            name, session = objects[identifier]
            labels = {SESSION_LABEL: session}
            entry = {"Id": identifier, "Name": name, "Labels": labels, "Config": {"Labels": labels}}
            if kind == "container":
                entry["Name"] = "/" + name
            return json.dumps([entry]).encode()
        if action == "rm":
            if identifier == self.fail_remove:
                raise OSError("fixture: removal unavailable")
            self.removed.append(identifier)
            if not (identifier == self.workload and self.report_removal_without_effect):
                del objects[identifier]
            return b""
        raise AssertionError((kind, action, options))

    @staticmethod
    def assert_capture(capture):
        if not capture:
            raise AssertionError("recovery must capture Docker responses")

    @staticmethod
    def assert_inventory(kind, options):
        prefix = ["--all"] if kind == "container" else []
        if options != [*prefix, "--filter", f"label={SESSION_LABEL}", "--format",
                       '{{json (.Label "' + SESSION_LABEL + '")}}']:
            raise AssertionError((kind, options))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.engine = FixtureEngine()
        self.options = SimpleNamespace(recovery_dir=self.directory, follow=False)

    def test_exact_cleanup_without_create_ack_then_idempotent(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            session = RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
            self.assertIsNone(session.record["workload_id"])
            settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "closed")
        self.assertEqual(self.engine.removed, [
            self.engine.workload, self.engine.helper, self.engine.service, self.engine.network,
        ])
        self.assertIn(self.engine.control, self.engine.containers)
        with RecoveryStore(self.directory) as store, store.lock("b" * 32, create=True) as fd:
            session = RecoverySession(store, "b" * 32, fd, ENDPOINT, self.engine)
            settle(store, session.record, ENDPOINT, self.engine)
        factories = []

        def engine_for(fd):
            factories.append(fd)
            return self.engine

        self.assertEqual(recover(self.options, ENDPOINT, engine_for, (ValueError, OSError), lambda _: None), 0)
        self.assertEqual(factories, [None])
        self.assertEqual(self.engine.inventory, ["container", "network"])
        self.assertIn(self.engine.control, self.engine.containers)

    def test_closed_session_late_resources_are_removed_with_ownership_recheck(self):
        containers, networks = self.engine.containers.copy(), self.engine.networks.copy()
        self.engine.containers = {self.engine.control: containers[self.engine.control]}
        self.engine.networks = {}
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            session = RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
            settle(store, session.record, ENDPOINT, self.engine)
        self.engine.containers, self.engine.networks = containers, networks
        statuses = []

        def engine_for(fd):
            def execute(kind, action, *options, capture):
                if action == "rm":
                    self.assertIsNotNone(fd)
                    with RecoveryStore(self.directory) as store, store.lock(SESSION) as other:
                        self.assertIsNone(other)
                return self.engine(kind, action, *options, capture=capture)
            return execute

        self.assertEqual(recover(self.options, ENDPOINT, engine_for, (ValueError, OSError), statuses.append), 0)
        self.assertEqual(self.engine.removed, [
            self.engine.workload, self.engine.helper, self.engine.service, self.engine.network,
        ])
        self.assertIn(self.engine.control, self.engine.containers)
        self.assertEqual(self.engine.inventory, ["container", "network"])
        self.assertEqual(statuses[0]["reason"], "closed session reconciled again")
        with RecoveryStore(self.directory) as store:
            self.assertEqual(store.read(SESSION)["state"], "closed")

    def test_closed_candidate_on_another_engine_cannot_trigger_cleanup(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            session = RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
            store.write(dict(session.record, state="closed"))
        self.engine.identity = b"a-different-engine"
        statuses = []
        self.assertEqual(recover(self.options, ENDPOINT, lambda _: self.engine,
                                 (ValueError, OSError), statuses.append), 2)
        self.assertEqual(statuses[0]["status"], "pending")
        self.assertIn("different Docker", statuses[0]["reason"])
        self.assertEqual(self.engine.removed, [])
        with RecoveryStore(self.directory) as store:
            self.assertEqual(store.read(SESSION)["state"], "closed")

    def test_closed_session_finds_a_late_network_without_containers(self):
        networks = self.engine.networks.copy()
        self.engine.networks = {}
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            session = RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
            settle(store, session.record, ENDPOINT, self.engine)
        self.engine.networks = networks
        self.engine.removed.clear()

        self.assertEqual(recover(self.options, ENDPOINT, lambda _: self.engine,
                                 (ValueError, OSError), lambda _: None), 0)
        self.assertEqual(self.engine.removed, [self.engine.network])
        self.assertIn(self.engine.control, self.engine.containers)

    def test_daemon_change_preserves_pending_intent(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            RecoverySession(store, SESSION, fd, ENDPOINT, self.engine).workload(self.engine.workload)
            self.engine.identity = b"a-different-engine"
            with self.assertRaisesRegex(ValueError, "different Docker"):
                settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "pending")
        self.assertEqual(self.engine.removed, [])

    def test_recorded_id_identifies_a_renamed_workload(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            RecoverySession(store, SESSION, fd, ENDPOINT, self.engine).workload(self.engine.workload)
            self.engine.containers[self.engine.workload] = ("renamed-workload", SESSION)
            settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "closed")
        self.assertEqual(self.engine.removed[0], self.engine.workload)

    def test_unconfirmed_workload_removal_keeps_enforcement_resources(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            RecoverySession(store, SESSION, fd, ENDPOINT, self.engine).workload(self.engine.workload)
            self.engine.report_removal_without_effect = True
            with self.assertRaisesRegex(ValueError, "removal is unconfirmed"):
                settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "pending")
        self.assertEqual(self.engine.removed, [self.engine.workload])

    def test_partial_cleanup_remains_retryable_after_workload_stop(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            RecoverySession(store, SESSION, fd, ENDPOINT, self.engine).workload(self.engine.workload)
            self.engine.fail_remove = self.engine.helper
            with self.assertRaises(OSError):
                settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "pending")
            self.assertEqual(self.engine.removed, [self.engine.workload])
            self.engine.fail_remove = None
            settle(store, store.read(SESSION), ENDPOINT, self.engine)
            self.assertEqual(store.read(SESSION)["state"], "closed")
        self.assertEqual(self.engine.removed, [
            self.engine.workload, self.engine.helper, self.engine.service, self.engine.network,
        ])

    def test_open_lock_and_inflight_command_are_exclusive_and_bounded(self):
        statuses = []
        with RecoveryStore(self.directory) as store:
            with store.lock(SESSION, create=True) as fd:
                RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
                command = guarded_cli([sys.executable, "-c", "import time; time.sleep(20)"], 1.0)
                child = subprocess.Popen(command, pass_fds=(fd,))
            try:
                self.assertEqual(recover(self.options, ENDPOINT, lambda _: self.fail("busy contacted Docker"),
                                         (ValueError, OSError), statuses.append), 0)
                self.assertEqual(statuses[0]["status"], "busy")
                self.assertEqual(child.wait(timeout=4), 124)
                with store.lock(SESSION) as fd:
                    self.assertIsNotNone(fd)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_refuses_symlinked_journal(self):
        with RecoveryStore(self.directory) as store, store.lock(SESSION, create=True) as fd:
            RecoverySession(store, SESSION, fd, ENDPOINT, self.engine)
            path = self.directory / f"{SESSION}.json"
            path.rename(self.directory / "detached.json")
            path.symlink_to(self.directory / "detached.json")
            with self.assertRaises(OSError):
                store.read(SESSION)

    def test_refuses_filesystem_without_independent_exclusive_locks(self):
        with patch("oci_recovery.fcntl.flock", return_value=None), RecoveryStore(self.directory) as store:
            with self.assertRaisesRegex(ValueError, "did not enforce an exclusive lock"):
                with store.lock(SESSION, create=True):
                    self.fail("unreliable lock allowed recovery operations")


if __name__ == "__main__":
    unittest.main()
