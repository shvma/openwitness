import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, call

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from oci_services import PilotServices


class StatefulCleanupTests(unittest.TestCase):
    def test_service_failure_does_not_skip_remaining_owned_resources(self):
        controller = Mock()
        controller.remove.side_effect = [OSError("first service removal failed"), None]
        services = PilotServices.__new__(PilotServices)
        services.controller = controller
        services.session = "session"
        services.id = "bridge-id"
        services.images = {"alpha": {}, "beta": {}}
        services.ids = {"alpha": "alpha-id", "beta": "beta-id"}

        with self.assertRaisesRegex(ValueError, "failed to clean 1 stateful Docker resources") as failure:
            services.cleanup()

        self.assertIsInstance(failure.exception.__cause__, OSError)
        self.assertIn("first service removal failed", str(failure.exception.__cause__))
        self.assertEqual(
            controller.remove.call_args_list,
            [
                call("alpha-id", "ow-svc-session-alpha", "session"),
                call("beta-id", "ow-svc-session-beta", "session"),
            ],
        )
        controller.engine.assert_called_once_with("network", "rm", "bridge-id", capture=True)


if __name__ == "__main__":
    unittest.main()
