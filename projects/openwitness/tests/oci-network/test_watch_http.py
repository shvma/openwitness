import os
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

import oci_launch_http


class LaunchTokenTests(unittest.TestCase):
    def test_reads_an_operator_token_through_a_regular_file_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "operator.token"
            path.write_bytes(b"x" * 32 + b"\n")
            path.chmod(0o600)
            link = root / "token"
            link.symlink_to(path.name)
            with patch.object(oci_launch_http.os, "open", wraps=os.open) as open_token:
                self.assertEqual(oci_launch_http.read_token(link), b"Bearer " + b"x" * 32)
                open_token.assert_called_once_with(link, os.O_RDONLY | os.O_NONBLOCK)

    def test_rejects_nonprivate_or_nonregular_tokens(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "operator.token"
            path.write_bytes(b"x" * 32)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "private regular file"):
                oci_launch_http.read_token(path)
            with self.assertRaisesRegex(ValueError, "regular file"):
                oci_launch_http.read_token(root)


class WatchedHttpTests(unittest.TestCase):
    def run_server(self, launch, replies, server):
        token = "synthetic-token-" * 3
        requests = iter([None, f"Bearer {token}"])

        def bind(address, handler_type):
            self.assertEqual(address, ("127.0.0.1", 0))
            server.server_address = ("127.0.0.1", 12345)
            server.__enter__.return_value = server

            def handle_request():
                authorization = next(requests, None)
                if len(replies) >= 2:
                    self.fail("one-shot server waited for a request after terminal response")
                handler = handler_type.__new__(handler_type)
                handler.server = server
                handler.path = "/v1/launch"
                handler.headers = Message()
                if authorization is not None:
                    handler.headers["Authorization"] = authorization
                handler.reply = lambda status, body: replies.append((status, body))
                handler.do_POST()

            server.handle_request.side_effect = handle_request
            return server

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            token_file = root / "launch.token"
            token_file.write_text(token, encoding="utf-8")
            token_file.chmod(0o600)
            options = SimpleNamespace(token_file=token_file, output=root / "output", port=0, watch=True)
            with patch.object(oci_launch_http, "LaunchServer", side_effect=bind):
                return oci_launch_http.serve(options, launch, Mock())

    def test_terminal_launch_responses_end_watch_and_unauthenticated_request_does_not_consume_attempt(self):
        for code, http_status, decision_status in ((3, 403, "deny"), (4, 409, "review"), (2, 503, None)):
            with self.subTest(code=code):
                decision = None if decision_status is None else {"status": decision_status}
                launch = Mock(return_value=(code, decision, None))
                replies = []
                server = MagicMock()

                self.assertEqual(self.run_server(launch, replies, server), code)
                launch.assert_called_once()
                self.assertEqual([status for status, _ in replies], [401, http_status])
                self.assertEqual(replies[1][1]["exit_code"], code)
                self.assertEqual(replies[1][1]["decision"], decision)

    def test_approved_watch_announces_once_and_returns_supervision_exit_code(self):
        replies = []
        server = MagicMock()
        decision = {"status": "allow"}
        runtime = {"container_id": "a" * 64}

        def launch(_output, on_started):
            on_started(decision, runtime)
            server.server_close.assert_called_once()
            self.assertEqual(replies[-1][0], 200)
            return 5, decision, runtime

        self.assertEqual(self.run_server(launch, replies, server), 5)
        self.assertEqual([status for status, _ in replies], [401, 200])
        self.assertEqual(replies[1][1]["runtime"], runtime)


if __name__ == "__main__":
    unittest.main()
