import contextlib
import http.client
import io
import json
import unittest
from unittest.mock import Mock, call, patch

import read_issue


RESOURCE = "Example/Tracker#12"
ISSUE_ID = 6879012345
REPOSITORY_ID = 1296269
OWNER_ID = 51
REPOSITORY = {"id": REPOSITORY_ID, "full_name": "example/tracker", "owner": {"id": OWNER_ID}}
PINNED_RESOURCE = f"{RESOURCE}@{ISSUE_ID}:{REPOSITORY_ID}:{OWNER_ID}"
DOCUMENT = {
    "repository_url": "https://api.github.com/repos/example/tracker",
    "number": 12,
    "state": "closed",
    "labels": [{"name": "reviewed", "description": "private"}, "bug"],
    "body": "excluded body",
}


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.connection = Mock()
        self.response = self.connection.getresponse.return_value
        self.response.status = 200
        self.headers = {}
        self.response.getheader.side_effect = lambda name, default=None: self.headers.get(name, default)
        self.response.read.return_value = json.dumps(DOCUMENT).encode()
        self.connect = Mock(return_value=self.connection)

    def observe(self, resource=RESOURCE, token=None):
        return read_issue.observe(resource, token, self.connect)

    def test_minimal_state_from_one_pinned_get(self):
        result = self.observe(token="github_pat_test")
        self.assertEqual(result, {"exists": True, "state": "closed", "labels": ["bug", "reviewed"]})
        self.connect.assert_called_once_with("api.github.com", timeout=read_issue.TIMEOUT_SECONDS)
        self.connection.request.assert_called_once_with(
            "GET", "/repos/Example/Tracker/issues/12", headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer github_pat_test",
                "User-Agent": "OpenWitness-GitHub-Issue-Observer",
                "X-GitHub-Api-Version": "2026-03-10",
            }
        )
        self.connection.close.assert_called_once()

    def test_anonymous_reads_do_not_send_credentials(self):
        self.observe()
        self.assertNotIn("Authorization", self.connection.request.call_args.kwargs["headers"])

    def test_pinned_issue_id_uses_one_request_and_preserves_observation_shape(self):
        self.response.read.return_value = json.dumps(DOCUMENT | {"id": ISSUE_ID}).encode()
        result = self.observe(f"{RESOURCE}@{ISSUE_ID}")
        self.assertEqual(result, {"exists": True, "state": "closed", "labels": ["bug", "reviewed"]})
        self.connection.request.assert_called_once()
        self.assertEqual(self.connection.request.call_args.args, ("GET", "/repos/Example/Tracker/issues/12"))

    def test_requires_pinned_owner_repository_and_issue_on_the_same_connection(self):
        self.response.read.side_effect = [
            json.dumps(REPOSITORY).encode(),
            json.dumps(DOCUMENT | {"id": ISSUE_ID}).encode(),
        ]
        result = self.observe(PINNED_RESOURCE, token="github_pat_test")
        self.assertEqual(result, {"exists": True, "state": "closed", "labels": ["bug", "reviewed"]})
        headers = self.connection.request.call_args.kwargs["headers"]
        self.connection.request.assert_has_calls([
            call("GET", "/repos/Example/Tracker", headers=headers),
            call("GET", "/repos/Example/Tracker/issues/12", headers=headers),
        ])
        self.assertEqual(self.connection.request.call_count, 2)
        self.connect.assert_called_once()

    def test_scope_mismatch_prevents_reading_issue_state(self):
        for change in (
            {"id": REPOSITORY_ID + 1}, {"id": str(REPOSITORY_ID)},
            {"owner": {"id": OWNER_ID + 1}}, {"owner": {"id": str(OWNER_ID)}},
            {"owner": None}, {"full_name": "other/tracker"},
        ):
            with self.subTest(change=change):
                self.connection.request.reset_mock()
                self.response.read.return_value = json.dumps(REPOSITORY | change).encode()
                with self.assertRaisesRegex(read_issue.ObservationError, "differs from the pinned identity"):
                    self.observe(PINNED_RESOURCE)
                self.connection.request.assert_called_once()
                self.assertEqual(self.connection.request.call_args.args[1], "/repos/Example/Tracker")

    def test_incomplete_scope_pins_are_rejected_before_connection(self):
        for resource in (f"{RESOURCE}@{ISSUE_ID}:{REPOSITORY_ID}", f"{PINNED_RESOURCE}:2"):
            with self.subTest(resource=resource), self.assertRaises(read_issue.ObservationError):
                self.observe(resource)
        self.connect.assert_not_called()

    def test_requires_an_exact_integer_id_for_a_pinned_issue(self):
        with self.assertRaisesRegex(read_issue.ObservationError, "pinned issue ID"):
            self.observe(f"{RESOURCE}@{ISSUE_ID}")
        for expected, actual in ((ISSUE_ID, ISSUE_ID + 1), (ISSUE_ID, str(ISSUE_ID)), (1, True), (1, 1.0), (1, None)):
            with self.subTest(expected=expected, actual=actual):
                self.response.read.return_value = json.dumps(DOCUMENT | {"id": actual}).encode()
                with self.assertRaisesRegex(read_issue.ObservationError, "pinned issue ID"):
                    self.observe(f"{RESOURCE}@{expected}")

    def test_pinning_id_preserves_repository_and_number_checks(self):
        for change in ({"number": 13}, {"repository_url": "https://api.github.com/repos/other/tracker"}):
            with self.subTest(change=change), self.assertRaisesRegex(read_issue.ObservationError, "another resource"):
                self.response.read.return_value = json.dumps(DOCUMENT | {"id": ISSUE_ID} | change).encode()
                self.observe(f"{RESOURCE}@{ISSUE_ID}")

    def test_rejects_unconfigured_resource_shapes_and_malformed_credentials(self):
        for resource in ["https://example.com/a/b#12", "Example/..#12", "Example/x.git#12",
                         "Example/tracker#001", "Example/tracker#0", "Example/a%2Fb#12",
                         f"{RESOURCE}@", f"{RESOURCE}@0", f"{RESOURCE}@01", f"{RESOURCE}@-2",
                         f"{RESOURCE}@{'7' * 20}", f"{RESOURCE}@12@34"]:
            with self.subTest(resource=resource), self.assertRaises(read_issue.ObservationError):
                self.observe(resource)
        for token in ["", "test\r\nAuth: other", "a b"]:
            with self.subTest(token=token), self.assertRaisesRegex(read_issue.ObservationError, "GITHUB_TOKEN format"):
                self.observe(token=token)
        self.connect.assert_not_called()

    def test_redirects_and_inaccessible_resources_do_not_produce_state(self):
        for status in (201, 204, 301, 302, 304, 307, 308, 401, 403, 404, 410, 429, 500, 503):
            with self.subTest(status=status):
                self.connection.reset_mock()
                self.response.status = status
                with self.assertRaisesRegex(read_issue.ObservationError, f"HTTP {status}"):
                    self.observe()
                self.connection.request.assert_called_once()
                self.response.read.assert_not_called()
                self.response.close.assert_called_once()
                self.connection.close.assert_called_once()

    def test_rejects_other_resources_bad_shapes_and_duplicate_keys(self):
        for changes in (
            {"number": 13}, {"repository_url": "https://api.github.com/repos/other/tracker"},
            {"pull_request": {}}, {"pull_request": None}, {"state": {}}, {"labels": [{"name": None}]},
            {"labels": ["same", {"name": "same"}]}, {"labels": ["\ud800"]},
        ):
            with self.subTest(changes=changes), self.assertRaises(read_issue.ObservationError):
                self.response.read.return_value = json.dumps(DOCUMENT | changes).encode()
                self.observe()
        for body in (b"\xff", b"{\"state\":1,\"state\":2}", b"{\"state\":NaN}",
                     b"{\"labels\":[{\"name\":\"first\",\"name\":\"second\"}]}"):
            with self.subTest(body=body), self.assertRaisesRegex(read_issue.ObservationError, "response JSON"):
                self.response.read.return_value = body
                self.observe()

    def test_limits_response_and_suppresses_transport_errors(self):
        self.response.read.return_value = b" " * (read_issue.MAX_RESPONSE_BYTES + 1)
        with self.assertRaisesRegex(read_issue.ObservationError, "size limit"):
            self.observe()
        self.response.read.assert_called_once_with(read_issue.MAX_RESPONSE_BYTES + 1)
        self.connection.getresponse.side_effect = http.client.BadStatusLine("sensitive upstream data")
        with self.assertRaisesRegex(read_issue.ObservationError, "^GitHub issue request failed$"):
            self.observe()

    def test_declared_size_matches_the_response_and_rejects_overflow_before_read(self):
        body = self.response.read.return_value
        self.headers["Content-Length"] = str(len(body))
        self.assertEqual(self.observe()["state"], "closed")
        self.headers["Content-Length"] = str(len(body) + 1)
        with self.assertRaisesRegex(read_issue.ObservationError, "incomplete GitHub issue response"):
            self.observe()
        self.response.read.reset_mock()
        self.headers["Content-Length"] = str(read_issue.MAX_RESPONSE_BYTES + 1)
        with self.assertRaisesRegex(read_issue.ObservationError, "size limit"):
            self.observe()
        self.response.read.assert_not_called()

    def test_ambiguous_framing_and_encoding_are_unavailable(self):
        for headers in (
            {"Content-Length": "1, 2"}, {"Content-Length": "-1"},
            {"Content-Length": "100", "Transfer-Encoding": "chunked"},
            {"Transfer-Encoding": "gzip"}, {"Content-Encoding": "gzip"},
        ):
            with self.subTest(headers=headers), self.assertRaises(read_issue.ObservationError):
                self.headers = headers
                self.observe()
        self.response.read.assert_not_called()
        self.headers = {"Transfer-Encoding": "chunked", "Content-Encoding": "identity"}
        self.assertEqual(self.observe()["state"], "closed")

    def test_truncated_http_response_can_contain_valid_json_but_is_unavailable(self):
        body = json.dumps(DOCUMENT).encode()
        wire = (
            b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body) + 3).encode()
            + b"\r\n\r\n" + body
        )
        stream = Mock()
        stream.makefile.return_value = io.BytesIO(wire)
        actual_response = http.client.HTTPResponse(stream)
        actual_response.begin()
        self.connection.getresponse.return_value = actual_response
        with self.assertRaisesRegex(read_issue.ObservationError, "incomplete GitHub issue response"):
            self.observe()
        self.assertTrue(actual_response.isclosed())
        self.connection.close.assert_called_once()

    def test_transport_open_read_and_close_failures_do_not_expose_credentials(self):
        for stage, operation in (
            ("open", self.connect), ("get", self.connection.request),
            ("read", self.response.read), ("close", self.connection.close),
        ):
            error = TimeoutError("sensitive error detail github_pat_test")
            with self.subTest(stage=stage), patch.object(operation, "side_effect", error):
                with self.assertRaisesRegex(read_issue.ObservationError, "^GitHub issue request failed$"):
                    self.observe(token="github_pat_test")

    def test_unicode_label_order_is_stable_and_only_issue_state_is_returned(self):
        labels = ["состояние", "révisé", "🔎", "bug"]
        self.response.read.return_value = json.dumps(DOCUMENT | {"labels": labels}).encode()
        first = self.observe()
        self.response.read.return_value = json.dumps(DOCUMENT | {"labels": list(reversed(labels))}).encode()
        self.assertEqual(self.observe(), first)
        self.assertEqual(first, {"exists": True, "state": "closed", "labels": sorted(labels)})

    def test_cli_prints_state_or_error_exclusively(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(read_issue.http.client, "HTTPSConnection", self.connect))
            stack.enter_context(patch.dict(read_issue.os.environ, {"GITHUB_TOKEN": "from_env"}, clear=True))
            stack.enter_context(patch.object(read_issue.sys, "argv", ["read_issue.py", "--resource", RESOURCE]))
            output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            errors = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(read_issue.main(), 0)
            self.assertEqual(json.loads(output.getvalue()), {"exists": True, "state": "closed", "labels": ["bug", "reviewed"]})
            self.assertEqual(errors.getvalue(), "")
            self.assertEqual(self.connection.request.call_args.kwargs["headers"]["Authorization"], "Bearer from_env")

            self.connection.getresponse.side_effect = http.client.BadStatusLine("from_env and upstream details")
            output.truncate(0)
            output.seek(0)
            self.assertEqual(read_issue.main(), 1)
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(errors.getvalue(), "github-issue observer: GitHub issue request failed\n")
