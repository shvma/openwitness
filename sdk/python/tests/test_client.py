from base64 import b64decode, b64encode
from contextlib import ExitStack, contextmanager
from dataclasses import FrozenInstanceError
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
from threading import Event, Thread
import time
import unittest
from unittest.mock import Mock, patch

from openwitness_sdk import (
    AdmissionUnavailable,
    CatalogMismatch,
    CheckpointReceipt,
    Client,
    DecisionStatus,
    ProtocolError,
    Subject,
)

SUBJECT = Subject("example/draft", "a" * 64)
REVISION = "c" * 64
HEADERS = {"Content-Type": "application/json", "X-OpenWitness-Catalog-Sha256": REVISION, "Cache-Control": "no-store"}
ENVELOPE = {"payloadType": "application/json", "payload": "", "signatures": []}


def single(status="allow"):
    return {
        "schema": "openwitness.admission-decision/v1",
        "status": status,
        "subject": {"name": SUBJECT.name, "sha256": SUBJECT.sha256},
        "contract_sha256": "f" * 64,
        "issuer": "example/test",
        "reasons": [] if status == "allow" else [{"code": "drift", "check_id": "draft.private"}],
        "checks": [{"id": "draft.private", "status": "consistent"}],
    }


def checkpoint_fixture():
    scope = {"run_id": "run-01", "artifact_sha256": SUBJECT.sha256}
    head = {"head_sha256": "d" * 64, "policy_sha256": "e" * 64, "entry_count": 1}
    signed_body = {"schema": "openwitness.provenance-checkpoint/v1", "issuer": "anchor", **scope, **head}
    envelope = json.dumps({
        "payloadType": "application/vnd.openwitness.provenance-checkpoint.v1+json",
        "payload": b64encode(json.dumps(signed_body).encode()).decode(),
        "signatures": [{"keyid": "anchor", "sig": "test-envelope"}],
    }) + "\r\n"
    pins = {"checkpoint_sha256": sha256(envelope.encode()).hexdigest(), **scope}
    return envelope, pins, {"schema": "openwitness.provenance-receiver-receipt/v1", **pins, **head}


@contextmanager
def gate(respond, tls=None):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, request, self.headers))
            respond(self)

        def do_GET(self):
            requests.append((self.path, None, self.headers))
            respond(self)

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        if tls is not None:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        runner = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        runner.start()
        try:
            scheme = "https" if tls is not None else "http"
            yield f"{scheme}://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            runner.join()


def payload(code, body=b"", headers=HEADERS):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    def send(handler):
        handler.send_response(code)
        for key, value in headers.items():
            handler.send_header(key, value)
        if "Content-Length" not in headers:
            handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        if raw:
            handler.wfile.write(raw)

    return send


class ClientTest(unittest.TestCase):
    def test_single_statuses_and_bound_request(self):
        for status, code in (("allow", 200), ("deny", 403), ("review", 409)):
            with self.subTest(status=status), gate(payload(code, single(status))) as (origin, requests):
                client = Client(origin, expected_catalog_sha256=REVISION, bearer_token="proxy-token")
                evidence = None if status == "review" else ENVELOPE
                result = client.admit(SUBJECT, evidence)
                self.assertEqual(result.status, DecisionStatus(status))
                self.assertEqual(result.allowed, status == "allow")
                self.assertEqual(bool(result), status == "allow")
                self.assertEqual(result.subject, SUBJECT)
                self.assertEqual(result.catalog_sha256, REVISION)
                self.assertEqual(result.checks[0].id, "draft.private")
                path, request, headers = requests[0]
                self.assertEqual(path, "/v1/admit")
                self.assertEqual(request["attestation"], evidence)
                self.assertEqual(request["expected_catalog_sha256"], REVISION)
                self.assertEqual(request["subject"]["sha256"], SUBJECT.sha256)
                self.assertEqual(headers["Authorization"], "Bearer proxy-token")

    def test_liveness_and_revision(self):
        with gate(payload(204)) as (origin, requests):
            client = Client(origin, expected_catalog_sha256=REVISION)
            self.assertIsNone(client.health())
            self.assertEqual(client.readiness(), REVISION)
            self.assertEqual([entry[0] for entry in requests], ["/healthz", "/readyz"])

    def test_submit_checkpoint_preserves_exact_text_and_validates_receipt(self):
        checkpoint, pins, reply = checkpoint_fixture()
        journal = '{"issuer":"équipe"}\r\n'
        headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        with gate(payload(200, reply, headers)) as (origin, requests):
            client = Client(origin, expected_catalog_sha256=REVISION, bearer_token="test-fixture-token")
            receipt = client.submit_checkpoint(journal, checkpoint, **pins)
            self.assertIsInstance(receipt, CheckpointReceipt)
            self.assertEqual(receipt, CheckpointReceipt(
                **{name: value for name, value in reply.items() if name != "schema"},
            ))
            with self.assertRaises(FrozenInstanceError):
                receipt.entry_count = 2
            path, request, request_headers = requests[0]
            self.assertEqual(path, "/v1/checkpoints")
            self.assertEqual(request, {
                "checkpoint": checkpoint, "journal": journal, "checkpoint_sha256": pins["checkpoint_sha256"],
            })
            self.assertEqual(request_headers["Authorization"], "Bearer test-fixture-token")

    def test_checkpoint_rejects_bad_pin_scope_and_size_before_post(self):
        checkpoint, pins, _ = checkpoint_fixture()
        with gate(payload(400)) as (origin, requests):
            client = Client(origin)
            for changes, reason in (
                ({"checkpoint_sha256": "f" * 64}, "independently supplied SHA-256"),
                ({"run_id": "run-02"}, "different run or artifact"),
                ({"artifact_sha256": "b" * 64}, "different run or artifact"),
            ):
                with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, reason):
                    client.submit_checkpoint("journal\n", checkpoint, **{**pins, **changes})
            with self.assertRaisesRegex(ValueError, "independently supplied SHA-256"):
                client.submit_checkpoint("journal\n", checkpoint.replace("\r\n", "\n"), **pins)
            with patch("openwitness_sdk.client._MAX_JOURNAL_BYTES", 2):
                with self.assertRaisesRegex(ValueError, "journal exceeds its byte limit"):
                    client.submit_checkpoint("é\n", checkpoint, **pins)
            with patch("openwitness_sdk.client._MAX_CHECKPOINT_REQUEST_BYTES", 100):
                with self.assertRaisesRegex(ValueError, "checkpoint submission exceeds"):
                    client.submit_checkpoint("journal\n", checkpoint, **pins)
            self.assertEqual(requests, [])

    def test_checkpoint_rejects_noncanonical_base64_and_non_utf8_payload(self):
        checkpoint, pins, _ = checkpoint_fixture()
        envelope = json.loads(checkpoint)
        utf16 = b64decode(envelope["payload"]).decode("utf-8").encode("utf-16")
        with gate(payload(400)) as (origin, requests):
            client = Client(origin)
            for encoded in (envelope["payload"] + "=", b64encode(utf16).decode("ascii")):
                with self.subTest(encoded=encoded):
                    malformed = json.dumps({**envelope, "payload": encoded})
                    exact_pin = sha256(malformed.encode("utf-8")).hexdigest()
                    with self.assertRaisesRegex(ValueError, "valid provenance checkpoint payload"):
                        client.submit_checkpoint("journal\n", malformed, **{**pins, "checkpoint_sha256": exact_pin})
            self.assertEqual(requests, [])

    def test_checkpoint_rejects_wrong_or_ambiguous_receipts(self):
        checkpoint, pins, reply = checkpoint_fixture()
        headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        for changes in (
            {"run_id": "run-02"}, {"artifact_sha256": "b" * 64}, {"checkpoint_sha256": "c" * 64},
            {"head_sha256": "2" * 64}, {"policy_sha256": "3" * 64}, {"entry_count": True},
            {"schema": "other-schema"}, {"unrecognized": "fixture value"},
        ):
            with self.subTest(changes=changes), gate(payload(200, {**reply, **changes}, headers)) as (origin, _):
                with self.assertRaisesRegex(ProtocolError, "does not match"):
                    Client(origin).submit_checkpoint("journal\n", checkpoint, **pins)
        duplicate = json.dumps(reply).replace('"entry_count": 1', '"entry_count": 1, "entry_count": 1').encode()
        with gate(payload(200, duplicate, headers)) as (origin, _):
            with self.assertRaisesRegex(ProtocolError, "valid UTF-8 JSON"):
                Client(origin).submit_checkpoint("journal\n", checkpoint, **pins)
        for changes in (
            {"Content-Type": "text/plain"}, {"Cache-Control": "private"}, {"Content-Length": "1048577"},
        ):
            with self.subTest(headers=changes), gate(payload(200, reply, {**headers, **changes})) as (origin, _):
                with self.assertRaises(ProtocolError):
                    Client(origin).submit_checkpoint("journal\n", checkpoint, **pins)

        def duplicate_media(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("content-type", "application/json")
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            handler.wfile.write(json.dumps(reply).encode())

        with gate(duplicate_media) as (origin, _), self.assertRaisesRegex(ProtocolError, "single application/json"):
            Client(origin).submit_checkpoint("journal\n", checkpoint, **pins)

    def test_checkpoint_does_not_redirect_or_expose_error_bodies(self):
        checkpoint, pins, _ = checkpoint_fixture()
        credential = "test-fixture-token"
        with gate(payload(200)) as (destination, redirected):
            for status, headers in ((307, {"Location": destination}), (409, {})):
                with gate(payload(status, {"error": credential}, headers)) as (origin, requests):
                    with self.assertRaises(AdmissionUnavailable) as raised:
                        Client(origin, bearer_token=credential).submit_checkpoint("journal\n", checkpoint, **pins)
                    self.assertEqual(raised.exception.http_status, status)
                    self.assertNotIn(credential, str(raised.exception))
                    self.assertEqual(len(requests), 1)
            self.assertEqual(redirected, [])

    def test_pin_mismatch_on_precondition_and_on_decision(self):
        for status in (200, 412):
            with self.subTest(status=status), gate(payload(status, single())) as (origin, _):
                with self.assertRaises(CatalogMismatch) as raised:
                    Client(origin, expected_catalog_sha256="d" * 64).admit(SUBJECT)
                self.assertEqual(raised.exception.actual_sha256, REVISION)
                self.assertEqual(raised.exception.expected_sha256, "d" * 64)

    def test_wrong_subject_digest_status_or_schema_cannot_allow(self):
        for changes in (
            {"subject": {"name": SUBJECT.name, "sha256": "b" * 64}},
            {"subject": {"name": "example/other", "sha256": SUBJECT.sha256}},
            {"status": "deny"},
            {"schema": "some-unrecognized-schema"},
            {"checks": [{"id": "draft.private", "status": "drift"}]},
            {"reasons": [{"code": "invalid_evidence"}]},
        ):
            with self.subTest(changes=changes), gate(payload(200, {**single(), **changes})) as (origin, _):
                with self.assertRaises(ProtocolError):
                    Client(origin).admit(SUBJECT)

    def test_allow_requires_an_attestation_in_the_request(self):
        with gate(payload(200, single())) as (origin, _):
            with self.assertRaisesRegex(ProtocolError, "without submitted evidence"):
                Client(origin).admit(SUBJECT)

    def test_duplicate_malformed_or_non_json_body_cannot_allow(self):
        for body in (b'{"status":"deny","status":"allow"}', b'\xff', b'{"x": NaN}', []):
            with self.subTest(body=body), gate(payload(200, body)) as (origin, _):
                with self.assertRaises(ProtocolError):
                    Client(origin).admit(SUBJECT)
        with gate(payload(200, single(), {**HEADERS, "Content-Type": "text/plain"})) as (origin, _):
            with self.assertRaises(ProtocolError):
                Client(origin).admit(SUBJECT)

    def test_missing_duplicate_or_cacheable_catalog_headers(self):
        for duplicate, cache_control in ((None, "no-store"), (REVISION, "no-store"), (REVISION, "public")):
            def send(handler):
                handler.send_response(204)
                handler.send_header("Cache-Control", cache_control)
                if duplicate is not None:
                    handler.send_header("X-OpenWitness-Catalog-Sha256", duplicate)
                    if cache_control == "no-store":
                        handler.send_header("x-openwitness-catalog-sha256", duplicate)
                handler.end_headers()

            with gate(send) as (origin, _), self.assertRaises(ProtocolError):
                Client(origin).readiness()

    def test_transport_error_and_no_redirect_or_ambient_proxy(self):
        with gate(payload(200)) as (redirected, requests):
            with gate(payload(302, headers={"Location": redirected})) as (origin, _):
                for status, endpoint in ((302, origin), (200, redirected)):
                    with patch.dict("os.environ", {"HTTP_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}):
                        with self.assertRaises(AdmissionUnavailable) as raised:
                            Client(endpoint).health()
                        self.assertEqual(raised.exception.http_status, status)
            self.assertEqual(len(requests), 1)
        with self.assertRaises(AdmissionUnavailable):
            Client(redirected).health()

    def test_broken_connection_does_not_replay_admission(self):
        def disconnect(handler):
            handler.connection.shutdown(socket.SHUT_RDWR)

        with gate(disconnect) as (origin, requests):
            with self.assertRaises(AdmissionUnavailable):
                Client(origin).admit(SUBJECT, ENVELOPE)
            self.assertEqual(len(requests), 1)

    def test_rejects_unsafe_origin_digest_and_token(self):
        for origin in (
            "http://localhost:1234", "http://192.0.2.1", "http://127.0.0.1/prefix", "http://user@127.0.0.1",
            "http://127.0.0.1?", "http://127.0.0.1#", "https://example.org\n",
        ):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                Client(origin)
        for parameters in ({"expected_catalog_sha256": "C" * 64}, {"bearer_token": "token\r\n"}, {"timeout": float("inf")}):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                Client("http://127.0.0.1", **parameters)
        for digest in ("sha256:" + "a" * 64, "A" * 64, "a" * 63):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                Subject(SUBJECT.name, digest)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required to generate a local test certificate")
    def test_https_verifies_ca_and_hostname(self):
        with tempfile.TemporaryDirectory(prefix="openwitness-sdk-tls-") as output:
            key = Path(output) / "private.key"
            cert = Path(output) / "cert.pem"
            config = Path(output) / "test.cnf"
            config.write_text(
                "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                "[dn]\nCN=SDK test CA\n[ext]\nsubjectAltName=IP:127.0.0.1\n"
                "basicConstraints=critical,CA:TRUE\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["openssl", "req", "-config", str(config), "-new", "-x509", "-nodes", "-days", "1",
                 "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert)],
                check=True, capture_output=True, timeout=10,
            )
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            with gate(payload(204), tls=tls) as (origin, _):
                Client(origin, ca_file=str(cert)).health()
                with self.assertRaises(AdmissionUnavailable):
                    Client(origin).health()
                with self.assertRaises(AdmissionUnavailable):
                    Client(origin.replace("127.0.0.1", "localhost"), ca_file=str(cert)).health()

    def test_decision_body_bounded_before_parsing(self):
        for length in ("1048577", "1048576"):
            with gate(payload(200, single(), {**HEADERS, "Content-Length": length})) as (origin, _):
                with self.assertRaises(ProtocolError):
                    Client(origin).admit(SUBJECT)

    def test_dripped_header_cannot_extend_timeout(self):
        def slow_headers(handler):
            try:
                for fragment in (b"HTTP/1.1 200 OK\r\n", b"X-One: 1\r\n", b"X-Two: 2\r\n", b"\r\n"):
                    time.sleep(0.15)
                    handler.wfile.write(fragment)
            except OSError:
                pass

        with gate(slow_headers) as (origin, _):
            started = time.monotonic()
            with self.assertRaises(AdmissionUnavailable):
                Client(origin, timeout=0.25).admit(SUBJECT)
            self.assertLess(time.monotonic() - started, 0.50)

    def test_address_fallback_uses_one_deadline_and_closes_failed_attempt(self):
        addresses = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
            for port in (1234, 5678)
        ]
        first = Mock(spec=socket.socket)
        first.connect.side_effect = ConnectionRefusedError
        client = Client("http://127.0.0.1", timeout=1.0)
        with ExitStack() as patches:
            patches.enter_context(patch("openwitness_sdk.client.socket.getaddrinfo", return_value=addresses))
            factory = patches.enter_context(patch("openwitness_sdk.client.socket.socket", return_value=first))
            patches.enter_context(patch("openwitness_sdk.client.time.monotonic", side_effect=[0.0, 0.1, 1.1]))
            with self.assertRaises(AdmissionUnavailable):
                client.health()
        factory.assert_called_once()
        first.settimeout.assert_called_once_with(0.9)
        first.close.assert_called_once()

    def test_https_dns_is_part_of_the_request_deadline(self):
        started = Event()
        finish = Event()
        finished = Event()

        def resolver(*args, **kwargs):
            started.set()
            finish.wait(2)
            finished.set()
            return []

        with patch("openwitness_sdk.client.socket.getaddrinfo", side_effect=resolver):
            try:
                client = Client("https://admission.example.test", timeout=0.15)
                begin = time.monotonic()
                with self.assertRaises(AdmissionUnavailable):
                    client.health()
                self.assertTrue(started.is_set())
                self.assertLess(time.monotonic() - begin, 1)
            finally:
                finish.set()
                self.assertTrue(finished.wait(1))

    def test_suite_requires_consistent_case_and_coverage_status(self):
        body = {
            "schema": "openwitness.suite-decision/v1",
            "status": "review",
            "subject": single()["subject"],
            "suite_sha256": "a" * 64,
            "scenarios": {"acl": single(), "label": single("review")},
            "coverage": {"required": 2, "supplied": 1, "allowed": 1, "denied": 0, "review": 1, "missing": 1},
        }
        with gate(payload(409, body)) as (origin, requests):
            result = Client(origin).admit_suite(SUBJECT, {"acl": ENVELOPE})
            self.assertEqual(result.status, DecisionStatus.REVIEW)
            self.assertFalse(result)
            self.assertEqual(result.coverage.missing, 1)
            self.assertTrue(result.scenarios["acl"].allowed)
            self.assertEqual(requests[0][1]["scenario_attestations"], {"acl": ENVELOPE})

        for code, changes in (
            (200, {"status": "allow"}),
            (409, {"coverage": {**body["coverage"], "allowed": True}}),
            (409, {"scenarios": {"acl": single(), "label": single()}}),
        ):
            with self.subTest(changes=changes), gate(payload(code, {**body, **changes})) as (origin, _):
                with self.assertRaises(ProtocolError):
                    Client(origin).admit_suite(SUBJECT, {"acl": ENVELOPE})
