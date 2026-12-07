"""A fail-closed client for OpenWitness admission and checkpoint reception."""

from base64 import b64decode, b64encode
from concurrent.futures import Future, TimeoutError as FutureTimeout
from dataclasses import asdict
from hashlib import sha256
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
from threading import BoundedSemaphore, Thread, Timer
import time
from types import MappingProxyType
from typing import AbstractSet, Any, Container, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .models import (
    Check,
    CheckpointReceipt,
    CheckStatus,
    Decision,
    DecisionStatus,
    Reason,
    Subject,
    SuiteCoverage,
    SuiteDecision,
    is_sha256,
)

_CATALOG = "X-OpenWitness-Catalog-Sha256"
_MAX_REQUEST_BYTES = 24 * 1024 * 1024
_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_CHECKPOINT_REQUEST_BYTES = 20 * 1024 * 1024
_MAX_JOURNAL_BYTES = 16 * 1024 * 1024
_MAX_CHECKPOINT_BYTES = 24 * 1024
_MAX_CHECKPOINT_ENTRIES = 4096
_CHECKPOINT_PAYLOAD = "application/vnd.openwitness.provenance-checkpoint.v1+json"
_CHECKPOINT = "openwitness.provenance-checkpoint/v1"
_RECEIPT = "openwitness.provenance-receiver-receipt/v1"
_SINGLE = "openwitness.admission-decision/v1"
_SUITE = "openwitness.suite-decision/v1"
_HTTP_DECISIONS = {200: DecisionStatus.ALLOW, 403: DecisionStatus.DENY, 409: DecisionStatus.REVIEW}
_DNS_CAPACITY = BoundedSemaphore(8)


class OpenWitnessError(Exception):
    """Admission did not produce a usable result."""


class AdmissionUnavailable(OpenWitnessError):
    """A connection failed or the service returned a non-decision HTTP status."""

    def __init__(self, message: str, http_status: Optional[int] = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class ProtocolError(OpenWitnessError):
    """A message failed protocol or subject validation."""


class CatalogMismatch(ProtocolError):
    """The server evaluated a different catalog from the relying party's pin."""

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__("admission catalog revision does not match the relying party's pin")
        self.expected_sha256 = expected
        self.actual_sha256 = actual


class Client:
    """Connect directly to a numeric loopback HTTP origin or a verified HTTPS origin."""

    def __init__(
        self,
        origin: str,
        *,
        expected_catalog_sha256: Optional[str] = None,
        timeout: float = 10.0,
        ca_file: Optional[str] = None,
        bearer_token: Optional[str] = None,
    ) -> None:
        if not isinstance(origin, str) or re.search(r"[\s\x00-\x1f\x7f?#]", origin):
            raise ValueError("origin must be an HTTP or HTTPS origin")
        parsed = urlsplit(origin)
        host = parsed.hostname
        if (
            parsed.scheme not in ("http", "https") or not host or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.port == 0
        ):
            raise ValueError("origin must contain only an HTTP or HTTPS scheme, host and optional port")
        if parsed.scheme == "http":
            try:
                is_loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_loopback = False
            if not is_loopback:
                raise ValueError("use a numeric loopback HTTP origin or HTTPS")
            if ca_file is not None:
                raise ValueError("ca_file requires an HTTPS origin")
        if expected_catalog_sha256 is not None and not is_sha256(expected_catalog_sha256):
            raise ValueError("catalog SHA-256 must be 64 lowercase hexadecimal characters")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (
            0 < timeout <= 300 and math.isfinite(timeout)
        ):
            raise ValueError("timeout must be between 0 and 300 seconds")
        if bearer_token is not None and (
            not isinstance(bearer_token, str) or re.fullmatch(r"[A-Za-z0-9._~+/=-]+", bearer_token) is None
        ):
            raise ValueError("bearer token is not valid for an Authorization header")
        self._host = host
        self._port = parsed.port
        self._expected = expected_catalog_sha256
        self._timeout = timeout
        self._tls = ssl.create_default_context(cafile=ca_file) if parsed.scheme == "https" else None
        self._token = bearer_token

    def health(self) -> None:
        """Return when the process is live, or raise an OpenWitnessError."""
        status, _, _ = self._exchange("GET", "/healthz", None, {204})
        if status != 204:
            raise _unavailable(status)

    def readiness(self) -> str:
        """Return the active catalog SHA-256, enforcing a pin when configured."""
        status, headers, _ = self._exchange("GET", "/readyz", None, {204})
        if status != 204:
            raise _unavailable(status)
        return self._catalog(headers)

    def submit_checkpoint(
        self,
        journal: str,
        checkpoint: str,
        *,
        checkpoint_sha256: str,
        run_id: str,
        artifact_sha256: str,
    ) -> CheckpointReceipt:
        """Submit exact evidence text with an independently obtained checkpoint pin."""
        if not is_sha256(checkpoint_sha256) or not is_sha256(artifact_sha256):
            raise ValueError("checkpoint and artifact pins must be canonical SHA-256 digests")
        if (
            not isinstance(run_id, str) or not run_id or len(run_id) > 512
            or run_id.strip() != run_id or re.search(r"[\x00-\x1f\x7f-\x9f]", run_id)
        ):
            raise ValueError("run ID must be a nonempty identifier of at most 512 UTF-8 bytes")
        _bounded_text(run_id, 512, "run ID")
        _bounded_text(journal, _MAX_JOURNAL_BYTES, "journal")
        checkpoint_bytes = _bounded_text(checkpoint, _MAX_CHECKPOINT_BYTES, "checkpoint")
        if sha256(checkpoint_bytes).hexdigest() != checkpoint_sha256:
            raise ValueError("checkpoint text does not match the independently supplied SHA-256")
        expected = _checkpoint_expectation(checkpoint, checkpoint_sha256, run_id, artifact_sha256)
        request = {"journal": journal, "checkpoint": checkpoint, "checkpoint_sha256": checkpoint_sha256}
        payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(payload) > _MAX_CHECKPOINT_REQUEST_BYTES:
            raise ValueError("checkpoint submission exceeds 20 MiB")

        status, headers, raw = self._exchange("POST", "/v1/checkpoints", payload, {200}, service="checkpoint")
        if status != 200:
            raise AdmissionUnavailable(f"checkpoint receiver returned HTTP {status}", status)
        media = headers.get_all("Content-Type", [])
        if len(media) != 1 or media[0].partition(";")[0].strip().lower() != "application/json":
            raise ProtocolError("checkpoint receipt must have a single application/json content type")
        cache_controls = headers.get_all("Cache-Control", [])
        if len(cache_controls) != 1 or "no-store" not in {
            directive.strip().lower() for directive in cache_controls[0].split(",")
        }:
            raise ProtocolError("checkpoint receipt must have a unique Cache-Control header with no-store")
        try:
            receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_bad_constant)
        except (ValueError, RecursionError):
            raise ProtocolError("checkpoint receipt is not a valid UTF-8 JSON document") from None
        if receipt != {"schema": _RECEIPT, **asdict(expected)} or type(receipt["entry_count"]) is not int:
            raise ProtocolError("checkpoint receipt does not match the submitted checkpoint")
        return expected

    def admit(
        self, subject: Subject, attestation: Optional[Mapping[str, Any]] = None
    ) -> Decision:
        """Evaluate a single DSSE attestation, or request review for missing evidence."""
        status, catalog, body = self._admit(subject, {"attestation": _envelope(attestation)})
        decision = _single(body, subject, catalog)
        _match_http_status(decision.status, status)
        if decision.allowed and attestation is None:
            raise ProtocolError("admission allowed a subject without submitted evidence")
        return decision

    def admit_suite(
        self, subject: Subject, attestations: Mapping[str, Mapping[str, Any]]
    ) -> SuiteDecision:
        """Evaluate separately bound DSSE attestations by scenario ID."""
        if not isinstance(attestations, Mapping) or any(
            not isinstance(key, str) or not key or not isinstance(value, Mapping)
            for key, value in attestations.items()
        ):
            raise ValueError("suite attestations must map scenario IDs to DSSE objects")
        evidence = {key: dict(value) for key, value in attestations.items()}
        status, catalog, body = self._admit(subject, {"scenario_attestations": evidence})
        decision = _suite(body, subject, catalog, evidence.keys())
        _match_http_status(decision.status, status)
        return decision

    def _admit(
        self, subject: Subject, request: Dict[str, Any]
    ) -> Tuple[int, str, Dict[str, Any]]:
        if not isinstance(subject, Subject):
            raise ValueError("subject must be a Subject with an exact artifact SHA-256")
        request["subject"] = asdict(subject)
        if self._expected is not None:
            request["expected_catalog_sha256"] = self._expected
        try:
            payload = json.dumps(request, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("admission request must be a JSON object") from None
        if len(payload) > _MAX_REQUEST_BYTES:
            raise ValueError("admission request exceeds 24 MiB")

        status, headers, raw = self._exchange("POST", "/v1/admit", payload, _HTTP_DECISIONS)
        if status == 412 and self._expected is not None:
            self._catalog(headers)
            raise ProtocolError("catalog precondition failed despite matching response revision")
        if status not in _HTTP_DECISIONS:
            raise _unavailable(status)
        catalog = self._catalog(headers)
        media = headers.get_all("Content-Type", [])
        if len(media) != 1 or media[0].partition(";")[0].strip().lower() != "application/json":
            raise ProtocolError("decision must have a single application/json content type")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_bad_constant)
        except (ValueError, RecursionError):
            raise ProtocolError("decision is not a valid UTF-8 JSON document") from None
        return status, catalog, _dictionary(value)

    def _catalog(self, headers: http.client.HTTPMessage) -> str:
        cache_controls = headers.get_all("Cache-Control", [])
        if not any(item.strip().lower() == "no-store" for value in cache_controls for item in value.split(",")):
            raise ProtocolError("catalog response must prohibit shared and private caching")
        values = headers.get_all(_CATALOG, [])
        if len(values) != 1 or not is_sha256(values[0]):
            raise ProtocolError("response lacks a unique valid catalog SHA-256")
        value = values[0]
        if self._expected is not None and value != self._expected:
            raise CatalogMismatch(self._expected, value)
        return value

    def _exchange(
        self, method: str, path: str, payload: Optional[bytes], read_statuses: Container[int],
        *, service: str = "admission",
    ) -> Tuple[int, http.client.HTTPMessage, bytes]:
        headers = {"Accept": "application/json", "Cache-Control": "no-cache, no-store", "Connection": "close"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if self._token is not None:
            headers["Authorization"] = "Bearer " + self._token
        deadline = time.monotonic() + self._timeout
        if self._tls is None:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        else:
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout, context=self._tls
            )
        connection.auto_open = False
        watchdog = None
        try:
            transport = _dial(self._host, connection.port, deadline)
            connection.sock = transport
            if self._tls is not None:
                transport.settimeout(_remaining(deadline))
                transport = self._tls.wrap_socket(transport, server_hostname=self._host)
                connection.sock = transport
            remaining = _remaining(deadline)
            transport.settimeout(remaining)
            # A socket timeout alone permits a peer to extend the total request by dripping headers.
            watchdog = Timer(remaining, _abort, (transport,))
            watchdog.daemon = True
            watchdog.start()
            connection.request(method, path, payload, headers)
            with connection.getresponse() as response:
                raw = (
                    _read_response(response, service)
                    if response.status in read_statuses and response.status != 204 else b""
                )
                _remaining(deadline)
                return response.status, response.headers, raw
        except (OSError, http.client.HTTPException):
            raise AdmissionUnavailable(f"{service} service connection failed or timed out") from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            connection.close()


def _remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("admission request deadline elapsed")
    return seconds


def _dial(host: str, port: int, deadline: float) -> socket.socket:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        addresses = _resolve(host, port, deadline)
    else:
        addresses = socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP, flags=socket.AI_NUMERICHOST,
        )
    failure = OSError("no address for the admission origin")
    for family, kind, protocol, _, address in addresses:
        timeout = _remaining(deadline)
        transport = None
        try:
            transport = socket.socket(family, kind, protocol)
            transport.settimeout(timeout)
            transport.connect(address)
        except OSError as error:
            if transport is not None:
                transport.close()
            failure = error
        else:
            return transport
    raise failure


def _resolve(host: str, port: int, deadline: float) -> List[tuple]:
    # A running system resolver call cannot be cancelled. Bound the total number
    # of outstanding calls as well as each SDK request's wait for a result.
    if not _DNS_CAPACITY.acquire(blocking=False):
        raise OSError("admission DNS resolver is busy")
    result: Future = Future()

    def resolve() -> None:
        try:
            result.set_result(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except Exception as error:
            result.set_exception(error)
        finally:
            _DNS_CAPACITY.release()

    try:
        Thread(target=resolve, name="openwitness-dns", daemon=True).start()
    except RuntimeError as error:
        _DNS_CAPACITY.release()
        raise OSError("could not start admission DNS resolver") from error
    try:
        return result.result(timeout=_remaining(deadline))
    except FutureTimeout as error:
        raise TimeoutError("admission DNS deadline elapsed") from error


def _abort(transport: socket.socket) -> None:
    try:
        transport.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _read_response(response: http.client.HTTPResponse, service: str) -> bytes:
    lengths = response.headers.get_all("Content-Length", [])
    encodings = response.headers.get_all("Transfer-Encoding", [])
    if encodings and (not response.chunked or len(encodings) != 1):
        raise ProtocolError(f"{service} response has unsupported transfer encoding")
    if len(lengths) > 1 or (
        lengths and (re.fullmatch(r"[0-9]{1,16}", lengths[0]) is None or response.chunked)
    ):
        raise ProtocolError(f"{service} response has ambiguous framing")
    length = int(lengths[0]) if lengths else None
    if length is not None and length > _MAX_RESPONSE_BYTES:
        raise ProtocolError(f"{service} response exceeds 1 MiB")
    raw = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ProtocolError(f"{service} response exceeds 1 MiB")
    if length is not None and len(raw) != length:
        raise ProtocolError(f"{service} response ended before its declared length")
    return raw


def _bounded_text(value: str, limit: int, name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be nonempty UTF-8 text")
    if len(value) > limit:
        raise ValueError(f"{name} exceeds its byte limit")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{name} must be valid UTF-8 text") from None
    if len(encoded) > limit:
        raise ValueError(f"{name} exceeds its byte limit")
    return encoded


def _checkpoint_expectation(
    checkpoint: str, checkpoint_sha256: str, run_id: str, artifact_sha256: str,
) -> CheckpointReceipt:
    # The caller pins the exact envelope. The receiver verifies its signature and journal.
    try:
        envelope = json.loads(checkpoint, object_pairs_hook=_object, parse_constant=_bad_constant)
        if not isinstance(envelope, dict) or envelope.get("payloadType") != _CHECKPOINT_PAYLOAD:
            raise ValueError
        payload_text = envelope["payload"]
        if not isinstance(payload_text, str):
            raise ValueError
        encoded = payload_text.encode("ascii")
        payload = b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        standard = b64encode(payload)
        url_safe = standard.translate(bytes.maketrans(b"+/", b"-_"))
        if encoded not in (standard, standard.rstrip(b"="), url_safe, url_safe.rstrip(b"=")):
            raise ValueError
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_object, parse_constant=_bad_constant)
        if not isinstance(value, dict) or value.get("schema") != _CHECKPOINT:
            raise ValueError
        head, policy, count = value["head_sha256"], value["policy_sha256"], value["entry_count"]
        if not is_sha256(head) or not is_sha256(policy) or type(count) is not int or not (
            1 <= count <= _MAX_CHECKPOINT_ENTRIES
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("checkpoint must contain a valid provenance checkpoint payload") from None
    if value.get("run_id") != run_id or value.get("artifact_sha256") != artifact_sha256:
        raise ValueError("checkpoint belongs to a different run or artifact")
    return CheckpointReceipt(run_id, artifact_sha256, checkpoint_sha256, head, policy, count)


def _unavailable(status: int) -> AdmissionUnavailable:
    return AdmissionUnavailable(f"admission service returned HTTP {status}", status)


def _envelope(attestation: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    if attestation is None:
        return None
    if not isinstance(attestation, Mapping):
        raise ValueError("attestation must be a DSSE object or None")
    return dict(attestation)


def _object(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _bad_constant(value: str) -> None:
    raise ValueError("nonstandard JSON constant")


def _dictionary(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ProtocolError("decision expected a JSON object")
    return value


def _string(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ProtocolError("decision expected a nonempty string")
    return value


def _optional_string(value: Any) -> Optional[str]:
    return None if value is None else _string(value)


def _digest(value: Any) -> str:
    if not is_sha256(value):
        raise ProtocolError("decision expected a canonical SHA-256")
    return value


def _list(value: Any) -> List[Any]:
    if not isinstance(value, list):
        raise ProtocolError("decision expected a JSON array")
    return value


def _status(body: Dict[str, Any], subject: Subject, schema: str) -> DecisionStatus:
    if body.get("schema") != schema:
        raise ProtocolError("unsupported or unexpected admission decision schema")
    if body.get("subject") != asdict(subject):
        raise ProtocolError("decision does not match the requested subject and artifact SHA-256")
    try:
        return DecisionStatus(body.get("status"))
    except ValueError:
        raise ProtocolError("invalid admission decision status") from None


def _match_http_status(decision: DecisionStatus, http_status: int) -> None:
    if decision is not _HTTP_DECISIONS[http_status]:
        raise ProtocolError("HTTP status does not match the admission decision")


def _single(body: Dict[str, Any], subject: Subject, catalog: str) -> Decision:
    status = _status(body, subject, _SINGLE)
    reasons = []
    for item in _list(body.get("reasons")):
        reason = _dictionary(item)
        reasons.append(Reason(_string(reason.get("code")), _optional_string(reason.get("check_id"))))
    checks = []
    for item in _list(body.get("checks")):
        check = _dictionary(item)
        try:
            check_status = CheckStatus(check.get("status"))
        except ValueError:
            raise ProtocolError("invalid check status in admission decision") from None
        checks.append(Check(_string(check.get("id")), check_status))
    issuer = _optional_string(body.get("issuer"))
    if len({check.id for check in checks}) != len(checks):
        raise ProtocolError("admission decision repeats a check ID")
    if status is DecisionStatus.ALLOW and (
        reasons or issuer is None or not checks or any(check.status is not CheckStatus.CONSISTENT for check in checks)
    ):
        raise ProtocolError("allow decision contradicts its issuer, reasons or check results")
    return Decision(
        status, subject, catalog, _digest(body.get("contract_sha256")), issuer, tuple(reasons), tuple(checks),
    )


def _suite(body: Dict[str, Any], subject: Subject, catalog: str, submitted: AbstractSet[str]) -> SuiteDecision:
    status = _status(body, subject, _SUITE)
    scenarios = {
        _string(key): _single(_dictionary(decision), subject, catalog)
        for key, decision in _dictionary(body.get("scenarios")).items()
    }
    if not 1 <= len(scenarios) <= 64 or not submitted <= scenarios.keys():
        raise ProtocolError("invalid suite scenario coverage")
    if any(decision.allowed for key, decision in scenarios.items() if key not in submitted):
        raise ProtocolError("suite allowed a scenario without submitted evidence")
    allowed = sum(decision.allowed for decision in scenarios.values())
    denied = sum(decision.status is DecisionStatus.DENY for decision in scenarios.values())
    review = len(scenarios) - allowed - denied
    coverage = SuiteCoverage(len(scenarios), len(submitted), allowed, denied, review, len(scenarios) - len(submitted))
    supplied = _dictionary(body.get("coverage"))
    if any(type(value) is not int for value in supplied.values()) or supplied != asdict(coverage):
        raise ProtocolError("suite coverage differs from its scenario decisions")
    aggregate = DecisionStatus.DENY if denied else DecisionStatus.REVIEW if review else DecisionStatus.ALLOW
    if aggregate is not status:
        raise ProtocolError("suite status differs from its scenario decisions")
    return SuiteDecision(status, subject, catalog, _digest(body.get("suite_sha256")), MappingProxyType(scenarios), coverage)
