#!/usr/bin/env python3
"""Verify HTTP recipient idempotency across a physical PostgreSQL failover."""

from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import secrets as random
import selectors
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import urlsplit

import demo


spec = spec_from_file_location("history_demo", Path(__file__).with_name("history-demo.py"))
history = module_from_spec(spec)
spec.loader.exec_module(history)
dispatch = history.dispatch


def check_secrets(data, secrets):
    demo.require(not any(secret.encode() in data for secret in secrets),
                 "an HTTP failover artifact exposed a credential")


@contextmanager
def ready_process(executable, command, environment, secrets):
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        [str(executable), command], env=environment,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
    ) as child:
        completed = False
        try:
            line = bytearray()
            deadline = time.monotonic() + 8
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while not line.endswith(b"\n"):
                    remaining = deadline - time.monotonic()
                    demo.require(remaining > 0 and selector.select(remaining),
                                 f"{command} did not become ready")
                    chunk = os.read(child.stdout.fileno(), min(4096, 65537 - len(line)))
                    demo.require(chunk, f"{command} exited before readiness")
                    line.extend(chunk)
                    demo.require(len(line) <= 65536, f"{command} produced oversized readiness")
            check_secrets(line, secrets)
            yield json.loads(line)
            completed = True
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            extra = child.stdout.read(65537)
            check_secrets(extra, secrets)
            demo.require(not extra, f"{command} emitted more than one readiness record")
            errors.seek(0)
            diagnostics = errors.read()
            check_secrets(diagnostics, secrets)
            if not completed and diagnostics:
                print(f"{command}: {diagnostics.decode(errors='replace')}", file=sys.stderr)


def check_recipient_authorization(address, token, secrets):
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address)
    demo.require(match and int(match[1]) <= 65535, "recipient is not on IPv4 loopback")
    wrong_token = "0" * 64 if token != "0" * 64 else "1" * 64
    for candidate in (None, wrong_token):
        headers = {"Content-Type": "application/json"}
        if candidate is not None:
            headers["Authorization"] = f"Bearer {candidate}"
        connection = HTTPConnection("127.0.0.1", int(match[1]), timeout=3)
        try:
            connection.request("POST", "/v1/history", body=b'{"kind":"describe"}', headers=headers)
            response = connection.getresponse()
            check_secrets(response.read(4096), secrets)
            demo.require(response.status == 401, "HTTP recipient allowed an unauthenticated request")
        finally:
            connection.close()


@contextmanager
def recipient_gateway(db, source_id, secrets):
    with ready_process(db.executable, "serve-recipient", db.environment("writer"), secrets) as recipient:
        demo.require(
            recipient["source_id"] == source_id and re.fullmatch(r"[a-f0-9]{64}", recipient["token"]),
            "HTTP recipient readiness did not identify the expected PostgreSQL source",
        )
        secrets.add(recipient["token"])
        check_recipient_authorization(recipient["address"], recipient["token"], secrets)
        environment = {
            "OW_HISTORY_RECIPIENT_ADDR": recipient["address"],
            "OW_HISTORY_RECIPIENT_TOKEN": recipient["token"],
        }
        with ready_process(db.executable, "serve-history-http", environment, secrets) as gateway:
            for role in dispatch.STAND_ROLES:
                token = gateway[f"{role}_token"]
                demo.require(re.fullmatch(r"[a-f0-9]{64}", token), "invalid gateway token")
                secrets.add(token)
            yield gateway


def check_read_only_recipient(standby, secrets):
    result = subprocess.run(
        [str(standby.executable), "serve-recipient"], env=standby.environment("writer"),
        capture_output=True, timeout=8,
    )
    check_secrets(result.stdout + result.stderr, secrets)
    demo.require(
        result.returncode != 0 and not result.stdout
        and b"recipient requires a writable PostgreSQL primary" in result.stderr,
        "HTTP recipient accepted the read-only standby",
    )


def committed_before_failover(run):
    run.open()
    run.case.dispatch(run.permit, expected_error="MCP server closed its stdout")
    report = history.idempotency_report(run, "unknown", "applied")
    committed = run.close()
    history.expect_contiguous(committed)
    receipt = report["observation"]["receipt"]
    demo.require(
        len(committed["events"]) == 1
        and committed["events"][0]["intent_sha256"] == receipt["intent_sha256"]
        and committed["end"]["revision"] == receipt["revision"] == committed["start"]["revision"] + 1
        and committed["end"]["label"] == receipt["mutation"]["label"],
        "one committed HTTP operation was not recorded before failover",
    )
    demo.save(run.case.work / "committed-history.json", committed)
    return report, committed


def check_replayed(proof, original):
    receipt = original["observation"]["receipt"]
    key = original["observation"]["idempotency"]["key"]
    expected = {
        "source_id": key["source_id"], "tenant": key["tenant"], "operation_id": key["id"],
        "request_sha256": key["request_sha256"], "intent_sha256": receipt["intent_sha256"],
        "revision": receipt["revision"], "label": receipt["mutation"]["label"],
    }
    demo.require(
        proof["synchronous_commit"] == "remote_apply" and proof["sync_state"] == "sync"
        and proof["replay_lsn"] and all(
            all(proof[node][field] == value for field, value in expected.items())
            for node in ("primary", "standby")
        ),
        "standby had not replayed the attributed idempotency record",
    )


def check_retry(retry, lost, original, transport_before):
    demo.require(
        retry.scope["run_id"] != lost.scope["run_id"]
        and retry.scope["artifact_sha256"] == lost.scope["artifact_sha256"]
        and retry.scope["arguments_sha256"] == lost.scope["arguments_sha256"]
        and retry.scope["business_operation"] == lost.scope["business_operation"]
        and retry.case.attribution["epoch"] != lost.case.attribution["epoch"],
        "retry did not use a new gateway session and the same approved operation",
    )
    retry.open()
    retry.case.dispatch(retry.permit)
    replay = history.idempotency_report(retry, "succeeded", "reused")
    window = retry.close()
    receipt = original["observation"]["receipt"]
    demo.require(
        replay["observation"]["receipt"] == receipt
        and replay["observation"]["idempotency"]["key"] == original["observation"]["idempotency"]["key"]
        and replay["intent_sha256"] != original["intent_sha256"]
        and replay["observation"]["revision"] == original["observation"]["revision"] == receipt["revision"]
        and history.mcp_result(retry.case)["structuredContent"] == {"status": "reused", "receipt": receipt}
        and window["start"] == window["end"] and not window["events"]
        and lost.case.receipt() == transport_before and transport_before["outcome"] == "unknown",
        "post-failover retry changed or failed to return the original committed receipt",
    )
    retry.decision(
        "retry-history", "review", history=window,
        checks={"history-coverage": "consistent", "history-attribution": "uncheckable"},
    )
    return replay


def check_conflict(run):
    run.open()
    run.case.dispatch(run.permit)
    reply = history.mcp_result(run.case)
    window = run.close()
    demo.require(
        reply["isError"] and reply["structuredContent"] == {"status": "conflict"}
        and run.case.receipt()["outcome"] == "failed"
        and window["start"] == window["end"] and not window["events"],
        "post-failover conflict modified PostgreSQL",
    )
    run.case.assert_no_credentials()


def check_fenced_gateway(lost, original):
    readiness = lost.case.attribution
    observation = dispatch.fixture_command(
        lost.case.reconciliation_command(), readiness, role="reader",
        expected_error="read attribution from the test stand",
    )
    demo.require(not observation, "the fenced recipient confirmed an observation")
    control = history.dispatch_peer.stand_request(
        readiness["address"], readiness["controller_token"],
        {"kind": "disarm", "epoch": readiness["epoch"], "intent_sha256": original["intent_sha256"]},
    )
    demo.require(control == {"status": "disarmed"}, "a failed HTTP request stopped the attribution gateway")


def check_connector_request(endpoint, token, method, parameters, expected):
    url = urlsplit(endpoint)
    demo.require(url.scheme == "http" and url.hostname == "127.0.0.1" and url.port
                 and url.path == "/mcp", "connector is not on the expected IPv4 loopback endpoint")
    headers = {"Content-Type": "application/json", "MCP-Protocol-Version": dispatch.MODERN,
               "Mcp-Method": method}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if method == "tools/call":
        headers["Mcp-Name"] = "set_label"
    metadata = {"io.modelcontextprotocol/protocolVersion": dispatch.MODERN}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": metadata, **parameters}}
    connection = HTTPConnection(url.hostname, url.port, timeout=4)
    try:
        connection.request("POST", url.path, body=json.dumps(body), headers=headers)
        response = connection.getresponse()
        demo.require(response.status == expected, f"connector returned {response.status}, expected {expected}")
        return response.read(8192)
    finally:
        connection.close()


@contextmanager
def lose_one_mcp_response(upstream):
    target = urlsplit(upstream)
    dropped = False

    class Relay(BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal dropped
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/mcp" or not 0 < size <= 8192:
                self.send_error(400)
                return
            headers = {name: self.headers[name] for name in (
                "Authorization", "Content-Type", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name",
            ) if name in self.headers}
            connection = HTTPConnection(target.hostname, target.port, timeout=5)
            try:
                connection.request("POST", target.path, self.rfile.read(size), headers)
                with connection.getresponse() as response:
                    status, payload = response.status, response.read(8192)
            finally:
                connection.close()
            if not dropped and headers.get("Mcp-Method") == "tools/call" and status == 200:
                dropped = True
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as relay:
        worker = Thread(target=relay.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{relay.server_port}/mcp"
            demo.require(dropped, "MCP response-loss fixture did not drop a completed reply")
        finally:
            relay.shutdown()
            worker.join(timeout=5)


def prove_ticket_turnover(db, gateway, endpoint, token, artifact_sha256):
    window = "connector-ticket-turnover"
    db.command("history-open", "--window-id", window, "--run-id", window,
               "--artifact-sha256", artifact_sha256)
    count = 72
    intents = [sha256(f"{window}:{index}".encode()).hexdigest() for index in range(count)]
    for intent in intents:
        grant = history.dispatch_peer.stand_request(gateway["address"], gateway["controller_token"], {
            "kind": "arm", "epoch": gateway["epoch"], "intent_sha256": intent,
            "mutation": dispatch.MUTATION, "expires_at": int(time.time()) + 15,
        })
        demo.require(grant["status"] == "armed", "completed fixture writes exhausted live ticket slots")
        meta = {"io.modelcontextprotocol/protocolVersion": dispatch.MODERN}
        meta["openwitness.io/stand-attribution"] = {"address": gateway["address"], "ticket": grant["ticket"]}
        payload = {"name": "set_label", "arguments": dispatch.MUTATION, "_meta": meta}
        response = json.loads(check_connector_request(endpoint, token, "tools/call", payload, 200))["result"]
        demo.require(response["structuredContent"] == {"status": "written"}, "fixture write was rejected")
    report = db.command("history-close", "--window-id", window)
    history.expect_contiguous(report)
    demo.require([row["intent_sha256"] for row in report["events"]] == intents,
                 "ticket turnover did not produce the expected independent revisions")
    return count


def prove_mcp_connector(db, gateway, prepare, source, secrets):
    token = random.token_hex(32)
    secrets.add(token)
    environment = {dispatch.CONNECTOR_TOKEN_ENV: token, "OW_MCP_CONNECTOR_UPSTREAM": gateway["address"]}
    connector_digest = sha256(db.executable.read_bytes()).hexdigest()
    with (ready_process(db.executable, "serve-mcp-connector", environment, secrets) as ready,
          lose_one_mcp_response(ready["endpoint"]) as relay):
        endpoint = ready["endpoint"]
        connector = {"endpoint": relay, "token": token}
        operation = ("fixture-tenant", "streamable-mcp-label", source)
        run = prepare(db, gateway, "mcp-http-confirmed", operation, connector=connector)
        adapter_digest = sha256(run.case.cli.read_bytes()).hexdigest()
        demo.require(run.scope["artifact_sha256"] == adapter_digest, "guard planned a different adapter")
        run.open()
        for credential in (None, "0" * 64 if token != "0" * 64 else "1" * 64):
            check_connector_request(endpoint, credential, "tools/list", {}, 401)
        check_connector_request(endpoint, token, "tools/call",
                                {"name": "set_label", "arguments": dispatch.MUTATION}, 403)
        ticket_meta = {"io.modelcontextprotocol/protocolVersion": dispatch.MODERN}
        ticket_meta["openwitness.io/stand-attribution"] = {"address": "127.0.0.1:0", "ticket": "1" * 64}
        parameters = {"name": "set_label", "arguments": dispatch.MUTATION, "_meta": ticket_meta}
        check_connector_request(endpoint, token, "tools/call", parameters, 403)
        ticket_meta["openwitness.io/stand-attribution"]["address"] = gateway["address"]
        refused = json.loads(check_connector_request(endpoint, token, "tools/call", parameters, 200))["result"]
        demo.require(refused["isError"] and refused["structuredContent"] == {"status": "rejected"},
                     "an MCP call without an armed ticket crossed the write boundary")
        run.case.dispatch(run.permit, expected_error="MCP server closed its stdout")
        applied = history.idempotency_report(run, "unknown", "applied")
        window = history.assert_one_record(run, applied)
        run.decision("mcp-http-observed", "allow", history=window,
                     checks={name: "consistent" for name in history.CHECKS})
        run.decision("mcp-http-missing-observation", "review")
        discovered = json.loads(check_connector_request(endpoint, token, "server/discover", {}, 200))
        demo.require(dispatch.MODERN in discovered["result"]["supportedVersions"],
                     "connector discovery did not recover after the lost reply")

        retry = prepare(db, gateway, "mcp-http-retry", operation, connector=connector)
        retry.open()
        retry.case.dispatch(retry.permit)
        reused = history.idempotency_report(retry, "succeeded", "reused")
        repeated = retry.close()
        demo.require(retry.scope["run_id"] != run.scope["run_id"]
                     and not repeated["events"] and repeated["start"] == repeated["end"]
                     and reused["observation"]["receipt"] == applied["observation"]["receipt"],
                     "an MCP HTTP retry changed the recorded operation")

        drift = prepare(db, gateway, "mcp-http-drift", (operation[0], "streamable-mcp-drift", source),
                        connector=connector)
        drift.open()
        history.write_visibility(drift.case, "team")
        history.write_visibility(drift.case, "private")
        drift.case.dispatch(drift.permit)
        drift.decision("mcp-http-observed-drift", "deny", history=drift.close(),
                       checks={"history-acl": "drift"})
        turnover = prove_ticket_turnover(db, gateway, endpoint, token, adapter_digest)
    demo.require(sha256(db.executable.read_bytes()).hexdigest() == connector_digest,
                 "the connector executable changed during the pilot")
    return {"protocol": dispatch.MODERN, "observer": "separate-postgresql-role",
            "connector_sha256": connector_digest, "adapter_sha256": adapter_digest,
            "unsigned_calls": "rejected", "transport_outcome_after_loss": "unknown",
            "repeat": "original-receipt-no-write", "ticket_turnover_writes": turnover}


def run(bin_dir, output, cluster):
    output.mkdir(parents=True, exist_ok=True)
    primary = history.PostgresFixture(bin_dir / "ow-stand", urls=cluster.primary)
    standby = history.PostgresFixture(bin_dir / "ow-stand", urls=cluster.standby)
    secrets = primary.secrets | standby.secrets
    demo.require(primary.urls["writer"] != standby.urls["writer"], "PostgreSQL endpoints are not distinct")
    check_read_only_recipient(standby, secrets)
    decisions = {}
    with tempfile.TemporaryDirectory(prefix="openwitness-failover-keys-") as directory:
        scratch = Path(directory)
        cli = bin_dir / "openwitness"
        policy, key = dispatch.create_policy(cli, scratch, output)
        observer, public = scratch / "observer.key", output / "observer.pub"
        demo.command(cli, "keygen", "--private-key", observer, "--public-key", public)
        trust = output / "history-trust.json"
        demo.save(trust, {
            "schema": "openwitness.trust-policy/v1",
            "trusted_issuers": {history.ISSUER: public.read_text().strip()},
            "required_checks": list(history.CHECKS),
            "max_age_seconds": 120,
        })

        def prepare(db, gateway, name, operation, *, mode="attribution", **options):
            case = dispatch.setup_case(
                bin_dir, output, name, policy, key, mode=mode, attribution=gateway,
                business_operation=operation, **options,
            )
            return history.HistoryRun(db, case.cli, decisions, observer, trust, case, operation[2])

        operation = ("fixture-tenant", "post-failover-label", cluster.source_id)
        with recipient_gateway(primary, cluster.source_id, secrets) as gateway:
            lost = prepare(primary, gateway, "primary-lost-reply", operation, mode="attribution-disconnect")
            history.check_reserved_environment(lost.case)
            original, window = committed_before_failover(lost)
            transport_before = lost.case.receipt()
            replay_proof = cluster.assert_replayed(original["intent_sha256"])
            check_replayed(replay_proof, original)
            promotion = cluster.promote()
            demo.require(
                promotion["primary_running"] is False and promotion["standby_in_recovery"] is False
                and promotion["transaction_read_only"] == "off"
                and promotion["previous_timeline"] != promotion["promoted_timeline"],
                "PostgreSQL promotion did not fence the old primary and start a writable timeline",
            )
            check_fenced_gateway(lost, original)
        with recipient_gateway(standby, cluster.source_id, secrets) as gateway:
            recovered = standby.command("history-read", "--window-id", lost.window)
            demo.require(recovered == window, "promotion changed the already committed history window")
            lost.decision("original-history-after-promotion", "allow", history=recovered,
                          checks={check: "consistent" for check in history.CHECKS})
            retry = prepare(standby, gateway, "promoted-retry", operation)
            replay = check_retry(retry, lost, original, transport_before)
            conflict = prepare(standby, gateway, "promoted-conflict", operation,
                               mutation={"id": "fixture", "label": "changed"})
            check_conflict(conflict)
            separate = prepare(standby, gateway, "promoted-distinct", (operation[0], "separate-label", operation[2]))
            separate.open()
            separate.case.dispatch(separate.permit)
            separate_report = history.idempotency_report(separate, "succeeded", "applied")
            history.assert_one_record(separate, separate_report)
            demo.require(
                separate_report["observation"]["revision"] == replay["observation"]["revision"] + 1,
                "a distinct operation with the same arguments did not advance one revision",
            )
            connector = prove_mcp_connector(standby, gateway, prepare, cluster.source_id, secrets)

    report = {
        "external_gateway": False,
        "recipient": "separate-rust-http-process",
        "mcp_connector": connector,
        "backend": "postgresql-physical-streaming",
        "replay_before_failover": replay_proof,
        "promotion": promotion,
        "original_commit": original["observation"]["receipt"],
        "original_transport_outcome": transport_before["outcome"],
        "retry_intent_sha256": replay["intent_sha256"],
        "retry_revision": replay["observation"]["revision"],
        "decisions": decisions,
        "cases": {
            "read-only-recipient": "rejected",
            "unauthenticated-recipient": "rejected",
            "wrong-bearer-recipient": "rejected",
            "fenced-recipient-outage": "request-closed-control-available",
            "lost-reply-new-run-after-failover": "original-receipt-one-record",
            "conflicting-retry-after-failover": "conflict-without-write",
            "distinct-operation-after-failover": "new-record",
        },
    }
    check_secrets(json.dumps(report).encode(), secrets)
    for path in output.rglob("*"):
        if path.is_file():
            check_secrets(path.read_bytes(), secrets)
    demo.save(output / "summary.json", report)
    print(json.dumps(report, indent=2))
