#!/usr/bin/env python3
"""Verify the pinned Keel integration through its native local interfaces."""

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / "scripts/openwitness-assess.py"
HTTP_TIMEOUT = 15
MCP_TIMEOUT = 15
VOCABULARIES = {"harm", "surface", "source", "components"}
REPORT = {
    "system_id": "integration-fixture",
    "system_name": "OpenWitness integration fixture",
    "system_description": "Synthetic report for local verification",
    "assessor": "Local test",
    "date": "2026-12-10",
}
DEMO_CONTROLS = ("CTRL-TOOL-VERIFICATION", "CTRL-TOOL-RESULT-VALIDATION", "CTRL-AUDIT-LOGGING")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def json_file(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run(command, environment, options=(), timeout=45, expected=0):
    completed = subprocess.run(
        [*command, *options], cwd=ROOT, env=environment, text=True,
        capture_output=True, timeout=timeout,
    )
    require(
        completed.returncode == expected,
        f"{command[-1]} returned {completed.returncode}, expected {expected}\n"
        f"{completed.stdout}{completed.stderr}",
    )
    return completed.stdout + completed.stderr


def git_fixture(scratch):
    repository = scratch / "caller-git"
    repository.mkdir()
    initial = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    initial.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    git = ["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(repository)]
    run(git, initial, ("init", "--quiet"))
    (repository / "sentinel.txt").write_text("Separate caller repository\n", encoding="utf-8")
    run(git, initial, ("add", "--", "sentinel.txt"))
    run(git, initial, (
        "-c", "user.name=Local fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "--quiet", "-m", "Preserve the caller workspace",
    ))
    git_dir = repository / ".git"
    index = git_dir / "index"
    commit = run(git, initial, ("rev-parse", "--short=12", "HEAD")).strip()
    return {
        "GIT_DIR": str(git_dir), "GIT_WORK_TREE": str(repository), "GIT_INDEX_FILE": str(index),
    }, commit, {path: path.read_bytes() for path in (git_dir / "HEAD", index, repository / "sentinel.txt")}


@contextmanager
def process(command, environment, log_path, stdio=False):
    with log_path.open("w", encoding="utf-8") as log:
        with subprocess.Popen(
            command, cwd=ROOT, env=environment, stderr=log,
            stdin=subprocess.PIPE if stdio else subprocess.DEVNULL,
            stdout=subprocess.PIPE if stdio else log, text=True, bufsize=1,
        ) as child:
            try:
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)


class McpSession:
    def __init__(self, process, log_path):
        self.process = process
        self.log_path = log_path
        self.sequence = 0

    def send(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.sequence += 1
        self.send({"id": self.sequence, "method": method, "params": params})
        require(
            select.select([self.process.stdout], [], [], MCP_TIMEOUT)[0],
            f"MCP {method} timed out\n{self.log_path.read_text(encoding='utf-8')}",
        )
        line = self.process.stdout.readline()
        require(line, f"MCP {method} closed stdout\n{self.log_path.read_text(encoding='utf-8')}")
        response = json.loads(line)
        require(
            response.get("id") == self.sequence and "result" in response,
            f"MCP {method} returned an unexpected response: {response}",
        )
        return response["result"]

    def call(self, name, arguments):
        response = self.request("tools/call", {"name": name, "arguments": arguments})
        require(not response.get("isError"), f"MCP tool {name} returned {response}")
        content = [item["text"] for item in response["content"] if item["type"] == "text"]
        require(len(content) == 1, f"MCP tool {name} did not return one text payload")
        return json.loads(content[0])


def http(port, method, path, body=None, headers=None):
    headers = dict(headers or {})
    if body is not None:
        body = json.dumps(body)
        headers["Content-Type"] = "application/json"
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read(), response.getheader("Content-Type", "")
    finally:
        connection.close()


def wait_for_ui(child, port, workspace, log_path):
    deadline = time.monotonic() + HTTP_TIMEOUT
    while time.monotonic() < deadline:
        require(child.poll() is None, f"Keel UI exited\n{log_path.read_text(encoding='utf-8')}")
        try:
            status, body, _ = http(port, "GET", "/health")
        except OSError:
            time.sleep(0.1)
            continue
        require(status == 200, f"Unexpected response on local UI port: HTTP {status}")
        health = json.loads(body)
        require(health.get("service") == "keel" and health.get("pid") == child.pid, "Unexpected UI process")
        require(Path(health["catalog"]).resolve() == (workspace / "catalog").resolve(),
                "Keel served a catalog outside the workspace")
        return
    raise RuntimeError(f"Keel UI did not start\n{log_path.read_text(encoding='utf-8')}")


def verify_ui(port, workspace, mcp, vocabulary):
    status, body, _ = http(port, "GET", "/api/vocabulary")
    require(status == 200 and json.loads(body) == vocabulary, "REST and MCP vocabularies differ")
    status, body, _ = http(port, "GET", "/api/config")
    require(status == 200 and json.loads(body)["repo_url"] == "", "Keel inherited the ambient repository URL")
    for control in DEMO_CONTROLS:
        status, body, _ = http(port, "GET", f"/api/mitigations/{control}")
        require(status == 200 and any(
            item.get("coverage") == "local" and item["title"].startswith("OpenWitness ")
            for item in json.loads(body).get("implementations", ())
        ), f"Keel did not serve the local OpenWitness implementation for {control}")
    status, body, _ = http(port, "GET", "/api/coverage")
    require(status == 200 and any(
        entry["source"]["id"] == "awesome-agent-hardening" and entry["imported"] == 14
        for entry in json.loads(body)["sources"]
    ), "Keel did not serve the supplemental coverage matrix")
    status, body, media = http(port, "GET", "/")
    require(status == 200 and media.startswith("text/html") and b"<title>OpenWitness Assess</title>" in body,
            "The editor did not return the branded application shell")
    script = re.search(rb'<script[^>]+src="(/assets/[^"]+\.js)"', body)
    require(script, "Native Keel application shell lacks a local JavaScript asset")
    status, body, media = http(port, "GET", script[1].decode("ascii"))
    require(status == 200 and "javascript" in media and b"OpenWitness Assess" in body,
            "The branded editor asset did not load")
    for action in ("export", "publish"):
        require(f"run --workspace {workspace} -- {action} ".encode() in body,
                "The share command should use the current OpenWitness Assess workspace")
    status, body, _ = http(port, "GET", "/openapi.json")
    require(status == 200 and json.loads(body)["info"]["title"] == "OpenWitness Assess",
            "The editor API used an unexpected title")
    require(http(port, "GET", "/api/vocabulary", headers={"Host": "unapproved.invalid"})[0] == 400,
            "Keel did not reject an unapproved Host")
    saved = workspace / "reports" / REPORT["system_id"] / f"{REPORT['date']}.yaml"
    require(http(port, "POST", "/api/reports", REPORT, {"Origin": "https://unapproved.invalid"})[0] == 403,
            "Keel did not reject an unapproved write Origin")
    require(not saved.exists(), "A refused write created a report")
    status, body, _ = http(port, "POST", "/api/reports", REPORT)
    require(status == 200 and json.loads(body)["status"] == "draft" and saved.is_file(),
            "Native REST draft creation did not persist privately")
    original = saved.read_bytes()
    require(http(port, "POST", "/api/reports", REPORT)[0] == 409 and saved.read_bytes() == original,
            "Duplicate creation replaced the existing native report")
    route = f"/reports/{REPORT['system_id']}/{REPORT['date']}"
    status, body, _ = http(port, "POST", f"/api{route}/finalize")
    require(status == 422 and saved.read_bytes() == original, "Incomplete report finalized")
    native = mcp.call("get_report", {key: REPORT[key] for key in ("system_id", "date")})
    require(native["system_name"] == REPORT["system_name"] and native["status"] == "draft",
            "MCP did not read the report written through REST")
    status, _, media = http(port, "GET", route)
    require(status == 200 and media.startswith("text/html"), "Native UI report route did not serve its shell")


def verify_site(native, workspace, scratch, environment, caller_commit):
    report_dir = ("--reports", str(workspace / "reports"))
    for mode, flags, included in (
        ("catalog-only", (), 0),
        ("final-only", report_dir, 0),
        ("with-drafts", (*report_dir, "--include-drafts"), 2),
    ):
        output = workspace / "public" if mode == "catalog-only" else scratch / f"site-{mode}"
        if mode != "catalog-only":
            flags = (*flags, "--out", str(output))
        result = run(native, environment, ("--", "site", *flags))
        require(f"({included} report(s) included)" in result and (output / "index.html").is_file(),
                f"Unexpected native site export for {mode}: {result}")
        require("OpenWitness Assess</title>" in (output / "index.html").read_text(encoding="utf-8"),
                "The default static site was not branded")
        require(caller_commit not in (output / "index.html").read_text(encoding="utf-8"),
                "Native site published the unrelated caller repository hash")
        rendered = list(output.glob(f"**/*{REPORT['system_id']}*"))
        require(bool(rendered) == bool(included), f"Private report visibility is wrong for {mode}")


def verify_report_check(launcher, workspace, environment):
    command = [*launcher, "check", "--workspace", str(workspace)]
    good = run(command, environment)
    require("Checked 2 report(s)." in good, "Keel did not validate both native reports")
    invalid = workspace / "reports" / "invalid-yaml-fixture" / f"{REPORT['date']}.yaml"
    invalid.parent.mkdir()
    invalid.write_text("findings: [\n", encoding="utf-8")
    try:
        refused = run(command, environment, expected=2)
        require("expected a YAML mapping" in refused and invalid.read_bytes() == b"findings: [\n",
                "Keel did not diagnose malformed YAML without changing it")
    finally:
        invalid.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Local Git repository containing the pinned Keel commit")
    parser.add_argument("--python", help="Python 3.11+ interpreter passed to uv")
    parser.add_argument("--offline", action="store_true", help="Install from the uv cache")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="openwitness-keel-smoke-") as directory:
        scratch = Path(directory).resolve()
        workspace = scratch / "workspace"
        outsider = scratch / "outside"
        outsider.mkdir()
        git_env, caller_commit, caller_files = git_fixture(scratch)
        environment = dict(os.environ, CATALOG_DIR=str(outsider / "catalog"),
                           REPORTS_DIR=str(outsider / "reports"), ALLOWED_HOSTS='["unapproved.invalid"]',
                           REPO_URL="https://unapproved.invalid", UV_PROJECT_ENVIRONMENT=str(outsider / "env"),
                           UV_PROJECT=str(outsider), UV_WORKING_DIR=str(outsider),
                           **git_env)
        launcher = [sys.executable, "-B", str(LAUNCHER)]
        setup = [*launcher, "setup", "--workspace", str(workspace), "--demo"]
        if args.source:
            setup.extend(("--source", str(args.source.resolve(strict=True))))
        if args.offline:
            setup.append("--offline")
        if args.python:
            setup.extend(("--python", args.python))
        run(setup, environment, timeout=180)
        require(stat.S_IMODE(workspace.stat().st_mode) == 0o700, "Keel workspace is not private")
        ready = (workspace / "ready.json").read_bytes()
        refused = run(setup, environment, expected=2)
        require(refused and (workspace / "ready.json").read_bytes() == ready,
                "Repeated setup changed the existing workspace")
        native = [*launcher, "run", "--workspace", str(workspace)]
        for action in ("up", "down"):
            refused = run(native, environment, ("--", action), expected=2)
            require("workspace-scoped foreground UI" in refused,
                    "The launcher ran a detached Keel UI command by port")
        valid = run(native, environment, ("--", "validate"))
        require("Catalog is valid." in valid, "Native Keel validation did not pass")
        dotenv = workspace / ".env"
        dotenv.write_text("REPO_URL=https://unapproved.invalid\n", encoding="utf-8")
        try:
            run(native, environment, ("--", "validate"), expected=2)
        finally:
            dotenv.unlink()
        configuration = json_file(workspace / "mcp.json")["mcpServers"]["keel"]
        mcp_log = scratch / "mcp.log"
        with process([configuration["command"], *configuration["args"]], environment, mcp_log, stdio=True) as peer:
            mcp = McpSession(peer, mcp_log)
            initialized = mcp.request("initialize", {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "openwitness-smoke", "version": "1"},
            })
            require(initialized["serverInfo"]["name"] == "OpenWitness Assess",
                    "Generated MCP config did not start OpenWitness Assess")
            mcp.send({"method": "notifications/initialized"})
            tools = {item["name"]: item for item in mcp.request("tools/list", {})["tools"]}
            require(tools["get_vocabulary"]["annotations"]["readOnlyHint"], "Keel vocabulary tool is missing")
            vocabulary = mcp.call("get_vocabulary", {})
            require(set(vocabulary) == VOCABULARIES and all(vocabulary.values()),
                    "Native MCP vocabulary is incomplete")
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            ui_log = scratch / "ui.log"
            command = [*launcher, "ui", "--workspace", str(workspace), "--port", str(port)]
            with process(command, environment, ui_log) as ui:
                wait_for_ui(ui, port, workspace, ui_log)
                verify_ui(port, workspace, mcp, vocabulary)
        verify_site(native, workspace, scratch, environment, caller_commit)
        verify_report_check(launcher, workspace, environment)
        package, = (workspace / "engine/.venv").glob("lib/python*/site-packages/openwitness_keel")
        package.rename(scratch / "disabled-extension")
        refused = run(native, dict(environment, PYTHONOPTIMIZE="1"), ("--", "validate"), expected=2)
        require("validation extension is unavailable" in refused,
                "Keel continued without the expected report validation extension")
        require(not list(outsider.iterdir()), "Keel touched a catalog, report or venv outside its workspace")
        require(all(path.read_bytes() == original for path, original in caller_files.items()),
                "Keel changed a file in the unrelated caller repository")
    print("OpenWitness Assess setup, MCP, editor/API and private report/site flows verified")


if __name__ == "__main__":
    main()
