#!/usr/bin/env python3
"""Model and validate agent risks in a private OpenWitness Assess workspace."""

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://github.com/roselis-lab/keel.git"
REVISION = "525d6d6aee2aef106b393caea2a1f1c75f6e7488"
INTEGRATION = ROOT / "integrations/assess"
PATCH = ROOT / "examples/assess/openwitness-0.4.0.patch"
READY = {"schema": "openwitness.keel-workspace/v1", "keel_revision": REVISION}
DEFAULT_WORKSPACE = ROOT / ".openwitness/assess"
LEGACY_WORKSPACE = ROOT / ".openwitness/keel"
BRAND = "OpenWitness Assess"
GIT_LOCAL_ENV = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_CONFIG", "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_GRAFT_FILE", "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX", "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE", "GIT_WORK_TREE",
)
EXTENSION_CHECK = """
from keel import extensions
import openwitness_keel

matches = [extension for extension in extensions.installed() if extension.name == "openwitness"]
ready = (
    matches == [openwitness_keel]
    and callable(openwitness_keel.check)
    and extensions.commands().get("openwitness-evidence") is openwitness_keel.main
)
raise SystemExit(0 if ready else 1)
"""
REPORT_CHECK = """
import sys
from pathlib import Path

import yaml
from keel.services.report_service import check_report

reports = Path(sys.argv[1])
invalid = False
count = 0
for path in sorted(reports.glob("*/*.yaml")):
    count += 1
    print(path.relative_to(reports), flush=True)
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        print("  error: expected a regular report file", file=sys.stderr)
        invalid = True
        continue
    try:
        body = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        body = None
    if not isinstance(body, dict):
        print("  error: expected a YAML mapping", file=sys.stderr)
        invalid = True
        continue
    result = check_report(path.parent.name, path.stem, body)
    invalid |= not result["ok"]
    for level, items in (("error", result["errors"]), ("advice", result["advice"])):
        for item in items:
            print(f"  {level}: {item['field']} {item['msg']}")
print(f"Checked {count} report(s).")
sys.exit(1 if invalid else 0)
"""


def resolve_workspace(path):
    path = path.expanduser()
    if path.is_symlink():
        raise ValueError("the workspace itself must be a directory, not a symbolic link")
    return path.resolve()


def process_environment():
    env = os.environ.copy()
    for name in GIT_LOCAL_ENV:
        env.pop(name, None)
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def git(directory, *arguments, capture=False):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(directory), *arguments],
        check=True, text=True, env=process_environment(), stdout=subprocess.PIPE if capture else None,
    ).stdout


def write_json(path, value):
    with path.open("x", encoding="utf-8") as file:
        json.dump(value, file, indent=2)
        file.write("\n")


def environment(workspace):
    env = process_environment()
    for name in (
        "PYTHONHOME", "PYTHONPATH", "PYTHONOPTIMIZE", "UV_PROJECT",
        "UV_PROJECT_ENVIRONMENT", "UV_WORKING_DIR", "VIRTUAL_ENV",
    ):
        env.pop(name, None)
    env.update({
        "CATALOG_DIR": str(workspace / "catalog"),
        "REPORTS_DIR": str(workspace / "reports"),
        "PYTHONNOUSERSITE": "1",
        "MCP_HTTP_HOST": "127.0.0.1",
        "MCP_HTTP_ALLOW_REMOTE": "false",
        "MCP_SERVER_NAME": BRAND,
        "ALLOWED_HOSTS": '["127.0.0.1","localhost"]',
        "REPO_URL": "",
    })
    if "OPENWITNESS_ASSESS_ARCHIVE" in env:
        env["OPENWITNESS_KEEL_ARCHIVE"] = env["OPENWITNESS_ASSESS_ARCHIVE"]
    return env


def engine_path(workspace, command):
    return workspace / "engine" / ".venv" / "bin" / command


def engine_run(workspace, command, *args, **options):
    return subprocess.run(
        [str(engine_path(workspace, command)), *args], cwd=workspace,
        env=environment(workspace), check=True, **options,
    )


def verify_extension(workspace):
    try:
        engine_run(
            workspace, "python", "-c", EXTENSION_CHECK, timeout=15,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("the OpenWitness validation extension is unavailable; set up a new workspace") from error


def verify_workspace(workspace):
    attributes = workspace.stat()
    if attributes.st_uid != os.getuid() or stat.S_IMODE(attributes.st_mode) & 0o077:
        raise ValueError("use a workspace owned by your account and private to it (mode 0700)")
    with (workspace / "ready.json").open(encoding="utf-8") as file:
        if json.load(file) != READY:
            raise ValueError("this workspace needs the pinned assessment engine")
    engine = workspace / "engine"
    for directory in (engine, engine / ".git", engine / ".venv", workspace / "catalog", workspace / "reports"):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"{directory.name} must be a directory inside the workspace")
    if git(engine, "rev-parse", "--verify", "HEAD", capture=True).strip() != REVISION:
        raise ValueError("assessment engine checkout does not match the pinned commit")
    if git(engine, "status", "--porcelain", capture=True):
        raise ValueError("keep the engine checkout clean; edit workspace catalog and reports instead")
    for dotenv in (engine / ".env", workspace / ".env"):
        if dotenv.is_symlink() or dotenv.exists():
            raise ValueError("configure the assessment process through its environment")
    verify_extension(workspace)


def setup(args, workspace):
    if shutil.which("uv") is None or shutil.which("git") is None:
        raise ValueError("setup requires Git and uv")
    if args.offline and not args.source:
        raise ValueError("offline setup requires a local repository with the pinned engine (--source)")
    source = str(args.source.expanduser().resolve(strict=True)) if args.source else UPSTREAM
    extension = INTEGRATION / "extension"
    workspace.parent.mkdir(parents=True, exist_ok=True)
    workspace.mkdir(mode=0o700)
    try:
        engine = workspace / "engine"
        engine.mkdir()
        git(engine, "init", "--quiet")
        git(engine, "remote", "add", "origin", source)
        git(engine, "fetch", "--quiet", "--no-tags", "--depth=1", "origin", REVISION)
        git(engine, "-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", REVISION)
        if git(engine, "rev-parse", "HEAD", capture=True).strip() != REVISION:
            raise ValueError("assessment engine checkout does not match the pinned commit")
        if args.demo:
            git(engine, "apply", "--check", "--index", str(PATCH))
            git(engine, "apply", "--index", str(PATCH))
        shutil.copytree(engine / "catalog", workspace / "catalog")
        if args.demo:
            git(engine, "apply", "--reverse", "--index", str(PATCH))
        shutil.copyfile(
            INTEGRATION / "catalog/awesome-agent-hardening.yaml",
            workspace / "catalog/coverage/awesome-agent-hardening.yaml",
        )
        reports = workspace / "reports"
        reports.mkdir(mode=0o700)
        if args.demo:
            shutil.copytree(INTEGRATION / "model", reports, dirs_exist_ok=True)

        env = environment(workspace)
        sync = ["uv", "sync", "--frozen", "--no-dev"]
        if args.python:
            sync += ["--python", args.python]
        if args.offline:
            sync.append("--offline")
        subprocess.run(sync, cwd=engine, env=env, check=True)
        install = ["uv", "pip", "install", "--python", str(engine_path(workspace, "python")),
                   "--no-deps", str(extension)]
        if args.offline:
            install.append("--offline")
        subprocess.run(install, cwd=engine, env=env, check=True)
        verify_extension(workspace)
        with (workspace / "catalog-validation.log").open("x", encoding="utf-8") as log:
            try:
                engine_run(workspace, "keel", "validate", stdout=log, stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError:
                log.flush()
                print((workspace / "catalog-validation.log").read_text(encoding="utf-8"), file=sys.stderr)
                raise
        if args.demo:
            engine_run(workspace, "python", "-c", REPORT_CHECK, str(reports))
        write_json(workspace / "mcp.json", {
            "mcpServers": {"keel": {
                "command": sys.executable,
                "args": [str(Path(__file__).resolve()), "run", "--workspace", str(workspace)],
            }},
        })
        write_json(workspace / "ready.json", READY)
        verify_workspace(workspace)
    except BaseException:
        shutil.rmtree(workspace)
        raise
    print(f"{BRAND} workspace ready at {workspace}")


def exec_engine(workspace, command, arguments):
    verify_workspace(workspace)
    executable = str(engine_path(workspace, command))
    os.chdir(workspace)
    os.execve(executable, [executable, *arguments], environment(workspace))


def valid_port(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    install = subcommands.add_parser("setup", help="install the assessment engine and prepare a private workspace")
    install.add_argument("--source", type=Path, help="fetch the pinned commit from an existing local Git repository")
    install.add_argument("--demo", action="store_true", help="seed the OpenWitness demonstration cards and draft")
    install.add_argument("--offline", action="store_true", help="install Python dependencies from the uv cache")
    install.add_argument("--python", help="Python interpreter for uv")
    run = subcommands.add_parser("run", help="run an assessment command or MCP stdio")
    ui = subcommands.add_parser("ui", help="serve the report editor and REST API on loopback")
    check = subcommands.add_parser("check", help="validate the catalog and saved assessments")
    ui.add_argument("--port", type=valid_port, default=8420)
    for command in (install, run, ui, check):
        command.add_argument("--workspace", type=Path, help=f"workspace directory (default: {DEFAULT_WORKSPACE})")
    run.add_argument("engine_args", nargs=argparse.REMAINDER, help="assessment engine arguments after --")
    args = parser.parse_args()
    try:
        path = args.workspace or DEFAULT_WORKSPACE
        if args.workspace is None and args.command != "setup" and not path.exists() and LEGACY_WORKSPACE.exists():
            path = LEGACY_WORKSPACE
        workspace = resolve_workspace(path)
        if args.command == "setup":
            setup(args, workspace)
        elif args.command == "ui":
            exec_engine(workspace, "python", [
                str(ROOT / "scripts/assess_editor.py"), "--port", str(args.port),
            ])
        elif args.command == "check":
            verify_workspace(workspace)
            engine_run(workspace, "keel", "validate")
            engine_run(workspace, "python", "-c", REPORT_CHECK, str(workspace / "reports"))
        else:
            arguments = args.engine_args
            if arguments[:1] == ["--"]:
                arguments = arguments[1:]
            if arguments and arguments[0] in ("up", "down"):
                raise ValueError("use the workspace-scoped foreground UI command: scripts/openwitness-assess.py ui")
            if arguments[:1] == ["site"] and not any(
                item == "--title" or item.startswith("--title=") for item in arguments[1:]
            ):
                arguments += ["--title", BRAND]
            exec_engine(workspace, "keel", arguments)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"OpenWitness Assess: {error}\n")


if __name__ == "__main__":
    main()
