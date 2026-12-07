#!/usr/bin/env python3
"""Run the history admission demo against an ephemeral PostgreSQL container."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time


POSTGRES_IMAGE = "postgres@sha256:266d3c257594e195b309ae9d1805e54c788f1d7b375f56bf6c367aac6c917e7b"
DEMO = Path(__file__).with_name("history-demo.py")
FIXTURE_LABEL = "io.openwitness.history.fixture"
LEGACY_SCHEMA = DEMO.parents[1] / "crates/ow-stand/sql/history.sql"


def docker(command, *args, **options):
    return subprocess.run(
        [command, *args], check=True, text=True, timeout=90, **options
    )


def wait_for_postgres(command, container):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        ready = subprocess.run(
            [command, "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "witness"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if ready.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError("local PostgreSQL did not become ready")


def setup_roles(command, container, writer_password, observer_password):
    # Passwords are generated hex strings. SQL and passwords travel through stdin.
    sql = f"""
    CREATE ROLE ow_history_writer LOGIN PASSWORD '{writer_password}';
    CREATE ROLE ow_history_observer LOGIN PASSWORD '{observer_password}';
    REVOKE CONNECT, TEMPORARY ON DATABASE witness FROM PUBLIC;
    GRANT CONNECT ON DATABASE witness TO ow_history_writer, ow_history_observer;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    """
    docker(
        command, "exec", "-i", container, "psql", "-X", "-U", "postgres", "-d", "witness",
        "-v", "ON_ERROR_STOP=1", "-q",
        input=sql, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def check_role_boundaries(command, container):
    query = """
    SELECT
        NOT EXISTS (
            SELECT 1
            FROM unnest(ARRAY['ow_history_writer', 'ow_history_observer']) AS roles(role)
            CROSS JOIN unnest(ARRAY[
                'ow_history.fixture', 'ow_history.changes', 'ow_history.windows',
                'ow_history.idempotent_operations', 'ow_history.idempotent_replays'
            ]) AS tables(name)
            WHERE has_table_privilege(role, name, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
        )
        AND NOT has_function_privilege('ow_history_observer', 'ow_history.mutate(text,text,text,bigint)', 'EXECUTE')
        AND NOT has_function_privilege(
            'ow_history_observer', 'ow_history.mutate_idempotent(text,text,bigint,text,text,text,text)', 'EXECUTE'
        )
        AND NOT has_function_privilege('ow_history_observer', 'ow_history.observe_idempotent(text)', 'EXECUTE')
        AND NOT has_function_privilege('ow_history_writer', 'ow_history.close_window(text)', 'EXECUTE');
    """
    result = docker(
        command, "exec", container, "psql", "-XAt", "-U", "postgres", "-d", "witness",
        "-v", "ON_ERROR_STOP=1", "-c", query, stdout=subprocess.PIPE,
    )
    if result.stdout.strip() != "t":
        raise RuntimeError("PostgreSQL role boundary check failed")


def remove_fixture(command, name):
    containers = docker(
        command, "ps", "--all", "--quiet", "--no-trunc", "--filter",
        f"label={FIXTURE_LABEL}={name}", stdout=subprocess.PIPE,
    ).stdout.splitlines()
    if not containers:
        return
    if len(containers) != 1 or not re.fullmatch(r"[a-f0-9]{64}", containers[0]):
        raise RuntimeError("could not identify the temporary PostgreSQL container for cleanup")
    docker(command, "rm", "--force", containers[0], stdout=subprocess.DEVNULL)


def check_legacy_upgrade(command, container, bin_dir, admin_url):
    database = "witness_legacy"

    def sql(db, body):
        return docker(
            command, "exec", "-i", container, "psql", "-XAtq", "-U", "postgres", "-d", db,
            "-v", "ON_ERROR_STOP=1",
            input=body, stdout=subprocess.PIPE,
        ).stdout.strip()

    sql("witness", "CREATE ROLE ow_legacy_owner NOLOGIN;\nCREATE DATABASE witness_legacy OWNER ow_legacy_owner;")
    read_window = "SELECT ow_history.read_window('legacy-window')::text;"
    old_history = sql(database, f"""
        SET ROLE ow_legacy_owner;
        {LEGACY_SCHEMA.read_text(encoding="utf-8")}
        INSERT INTO ow_history.fixture VALUES (true, repeat('1', 64), 0, 'initial', 'private');
        DO $$
        BEGIN
            PERFORM ow_history.open_window('legacy-window', 'legacy-run', repeat('2', 64));
            PERFORM ow_history.mutate('legacy-label', NULL, repeat('3', 64),
                floor(extract(epoch FROM clock_timestamp()))::bigint + 60);
            PERFORM ow_history.close_window('legacy-window');
        END
        $$;
        {read_window}
    """)
    result = subprocess.run(
        [str(bin_dir.resolve() / "ow-stand"), "history-upgrade"],
        env={"OW_HISTORY_DATABASE_URL": f"{admin_url.rsplit('/', 1)[0]}/{database}"},
        check=True, capture_output=True, text=True, timeout=10,
    )
    if json.loads(result.stdout)["source_id"] != "1" * 64:
        raise RuntimeError("legacy upgrade changed the PostgreSQL source")
    after_upgrade = sql(database, f"""
        SET ROLE ow_history_writer;
        SELECT ow_history.mutate('legacy-after-upgrade', NULL, repeat('4', 64),
            floor(extract(epoch FROM clock_timestamp()))::bigint + 60);
        SELECT disposition FROM ow_history.mutate_idempotent('new-after-upgrade', repeat('5', 64),
            floor(extract(epoch FROM clock_timestamp()))::bigint + 60,
            repeat('1', 64), 'tenant', 'upgrade-check', repeat('6', 64));
        RESET ROLE;
        {read_window}
    """).splitlines()
    if after_upgrade != ["2", "applied", old_history] or len(json.loads(old_history)["events"]) != 1:
        raise RuntimeError("upgrade failed to preserve the legacy window or accept writes under the original schema owner")


def run(options):
    admin_password, writer_password, observer_password = (secrets.token_hex(32) for _ in range(3))
    name = f"openwitness-history-{secrets.token_hex(12)}"
    try:
        container = docker(
            options.docker, "run", "--rm", "--detach", "--name", name, "--pull", options.pull,
            "--label", f"{FIXTURE_LABEL}={name}",
            "--publish", "127.0.0.1::5432", "--env", "POSTGRES_DB=witness", "--env", "POSTGRES_PASSWORD",
            options.image, stdout=subprocess.PIPE,
            env=dict(os.environ, POSTGRES_PASSWORD=admin_password),
        ).stdout.strip()
        if not re.fullmatch(r"[a-f0-9]{64}", container):
            raise RuntimeError("Docker did not return the PostgreSQL container ID")
        wait_for_postgres(options.docker, container)
        endpoint = docker(
            options.docker, "port", container, "5432/tcp", stdout=subprocess.PIPE
        ).stdout.strip()
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", endpoint)
        if not match or int(match[1]) > 65535:
            raise RuntimeError("PostgreSQL port is not published on IPv4 loopback")
        setup_roles(options.docker, container, writer_password, observer_password)
        port = match[1]
        role_env = {
            f"OW_HISTORY_{role}_DATABASE_URL":
                f"postgresql://{user}:{password}@127.0.0.1:{port}/witness"
            for role, user, password in (
                ("ADMIN", "postgres", admin_password),
                ("WRITER", "ow_history_writer", writer_password),
                ("OBSERVER", "ow_history_observer", observer_password),
            )
        }
        subprocess.run(
            [sys.executable, "-B", str(DEMO), "--bin-dir", str(options.bin_dir), "--output", str(options.output)],
            check=True, timeout=180, env=dict(os.environ, **role_env),
        )
        check_role_boundaries(options.docker, container)
        check_legacy_upgrade(options.docker, container, options.bin_dir, role_env["OW_HISTORY_ADMIN_DATABASE_URL"])
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            remove_fixture(options.docker, name)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            if not failed:
                raise
            print("PostgreSQL fixture cleanup also failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--image", default=POSTGRES_IMAGE)
    parser.add_argument("--pull", choices=("missing", "never"), default="missing")
    parser.add_argument("--bin-dir", type=Path, default=DEMO.parents[1] / "target/debug")
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
