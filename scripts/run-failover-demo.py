#!/usr/bin/env python3
"""Run the history failover demo against a disposable PostgreSQL primary and standby."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import ip_network
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
LABEL = "io.openwitness.postgres.failover"
REPLICATION_ROLE = "ow_history_replicator"
STANDBY_NAME = "ow_history_standby"
SHA256 = re.compile(r"[0-9a-f]{64}")
STANDBY_COMMAND = """
install -d -o postgres -g postgres -m 0700 /run/ow-replication "$PGDATA"
umask 077
printf 'primary:5432:*:ow_history_replicator:%s\n' "$OW_REPLICATION_PASSWORD" > /run/ow-replication/pgpass
unset OW_REPLICATION_PASSWORD
chown postgres:postgres /run/ow-replication/pgpass
gosu postgres pg_basebackup --no-password --checkpoint=fast --wal-method=stream \
    --write-recovery-conf --pgdata="$PGDATA" \
    --dbname="host=primary user=ow_history_replicator application_name=ow_history_standby passfile=/run/ow-replication/pgpass"
exec docker-entrypoint.sh postgres -c hot_standby=on -c fsync=on
"""


def load_script(name):
    spec = spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(f"{name}.py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


history = load_script("run-history-demo")


class Cluster:
    def __init__(self, options):
        self.options = options
        self.command = options.docker
        self.name = f"openwitness-failover-{secrets.token_hex(12)}"
        self.label = f"{LABEL}={self.name}"
        self.primary_id = None
        self.standby_id = None
        self.primary = {}
        self.standby = {}
        self.source_id = None
        self._verified_intent = None
        self._promoted = False

    def docker(self, *args, **options):
        return history.docker(self.command, *args, **options)

    def sql(self, container, statement):
        if container is None or container not in (self.primary_id, self.standby_id):
            raise RuntimeError("SQL requires a PostgreSQL container from this fixture")
        return self.docker(
            "exec", "-i", container, "psql", "-XAtq", "-U", "postgres", "-d", "witness",
            "-v", "ON_ERROR_STOP=1",
            input=statement, stdout=subprocess.PIPE,
        ).stdout.strip()

    def endpoint(self, container):
        endpoint = self.docker("port", container, "5432/tcp", stdout=subprocess.PIPE).stdout.strip()
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", endpoint)
        if not match or int(match[1]) > 65535:
            raise RuntimeError("PostgreSQL port is not published on IPv4 loopback")
        return endpoint

    def start_node(self, role, args, environment):
        container = self.docker(
            "run", "--detach", "--name", f"{self.name}-{role}", "--network", self.name,
            "--network-alias", role, "--label", self.label, "--restart", "no",
            "--publish", "127.0.0.1::5432", "--pull", self.options.pull,
            *args,
            env=dict(os.environ, **environment), stdout=subprocess.PIPE,
        ).stdout.strip()
        if not SHA256.fullmatch(container):
            raise RuntimeError("Docker did not return a PostgreSQL container ID")
        return container

    def start(self):
        admin, writer, observer, replicator = (secrets.token_hex(32) for _ in range(4))
        network = json.loads(self.docker(
            "network", "inspect",
            self.docker("network", "create", "--driver", "bridge", "--label", self.label, self.name,
                        stdout=subprocess.PIPE).stdout.strip(),
            stdout=subprocess.PIPE,
        ).stdout)[0]
        subnets = [ip_network(item["Subnet"]) for item in network["IPAM"]["Config"] if "Subnet" in item]
        ipv4 = [net for net in subnets if net.version == 4 and net.is_private]
        if len(ipv4) != 1:
            raise RuntimeError("the disposable Docker bridge must have one private IPv4 subnet")
        subnet = ipv4[0]
        self.primary_id = self.start_node(
            "primary",
            ["--env", "POSTGRES_DB=witness", "--env", "POSTGRES_PASSWORD", self.options.image,
             "postgres", "-c", "wal_level=replica", "-c", "wal_keep_size=64MB", "-c", "fsync=on",
             "-c", "synchronous_commit=remote_apply"],
            {"POSTGRES_PASSWORD": admin},
        )
        history.wait_for_postgres(self.command, self.primary_id)
        history.setup_roles(self.command, self.primary_id, writer, observer)
        self.sql(self.primary_id, f"CREATE ROLE {REPLICATION_ROLE} LOGIN REPLICATION PASSWORD '{replicator}';")
        self.docker(
            "exec", "-i", "--user", "postgres", self.primary_id,
            "sh", "-ec", 'cat >> "$PGDATA/pg_hba.conf"',
            input=f"\nhost replication {REPLICATION_ROLE} {subnet} scram-sha-256\n",
        )
        if self.sql(self.primary_id, "SELECT pg_reload_conf();") != "t":
            raise RuntimeError("primary did not reload replication permissions")
        roles = {
            "admin": ("postgres", admin),
            "writer": ("ow_history_writer", writer),
            "observer": ("ow_history_observer", observer),
        }

        def urls(container):
            endpoint = self.endpoint(container)
            return {role: f"postgresql://{user}:{password}@{endpoint}/witness"
                    for role, (user, password) in roles.items()}

        self.primary = urls(self.primary_id)
        initialized = subprocess.run(
            [str(self.options.bin_dir / "ow-stand"), "history-init"],
            env={"OW_HISTORY_DATABASE_URL": self.primary["admin"]},
            check=True, capture_output=True, text=True, timeout=15,
        )
        self.source_id = json.loads(initialized.stdout).get("source_id", "")
        if not SHA256.fullmatch(self.source_id):
            raise RuntimeError("invalid initialized PostgreSQL source ID")
        history.check_role_boundaries(self.command, self.primary_id)
        self.standby_id = self.start_node(
            "standby",
            ["--env", "OW_REPLICATION_PASSWORD", "--entrypoint", "sh", self.options.image, "-ec", STANDBY_COMMAND],
            {"OW_REPLICATION_PASSWORD": replicator},
        )
        history.wait_for_postgres(self.command, self.standby_id)
        self.standby = urls(self.standby_id)
        standby_identity = self.sql(
            self.standby_id,
            "SELECT source_id FROM ow_history.fixture WHERE singleton AND pg_is_in_recovery();",
        )
        if standby_identity != self.source_id:
            raise RuntimeError("physical standby has the wrong database identity")
        if self.sql(
            self.primary_id,
            f"ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 ({STANDBY_NAME})';\nSELECT pg_reload_conf();",
        ) != "t":
            raise RuntimeError("primary did not reload synchronous replication settings")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.sync_state() is not None:
                return
            time.sleep(0.1)
        raise RuntimeError("the named PostgreSQL standby did not become synchronous")

    def sync_state(self):
        result = self.sql(self.primary_id, f"""
            SELECT jsonb_build_object(
                'application_name', application_name, 'state', state, 'sync_state', sync_state,
                'synchronous_commit', current_setting('synchronous_commit'),
                'synchronous_standby_names', current_setting('synchronous_standby_names'),
                'fsync', current_setting('fsync'), 'replay_lsn', replay_lsn::text)
            FROM pg_stat_replication
            WHERE application_name = '{STANDBY_NAME}';
        """).splitlines()
        if len(result) != 1:
            return None
        state = json.loads(result[0])
        expected = {
            "application_name": STANDBY_NAME, "state": "streaming", "sync_state": "sync",
            "synchronous_commit": "remote_apply", "fsync": "on",
            "synchronous_standby_names": f"FIRST 1 ({STANDBY_NAME})",
        }
        if state["replay_lsn"] and all(state.get(key) == value for key, value in expected.items()):
            return state
        return None

    def assert_replayed(self, intent_sha256):
        if self._promoted or not SHA256.fullmatch(intent_sha256):
            raise RuntimeError("a valid original intent is required before promotion")
        state = self.sync_state()
        if state is None:
            raise RuntimeError("refusing failover without a synchronous remote_apply standby")
        statement = f"""
            SELECT jsonb_build_object(
                'source_id', f.source_id, 'intent_sha256', c.intent_sha256, 'revision', c.revision,
                'label', c.label, 'request_sha256', o.request_sha256,
                'tenant', o.tenant, 'operation_id', o.operation_id)
            FROM ow_history.fixture f
            JOIN ow_history.changes c ON c.intent_sha256 = '{intent_sha256}'
            JOIN ow_history.idempotent_operations o ON o.revision = c.revision
            WHERE f.singleton;
        """
        primary = self.sql(self.primary_id, statement)
        standby = self.sql(self.standby_id, statement)
        if not primary or not standby or json.loads(primary) != json.loads(standby):
            raise RuntimeError("the commit and its business key are absent from the standby")
        original = json.loads(primary)
        replay = json.loads(self.sql(self.standby_id, """
            SELECT jsonb_build_object(
                'replay_lsn', pg_last_wal_replay_lsn()::text, 'standby_fsync', current_setting('fsync'))
            WHERE pg_is_in_recovery();
        """))
        if (original["source_id"] != self.source_id or replay["standby_fsync"] != "on"
                or not re.fullmatch(r"[0-9A-F]+/[0-9A-F]+", replay["replay_lsn"] or "")):
            raise RuntimeError("invalid standby replay evidence")
        self._verified_intent = intent_sha256
        return {**state, **replay, "primary": original, "standby": json.loads(standby)}

    def primary_state(self):
        fields = (
            '[{{json .Id}},{{json .Name}},{{json (index .Config.Labels "' + LABEL + '")}},'
            '{{json .HostConfig.RestartPolicy.Name}},{{json .State.Running}},'
            '{{json .State.Status}},{{json .State.ExitCode}}]'
        )
        identity, name, label, restart, running, status, exit_code = json.loads(self.docker(
            "inspect", "--type", "container", "--format", fields, self.primary_id,
            stdout=subprocess.PIPE,
        ).stdout)
        if (identity != self.primary_id or label != self.name or name != f"/{self.name}-primary"
                or restart != "no"):
            raise RuntimeError("refusing to stop a container outside the disposable fixture")
        return running, status, exit_code

    def promote(self):
        if self._promoted or self._verified_intent is None:
            raise RuntimeError("promotion requires a verified committed operation on the standby")
        self.assert_replayed(self._verified_intent)
        previous_timeline = int(self.sql(self.primary_id, "SELECT timeline_id FROM pg_control_checkpoint();"))
        running, _, _ = self.primary_state()
        if not running:
            raise RuntimeError("the fixture's original primary is already stopped")
        self.docker("kill", "--signal", "KILL", self.primary_id, stdout=subprocess.DEVNULL)
        running, status, exit_code = self.primary_state()
        if running or status != "exited" or exit_code != 137:
            raise RuntimeError("the previous PostgreSQL primary is not fenced")
        if self.sql(self.standby_id, "SELECT pg_promote(true, 20);") != "t":
            raise RuntimeError("the PostgreSQL standby did not promote")
        promotion = json.loads(self.sql(self.standby_id, """
            SELECT jsonb_build_object(
                'standby_in_recovery', pg_is_in_recovery(), 'transaction_read_only', current_setting('transaction_read_only'),
                'synchronous_standby_names', current_setting('synchronous_standby_names'),
                'timeline_hex', left(pg_walfile_name(pg_current_wal_lsn()), 8), 'source_id', source_id)
            FROM ow_history.fixture WHERE singleton;
        """))
        timeline = int(promotion.pop("timeline_hex"), 16)
        if (promotion["standby_in_recovery"] or promotion["transaction_read_only"] != "off"
                or promotion["source_id"] != self.source_id or promotion["synchronous_standby_names"]
                or timeline <= previous_timeline):
            raise RuntimeError("the promoted PostgreSQL server did not become the expected writable source")
        self._promoted = True
        return {**promotion, "primary_running": running, "primary_exit_code": exit_code,
                "previous_timeline": previous_timeline, "promoted_timeline": timeline}

    def fixture_ids(self, args, names, name_field):
        rows = self.docker(
            *args, "--no-trunc", "--filter", f"label={self.label}",
            "--format", "{{.ID}}\t" + name_field, stdout=subprocess.PIPE,
        ).stdout.splitlines()
        ids = {}
        for row in rows:
            fields = row.split("\t")
            if (len(fields) != 2 or not SHA256.fullmatch(fields[0]) or fields[1] not in names
                    or fields[1] in ids):
                raise RuntimeError("could not identify the temporary PostgreSQL fixture")
            ids[fields[1]] = fields[0]
        return list(ids.values())

    def close(self):
        containers = self.fixture_ids(("ps", "--all"), {f"{self.name}-primary", f"{self.name}-standby"}, "{{.Names}}")
        if containers:
            self.docker("rm", "--force", "--volumes", *containers, stdout=subprocess.DEVNULL)
        networks = self.fixture_ids(("network", "ls"), {self.name}, "{{.Name}}")
        if networks:
            self.docker("network", "rm", networks[0], stdout=subprocess.DEVNULL)


def run(options):
    options.bin_dir = options.bin_dir.resolve()
    cluster = Cluster(options)
    try:
        cluster.start()
        load_script("failover-demo").run(options.bin_dir, options.output.resolve(), cluster)
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            cluster.close()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            if not failed:
                raise
            print("PostgreSQL failover fixture cleanup also failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--image", default=history.POSTGRES_IMAGE)
    parser.add_argument("--pull", choices=("missing", "never"), default="missing")
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
