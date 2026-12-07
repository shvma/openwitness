"""Reconcile abandoned stateful pilot sessions without resuming their workloads."""

import fcntl
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager, suppress
from pathlib import Path


SESSION_LABEL = "org.openwitness.pilot-session"
SCHEMA = "openwitness.oci-recovery/v1"
MAX_JOURNAL = 16384
SESSION = re.compile(r"[0-9a-f]{32}")
OBJECT_ID = re.compile(r"[0-9a-f]{64}")
ENGINE_ID = re.compile(r"[A-Za-z0-9:-]{8,128}")


def private(metadata, predicate):
    return predicate(metadata.st_mode) and metadata.st_uid == os.geteuid() and not (metadata.st_mode & 0o077)


def mutates(args):
    return args[:2] in (
        ("container", "create"), ("container", "start"), ("container", "rm"),
        ("network", "create"), ("network", "rm"),
    )


def guarded_cli(command, timeout):
    return [sys.executable, Path(__file__).resolve(), str(timeout), *command]


def run_guard():
    def interrupted(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        return subprocess.run(sys.argv[2:], timeout=float(sys.argv[1]), check=False).returncode
    except subprocess.TimeoutExpired:
        return 124
    except KeyboardInterrupt:
        return 130


def engine_identity(engine):
    value = engine("info", "--format", "{{.ID}}", capture=True).decode("ascii").strip()
    if not ENGINE_ID.fullmatch(value):
        raise ValueError("Docker did not provide a stable engine ID")
    return value


class RecoveryStore:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        if not private(os.fstat(self.fd), stat.S_ISDIR):
            os.close(self.fd)
            raise ValueError("recovery directory must be private and owned by the operator")
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def sessions(self):
        return sorted(
            name[:-5] for name in os.listdir(self.fd)
            if name.endswith(".json") and SESSION.fullmatch(name[:-5])
        )

    def verify_lock(self, name, owned):
        separate = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        try:
            actual = os.fstat(separate)
            if (actual.st_dev, actual.st_ino) != (owned.st_dev, owned.st_ino):
                raise ValueError("recovery lock file changed")
            try:
                fcntl.flock(separate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            raise ValueError("recovery filesystem did not enforce an exclusive lock")
        finally:
            os.close(separate)

    @contextmanager
    def lock(self, session, *, create=False):
        if not SESSION.fullmatch(session):
            raise ValueError("invalid recovery session")
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        name = session + ".lock"
        fd = os.open(name, flags, 0o600, dir_fd=self.fd)
        try:
            metadata = os.fstat(fd)
            if not private(metadata, stat.S_ISREG) or metadata.st_nlink != 1:
                raise ValueError("recovery lock must be a private regular file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield None
            else:
                self.verify_lock(name, metadata)
                # Close without LOCK_UN. An in-flight Docker CLI can own a duplicate.
                yield fd
        finally:
            os.close(fd)

    def read(self, session):
        fd = os.open(session + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        with os.fdopen(fd, "rb") as source:
            metadata = os.fstat(source.fileno())
            if not private(metadata, stat.S_ISREG) or metadata.st_nlink != 1:
                raise ValueError("recovery journal must be a private regular file")
            raw = source.read(MAX_JOURNAL + 1)
        if len(raw) > MAX_JOURNAL:
            raise ValueError("recovery journal is too large")
        record = json.loads(raw, object_pairs_hook=unique_fields)
        if not isinstance(record, dict) or set(record) != {
            "schema", "session", "endpoint", "engine_id", "state", "workload_id",
        } or not (
            record["schema"] == SCHEMA and record["session"] == session
            and isinstance(record["endpoint"], str) and record["endpoint"].startswith("unix:///")
            and isinstance(record["engine_id"], str) and ENGINE_ID.fullmatch(record["engine_id"])
            and record["state"] in ("pending", "closed")
            and (record["workload_id"] is None or (
                isinstance(record["workload_id"], str) and OBJECT_ID.fullmatch(record["workload_id"])
            ))
        ):
            raise ValueError("invalid recovery journal")
        return record

    def write(self, record):
        session = record["session"]
        tmp = f".{session}.{uuid.uuid4().hex}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(record, output)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(tmp, session + ".json", src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=self.fd)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate recovery journal field")
        result[key] = value
    return result


class RecoverySession:
    def __init__(self, store, session, fd, endpoint, engine):
        self.store = store
        self.fd = fd
        self.record = {
            "schema": SCHEMA, "session": session, "endpoint": endpoint,
            "engine_id": engine_identity(engine), "state": "pending", "workload_id": None,
        }
        self.store.write(self.record)

    def workload(self, identifier):
        self.record["workload_id"] = identifier
        self.store.write(self.record)

class EngineMismatch(ValueError):
    """A Docker endpoint no longer matches an existing recovery intent."""


def check_engine(record, endpoint, engine):
    if record["endpoint"] != endpoint or engine_identity(engine) != record["engine_id"]:
        raise EngineMismatch("recovery journal belongs to a different Docker endpoint or engine")


def list_objects(engine, kind, *filters):
    options = ["--all"] if kind == "container" else []
    for entry in filters:
        options.extend(["--filter", entry])
    ids = engine(kind, "ls", "--quiet", "--no-trunc", *options, capture=True).decode("ascii").split()
    if len(set(ids)) != len(ids) or any(not OBJECT_ID.fullmatch(value) for value in ids):
        raise ValueError("Docker returned invalid recovery object IDs")
    return ids


def inventory_sessions(engine):
    sessions = set()
    label = '{{json (.Label "' + SESSION_LABEL + '")}}'
    for kind in ("container", "network"):
        options = ["--all"] if kind == "container" else []
        rows = engine(kind, "ls", *options, "--filter", f"label={SESSION_LABEL}",
                      "--format", label, capture=True)
        for line in rows.splitlines():
            session = json.loads(line)
            if not isinstance(session, str):
                raise ValueError("Docker returned an invalid session label")
            if SESSION.fullmatch(session):
                sessions.add(session)
    return sessions


def named_objects(engine, kind, session):
    names = {}
    for identifier in list_objects(engine, kind, f"label={SESSION_LABEL}={session}"):
        [item] = json.loads(engine(kind, "inspect", identifier, capture=True))
        labels = item["Config"]["Labels"] if kind == "container" else item["Labels"]
        name = item["Name"]
        if not (
            item["Id"] == identifier and isinstance(labels, dict) and labels.get(SESSION_LABEL) == session
            and isinstance(name, str) and (kind == "network" or name.startswith("/"))
        ):
            raise ValueError("Docker recovery object ownership changed")
        if kind == "container":
            name = name[1:]
        if name in names:
            raise ValueError("Docker returned duplicate recovery object names")
        names[name] = identifier
    return names


def settle(store, record, endpoint, engine):
    check_engine(record, endpoint, engine)
    session = record["session"]
    workload_name = f"ow-oci-{session}"
    names = named_objects(engine, "container", session)
    workload = names.get(workload_name)
    recorded = record["workload_id"]
    if recorded and workload and workload != recorded:
        raise ValueError("session workload no longer matches the recorded identity")
    if recorded and recorded in names.values():
        workload = recorded
    elif recorded and list_objects(engine, "container", f"id={recorded}"):
        raise ValueError("recorded workload no longer has the session label")
    if workload:
        check_engine(record, endpoint, engine)
        engine("container", "rm", "--force", "--volumes", workload, capture=True)
    check_engine(record, endpoint, engine)
    names = named_objects(engine, "container", session)
    if workload_name in names or (
        (known := recorded or workload) and list_objects(engine, "container", f"id={known}")
    ):
        raise ValueError("session workload removal is unconfirmed")

    helpers = re.compile(rf"ow-(?:nft-{session}-[0-9a-f]{{8}}|monitor-{session}-[0-9a-f]{{10}})")
    services = re.compile(rf"ow-svc-{session}-[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
    if any(not (helpers.fullmatch(name) or services.fullmatch(name)) for name in names):
        raise ValueError("unrecognized labeled recovery container")
    for name in sorted(names, key=lambda name: (not helpers.fullmatch(name), name)):
        check_engine(record, endpoint, engine)
        engine("container", "rm", "--force", "--volumes", names[name], capture=True)
    if list_objects(engine, "container", f"label={SESSION_LABEL}={session}"):
        raise ValueError("session container removal is unconfirmed")
    networks = named_objects(engine, "network", session)
    if set(networks) - {f"ow-net-{session}"}:
        raise ValueError("unrecognized labeled recovery network")
    for identifier in networks.values():
        check_engine(record, endpoint, engine)
        engine("network", "rm", identifier, capture=True)
    if list_objects(engine, "network", f"label={SESSION_LABEL}={session}"):
        raise ValueError("session network removal is unconfirmed")
    check_engine(record, endpoint, engine)
    record["state"] = "closed"
    store.write(record)


def recover(options, endpoint, engine_for, errors, publish):
    with RecoveryStore(options.recovery_dir) as store:
        previous = {}
        while True:
            pending = False
            current = {}
            inventory = None
            inventory_error = None
            for session in store.sessions():
                try:
                    with store.lock(session) as fd:
                        if fd is None:
                            status, reason = "busy", None
                        else:
                            record = store.read(session)
                            reason = None
                            if record["state"] == "pending":
                                settle(store, record, endpoint, engine_for(fd))
                            elif record["endpoint"] == endpoint:
                                # Inventory is a hint. Settle re-reads the exact
                                # label, IDs and engine with this session locked.
                                if inventory is None and inventory_error is None:
                                    try:
                                        inventory = inventory_sessions(engine_for(None))
                                    except errors as error:
                                        inventory_error = str(error)
                                if inventory_error is not None:
                                    raise ValueError(f"closed session inventory: {inventory_error}")
                                if session in inventory:
                                    settle(store, record, endpoint, engine_for(fd))
                                    reason = "closed session reconciled again"
                            status = "closed"
                except errors as error:
                    pending = True
                    status, reason = "pending", str(error)
                result = {"session": session, "status": status, "reason": reason}
                if not options.follow or previous.get(session) != result:
                    publish(result)
                current[session] = result
            if not options.follow:
                return 2 if pending else 0
            previous = current
            time.sleep(options.interval)


if __name__ == "__main__":
    sys.exit(run_guard())
