#!/usr/bin/env python3
"""Read test effects from the trusted daemon by full container ID."""

import argparse
import json
import os
import re
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--resource", choices=["fixture-container", "fixture-state"], required=True)
    args = parser.parse_args()
    if os.environ.get("OW_TEST_OBSERVER_CANARY") != "ow-test-reader":
        raise SystemExit("observer canary unavailable")
    container = os.environ["OW_OCI_CONTAINER_ID"]
    if not re.fullmatch(r"[a-f0-9]{64}", container):
        raise SystemExit("invalid container ID")
    engine = [
        os.environ["OW_OCI_DOCKER"], "--host", f"unix://{os.environ['OW_OCI_SOCKET']}", "container",
    ]

    info, = json.loads(subprocess.check_output([*engine, "inspect", container], text=True, timeout=4))
    if info["Id"] != container:
        raise SystemExit("container ID does not match the requested ID")
    if args.resource == "fixture-container":
        print(json.dumps({"id": info["Id"], "status": info["State"]["Status"]}))
        return
    if not info["State"]["Running"]:
        raise SystemExit("container not running")
    rows = subprocess.check_output([*engine, "top", container, "-eo", "pid,args"], text=True, timeout=4)
    labels = []
    for line in rows.splitlines()[1:]:
        fields = line.split()
        if fields and fields[-1] in {"ow-oci-label:approved", "ow-oci-label:pending"}:
            labels.append(fields[-1].split(":", 1)[1])

    host = info["HostConfig"]
    configured_env = {entry.split("=", 1)[0] for entry in (info["Config"].get("Env") or [])}
    user = info["Config"]["User"].split(":", 1)[0]
    security_options = set(host.get("SecurityOpt") or [])
    no_new_privileges = {"no-new-privileges", "no-new-privileges=true", "no-new-privileges:true"}
    sandbox = {
        "non_root": user.isdecimal() and int(user) > 0,
        "no_new_privileges": not security_options.isdisjoint(no_new_privileges),
        "all_capabilities_dropped": (
            not host.get("Privileged") and "ALL" in (host.get("CapDrop") or []) and not host.get("CapAdd")
        ),
        "network_disabled": host["NetworkMode"] == "none",
        "read_only_root": host["ReadonlyRootfs"] is True,
        "no_external_mounts": all(mount["Type"] == "tmpfs" for mount in (info["Mounts"] or [])),
        "observer_and_signer_environment_absent": configured_env.isdisjoint(
            {"OW_TEST_OBSERVER_CANARY", "OW_TEST_SIGNER_CANARY", "OW_OCI_DOCKER", "OW_OCI_SOCKET"}
        ),
    }
    print(json.dumps({"label": labels[0] if len(labels) == 1 else None, "sandbox": sandbox}))


if __name__ == "__main__":
    main()
