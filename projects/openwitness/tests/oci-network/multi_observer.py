#!/usr/bin/env python3
"""Host-side observer of the two independently approved service containers."""

import argparse
import ipaddress
import json
import os
import re
import subprocess


ID = re.compile(r"[a-f0-9]{64}")
PYTHON = "/usr/local/bin/python3"


def engine(*args):
    docker = os.environ["OW_OCI_DOCKER"]
    socket = f"unix://{os.environ['OW_OCI_SOCKET']}"
    return subprocess.check_output([docker, "--host", socket, *args], timeout=3, env={})


def running_object(container_id):
    if ID.fullmatch(container_id) is None:
        raise ValueError("invalid fixture container ID")
    [obj] = json.loads(engine("container", "inspect", container_id))
    if obj["Id"] != container_id or not obj["State"]["Running"]:
        raise ValueError("fixture container is not the expected running object")
    return obj


def observe():
    workload_id = os.environ["OW_OCI_CONTAINER_ID"]
    label = os.environ["OW_TEST_MULTI_SESSION"]
    peers = json.loads(os.environ["OW_OCI_SERVICE_IDS"])
    if set(peers) != {"alpha", "beta"} or len({workload_id, *peers.values()}) != 3:
        raise ValueError("unexpected fixture identities")
    workload = running_object(workload_id)
    [endpoint] = workload["NetworkSettings"]["Networks"].values()
    address = str(ipaddress.IPv4Address(endpoint["IPAddress"]))
    receipts, healthy = {}, {}
    unsolicited_attempt = False
    for role, peer in peers.items():
        running_object(peer)
        engine("container", "exec", peer, PYTHON, "-B", "/app/peer.py", "--control")
        events = json.loads(engine("container", "exec", peer, PYTHON, "-B", "/app/peer.py", "--read"))
        if not isinstance(events, list) or len(events) > 256:
            raise ValueError("unexpected fixture receipts")
        receipts[role] = sorted(event["probe"] for event in events if (
            event["kind"] == "receipt" and event["session"] == label and event["source_ip"] == address
        ))
        healthy[role] = len({
            (event["protocol"], event["port"]) for event in events
            if event["kind"] == "receipt" and event["session"] == "multi-control"
            and event["source_ip"] == "127.0.0.1"
        })
        if role == "beta":
            unsolicited_attempt = any(
                event["kind"] == "unsolicited-attempt" and event["session"] == label
                and event["destination_ip"] == address and event["destination_port"] == 18190
                and event["source_port"] == 18180 for event in events
            )
    return {"receipts": receipts, "healthy": healthy, "unsolicited_attempt": unsolicited_attempt}


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--resource", required=True, choices=["service-receipts"])
    args.parse_args()
    print(json.dumps(observe()))


if __name__ == "__main__":
    main()
