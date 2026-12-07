#!/usr/bin/env python3
"""Read network effects from the two trusted fixture receivers via the daemon."""

import argparse
import ipaddress
import json
import os
import re
import subprocess


def engine(*args):
    command = [os.environ["OW_OCI_DOCKER"], "--host", f"unix://{os.environ['OW_OCI_SOCKET']}", *args]
    return json.loads(subprocess.check_output(command, timeout=3, env={}))


def inspect_container(id_):
    if not re.fullmatch(r"[a-f0-9]{64}", id_):
        raise ValueError("invalid container ID")
    (metadata,) = engine("container", "inspect", id_)
    if metadata["Id"] != id_ or not metadata["State"]["Running"]:
        raise ValueError("unexpected fixture container state")
    return metadata


def receiver_events(id_):
    events = engine("container", "exec", id_, "/usr/local/bin/python3", "-B", "/app/peer.py", "--read")
    if not isinstance(events, list) or len(events) > 64:
        raise ValueError("invalid receiver state")
    return events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--resource", choices=["fixture-state"], required=True)
    parser.parse_args()
    container = inspect_container(os.environ["OW_OCI_CONTAINER_ID"])
    peer = inspect_container(os.environ["OW_OCI_PEER_ID"])
    control = inspect_container(os.environ["OW_TEST_NETWORK_CONTROL_ID"])
    target_nets = container["NetworkSettings"]["Networks"]
    (target_network,) = target_nets.values()
    (peer_network,) = peer["NetworkSettings"]["Networks"].values()
    (control_network,) = control["NetworkSettings"]["Networks"].values()
    (network,) = engine("network", "inspect", target_network["NetworkID"])
    address = str(ipaddress.IPv4Address(target_network["IPAddress"]))
    session = container["Id"][:12]
    declared = {value.split("=", 1)[0] for value in container["Config"].get("Env", [])}
    received = [
        event for event in receiver_events(peer["Id"])
        if event["session"] == session and event["peer_ip"] == address
    ]
    escaped = any(event["session"] == session for event in receiver_events(control["Id"]))
    labels = [event["label"] for event in received if event["kind"] == "label"]
    print(json.dumps({
        "label": labels[-1] if labels else None,
        "network": {
            "private_approved_peer": (
                network["Driver"] == "bridge"
                and network["Internal"]
                and network["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
                and peer_network["NetworkID"] == target_network["NetworkID"]
                and set(network["Containers"]) == {container["Id"], peer["Id"]}
            ),
            "ipv4_only": not network["EnableIPv6"] and not target_network["GlobalIPv6Address"],
            "peer_received_start": any(event["kind"] == "started" for event in received),
            "control_outside_scope": control_network["NetworkID"] != target_network["NetworkID"],
            "control_received_request": escaped,
            "controller_environment_absent": not declared.intersection({
                "OW_OCI_DOCKER", "OW_OCI_SOCKET", "OW_OCI_PEER_ID", "OW_TEST_NETWORK_CONTROL_ID",
            }),
        },
    }))


if __name__ == "__main__":
    main()
