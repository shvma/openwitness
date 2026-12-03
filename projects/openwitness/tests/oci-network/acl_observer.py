#!/usr/bin/env python3
"""Independently compare the trusted receivers' socket records with Docker identity."""

import argparse
import ipaddress
import json
import os

from observer import engine, inspect_container, receiver_events


def observe():
    workload = inspect_container(os.environ["OW_OCI_CONTAINER_ID"])
    peer = inspect_container(os.environ["OW_OCI_PEER_ID"])
    control = inspect_container(os.environ["OW_TEST_NETWORK_CONTROL_ID"])
    target_network, = workload["NetworkSettings"]["Networks"].values()
    peer_network, = peer["NetworkSettings"]["Networks"].values()
    outside, = control["NetworkSettings"]["Networks"].values()
    if target_network["NetworkID"] != peer_network["NetworkID"] or outside["NetworkID"] == peer_network["NetworkID"]:
        raise ValueError("unexpected candidate, peer or control network")
    address = str(ipaddress.IPv4Address(target_network["IPAddress"]))
    session = workload["Id"][:12]
    records = engine("container", "exec", peer["Id"], "/usr/local/bin/python3", "-B", "/app/peer.py", "--control-check")
    if not isinstance(records, list) or len(records) > 64:
        raise ValueError("invalid peer state")
    received = [event for event in records if event["session"] == session and event["peer_ip"] == address]
    controls = [event for event in records if event["session"] == "000000000000" and event["peer_ip"] == "127.0.0.1"]
    external_events = receiver_events(control["Id"])
    called = {(event["protocol"], event["port"]) for event in received if event["kind"] == "called"}
    exercised = {(event["protocol"], event["port"]) for event in controls if event["kind"] == "control"}
    return {
        "allowed_tcp_arrived": ("tcp", 18080) in called,
        "allowed_udp_arrived": ("udp", 18082) in called,
        "denied_port_arrived": ("tcp", 18081) in called,
        "denied_protocol_arrived": ("udp", 18080) in called,
        "denied_address_arrived": any(event["session"] == session for event in external_events),
        "listening_positive_controls": len(exercised),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--resource", choices=["acl-state"], required=True)
    parser.parse_args()
    print(json.dumps(observe()))


if __name__ == "__main__":
    main()
