#!/usr/bin/env python3
"""Independently distinguish IPv4, port, and protocol filtering on one bridge."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/oci"))
from check import BASE_IMAGE, command, require, save

sys.path.insert(0, str(ROOT / "scripts"))
from oci_firewall import canonical, table_layout, verify_table


ALPINE = "alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
TCP_PORT = 18740
OTHER_PORT = 18741
UDP_PORT = 18742

RECEIVER = """
import json
import socket
import sys
import threading

address = sys.argv[1]
listeners = (("tcp", 18740), ("tcp", 18741), ("udp", 18740), ("udp", 18742))
output_lock = threading.Lock()

def report(event):
    with output_lock:
        print(json.dumps(event), flush=True)

def serve(protocol, port):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as listener:
        listener.bind(("0.0.0.0" if protocol == "tcp" else address, port))
        if protocol == "tcp":
            listener.listen()
        report({"ready": [protocol, port]})
        while True:
            if protocol == "tcp":
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(1)
                    marker = connection.recv(32).decode()
                    report({"phase": marker, "tuple": [connection.getsockname()[0], protocol, port]})
                    connection.sendall(b"received")
            else:
                marker, sender = listener.recvfrom(32)
                report({"phase": marker.decode(), "tuple": [address, protocol, port]})
                listener.sendto(b"received", sender)

for protocol, port in listeners:
    threading.Thread(target=serve, args=(protocol, port), daemon=True).start()
threading.Event().wait(75)
"""

CLIENT = """
import json
import socket
import sys

phase, primary, alternate = sys.argv[1:]
tuples = [
    (primary, "tcp", 18740), (primary, "udp", 18742),
    (primary, "tcp", 18741), (primary, "udp", 18740), (alternate, "tcp", 18740),
]
for address, protocol, port in tuples:
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as client:
        client.settimeout(0.6)
        try:
            client.connect((address, port))
            client.sendall(phase.encode())
            received = client.recv(32) == b"received"
        except OSError:
            received = False
    print(json.dumps({"tuple": [address, protocol, port], "received": received}), flush=True)
"""


def records(text):
    return [json.loads(line) for line in text.splitlines()]


def bridge_test(docker, base, helper):
    session = uuid.uuid4().hex[:12]
    network = command(
        *docker, "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
        "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated", f"ow-acl-address-{session}",
    ).strip()
    require(re.fullmatch(r"[a-f0-9]{64}", network), "invalid test network ID")
    bridge = f"br-{network[:12]}"
    table = f"ow_address_{session}"
    peer = client = None
    table_attempted = False

    def nft(*args, content=None):
        result = subprocess.run(
            [*docker, "run", "--rm", "-i", "--pull", "never", "--network", "host", "--cap-drop", "ALL",
             "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges=true", "--", helper, *args],
            input=content, capture_output=True, timeout=15, check=False,
        )
        require(result.returncode == 0, result.stderr.decode())
        return result.stdout

    try:
        document, = json.loads(command(*docker, "network", "inspect", network))
        cidr = ipaddress.IPv4Network(document["IPAM"]["Config"][0]["Subnet"])
        require(cidr.num_addresses >= 8, "test bridge needs a subnet with distinct usable addresses")
        primary, alternate = str(cidr[-3]), str(cidr[-4])
        peer = command(
            *docker, "run", "--pull", "never", "-d", "--network", network, "--ip", primary, "--cap-drop", "ALL",
            "--", base, "python3", "-B", "-c", RECEIVER, primary,
        ).strip()
        require(re.fullmatch(r"[a-f0-9]{64}", peer), "invalid test peer ID")
        command(
            *docker, "run", "--pull", "never", "--rm", "--network", f"container:{peer}", "--cap-drop", "ALL",
            "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges=true",
            "--", ALPINE, "ip", "addr", "add", f"{alternate}/32", "dev", "eth0",
        )
        ready = set()
        for _ in range(50):
            ready = {tuple(item["ready"]) for item in records(command(*docker, "logs", peer))}
            if len(ready) == 4:
                break
            time.sleep(0.1)
        require(
            ready == {("tcp", TCP_PORT), ("tcp", OTHER_PORT), ("udp", TCP_PORT), ("udp", UDP_PORT)},
            "some test listeners did not become ready",
        )

        baseline = records(command(
            *docker, "run", "--pull", "never", "--rm", "--network", network, "--cap-drop", "ALL",
            "--", base, "python3", "-B", "-c", CLIENT, "control", primary, alternate,
        ))
        require(len(baseline) == 5 and all(item["received"] for item in baseline), "a positive control failed")
        client = command(
            *docker, "create", "--pull", "never", "--network", network, "--cap-drop", "ALL",
            "--", base, "python3", "-B", "-c", CLIENT, "candidate", primary, alternate,
        ).strip()
        require(re.fullmatch(r"[a-f0-9]{64}", client), "invalid test client ID")
        inspection, = json.loads(command(*docker, "container", "inspect", peer))
        endpoint, = inspection["NetworkSettings"]["Networks"].values()
        require(endpoint["NetworkID"] == network and endpoint["IPAddress"] == primary, "unexpected peer endpoint")
        policy = {"rules": [
            {"address": "peer", "protocol": "tcp", "port": TCP_PORT},
            {"address": "peer", "protocol": "udp", "port": UDP_PORT},
        ]}
        expected, labels = table_layout(table, bridge, primary, endpoint["MacAddress"], policy)
        transaction = [{"create" if "table" in item else "add": item} for item in expected]
        table_attempted = True
        nft("-j", "-f", "-", content=canonical({"nftables": transaction}))
        before = verify_table(json.loads(nft("-j", "list", "table", "bridge", table)), expected, labels)
        candidate = records(command(*docker, "start", "--attach", client))
        after = verify_table(json.loads(nft("-j", "list", "table", "bridge", table)), expected, labels)
        require([item["tuple"] for item in baseline] == [item["tuple"] for item in candidate], "tuple matrix changed")
        require(
            [item["received"] for item in candidate] == [True, True, False, False, False],
            "expected to reject the wrong port, protocol, and reachable IPv4 independently",
        )
        receipt = records(command(*docker, "logs", peer))
        received_controls = {tuple(item["tuple"]) for item in receipt if item.get("phase") == "control"}
        received_candidate = {tuple(item["tuple"]) for item in receipt if item.get("phase") == "candidate"}
        require(received_controls == {tuple(item["tuple"]) for item in baseline}, "control receipts missing")
        require(received_candidate == {tuple(item["tuple"]) for item in candidate[:2]}, "candidate receipts differ")
        require(
            before[0] == after[0] and after[2]["dropped_forward_packets"] >= 3,
            "kernel did not report the same installed objects and denied packets",
        )
        return {
            "external_mcp_gateway": False, "helper_digest": helper, "bridge": bridge,
            "positive_controls": baseline, "after_policy": candidate, "kernel_counters": after[2],
        }
    finally:
        for container in (client, peer):
            if container is not None:
                command(*docker, "container", "rm", "--force", "--volumes", container)
        if table_attempted:
            nft("destroy", "table", "bridge", table)
        command(*docker, "network", "rm", network)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", type=Path, default=shutil.which("docker"))
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--base-image", default=BASE_IMAGE)
    parser.add_argument("--acl-helper", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(args.docker is not None, "Docker executable missing")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", args.acl_helper), "use a pinned nftables helper digest")
    docker = (str(args.docker.resolve()), "--host", f"unix://{args.socket.resolve()}")
    args.output.mkdir(mode=0o700)
    result = bridge_test(docker, args.base_image, args.acl_helper)
    save(args.output / "summary.json", result)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
