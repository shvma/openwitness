"""Compile and verify the dedicated nftables bridge table for an OCI run."""

import copy
import hashlib
import json
import re
import uuid
from ipaddress import IPv4Address


def match(kind, field, value):
    left = {"meta": {"key": field}} if kind == "meta" else {
        "payload": {"protocol": kind, "field": field},
    }
    return {"match": {"op": "==", "left": left, "right": value}}


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def table_layout(table, bridge, peer_ip, peer_mac, policy):
    table_ref = {"family": "bridge", "table": table}
    objects = [{"table": {"family": "bridge", "name": table}}]
    counters = []
    hooks = ("forward", "input", "output")
    for hook in hooks:
        objects.append({"chain": {
            **table_ref, "name": hook, "type": "filter",
            "hook": hook, "prio": -150, "policy": "accept",
        }})

    def rule(chain, field, checks, verdict, counter):
        objects.append({"rule": {
            **table_ref, "chain": chain,
            "expr": [
                match("meta", field, bridge), *checks,
                {"counter": {"packets": 0, "bytes": 0}}, {verdict: None},
            ],
        }})
        counters.append(counter)

    rule("forward", "ibrname", [match("ether", "type", "arp")], "accept", "arp_packets")
    for entry in policy["rules"]:
        address = peer_ip if entry["address"] == "peer" else str(IPv4Address(entry["address"]))
        if address != peer_ip:
            raise ValueError("egress rule address does not match the inspected peer")
        for side, port, label in (
            ("daddr", "dport", "allowed_egress_packets"),
            ("saddr", "sport", "allowed_peer_packets"),
        ):
            rule("forward", "ibrname", [
                match("ether", side, peer_mac), match("ip", side, address),
                match(entry["protocol"], port, entry["port"]),
            ], "accept", label)
    rule("forward", "ibrname", [], "drop", "dropped_forward_packets")
    rule("input", "ibrname", [], "drop", "dropped_host_packets")
    rule("output", "obrname", [], "drop", "dropped_host_packets")
    return objects, counters


def verify_table(document, expected, labels, counter_names=None):
    if set(document) != {"nftables"} or not isinstance(document["nftables"], list):
        raise ValueError("invalid nftables readback")
    objects = []
    handles = []
    counts = []
    for item in copy.deepcopy(document["nftables"]):
        if not isinstance(item, dict) or len(item) != 1:
            raise ValueError("invalid nftables object")
        kind, fields = next(iter(item.items()))
        if kind == "metainfo":
            continue
        if kind not in {"table", "chain", "rule"} or not isinstance(fields, dict):
            raise ValueError("unexpected nftables object")
        handle = fields.pop("handle", None)
        if type(handle) is not int or handle <= 0:
            raise ValueError("nftables object has no valid kernel handle")
        handles.append(handle)
        if kind == "rule":
            expressions = fields.get("expr", [])
            for expression in expressions:
                if "counter" not in expression:
                    continue
                counter = expression["counter"]
                if not isinstance(counter, dict) or set(counter) != {"packets", "bytes"} or any(
                    type(value) is not int or value < 0 for value in counter.values()
                ):
                    raise ValueError("invalid nftables counters")
                counts.append(counter["packets"])
                expression["counter"] = {"packets": 0, "bytes": 0}
        objects.append(item)
    if canonical(objects) != canonical(expected) or len(counts) != len(labels):
        raise ValueError("active nftables policy differs from the expected bridge policy")
    counters = dict.fromkeys(counter_names or (
        "arp_packets", "allowed_egress_packets", "allowed_peer_packets",
        "dropped_forward_packets", "dropped_host_packets",
    ), 0)
    for label, count in zip(labels, counts):
        counters[label] += count
    return handles, counts, counters


def create_nft_helper(network, helper, network_mode, name, *args, entrypoint="/usr/sbin/nft"):
    controller = network.controller
    identifier = controller.checked_id(controller.engine(
        "container", "create", "--pull", "never", "--platform", network.image["platform"],
        "--name", name, "--label", f"{network.label}={network.session}",
        "--network", network_mode, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
        "--security-opt", "no-new-privileges=true", "--read-only", "--user", "0:0",
        "--pids-limit", "32", "--memory", "64m", "--log-driver", "none", "--no-healthcheck",
        "--interactive", "--entrypoint", entrypoint, "--", helper, *args, capture=True,
    ))
    [inspect] = json.loads(controller.engine("container", "inspect", identifier, capture=True))
    descriptor = inspect["ImageManifestDescriptor"]
    host = inspect["HostConfig"]
    if not (
        inspect["Id"] == identifier and inspect["State"]["Status"] == "created"
        and descriptor["digest"] == helper and descriptor["mediaType"] in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
        and inspect["Path"] == entrypoint and inspect["Args"] == list(map(str, args))
        and host["NetworkMode"] == network_mode and host["CapDrop"] == ["ALL"]
        and host["CapAdd"] == ["CAP_NET_ADMIN"] and not host["Privileged"] and not inspect["Mounts"]
        and host["ReadonlyRootfs"] is True and host["SecurityOpt"] == ["no-new-privileges=true"]
        and inspect["Config"]["User"] == "0:0"
    ):
        raise ValueError("Docker did not confirm the pinned nftables helper")
    return identifier


def run_nft_helper(network, helper, network_mode, *args, entrypoint="/usr/sbin/nft", input_data=None):
    controller = network.controller
    name = f"ow-nft-{network.session}-{uuid.uuid4().hex[:8]}"
    identifier = None
    completed = False
    try:
        identifier = create_nft_helper(network, helper, network_mode, name, *args, entrypoint=entrypoint)
        result = controller.engine(
            "container", "start", "--attach", "--interactive", identifier,
            capture=True, input_data=input_data,
        )
        completed = True
        return result
    finally:
        controller.remove_firewall_helper(identifier, name, network.session, failed=not completed)


class EgressFirewall:
    def __init__(self, network, peer_mac, policy):
        self.network = network
        self.controller = network.controller
        self.helper = self.controller.options.acl_helper
        self.bridge = f"br-{network.id[:12]}"
        self.table = f"ow_egress_{network.id[:20]}"
        self.peer_mac = peer_mac
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", peer_mac):
            raise ValueError("Docker did not report a canonical peer MAC")
        self.policy = policy
        self.expected, self.labels = table_layout(
            self.table, self.bridge, str(network.peer_address), peer_mac, policy,
        )
        self.installed = False
        self.initial = None
        self.latest = None
        self.verified_after_start = False

    def command(self, *args, entrypoint="/usr/sbin/nft", input_data=None):
        return run_nft_helper(
            self.network, self.helper, "host", *args, entrypoint=entrypoint, input_data=input_data,
        )

    def verify(self, *, after_start=False):
        result = self.command("-j", "list", "table", "bridge", self.table)
        snapshot = verify_table(json.loads(result), self.expected, self.labels)
        handles, counts, _ = snapshot
        if self.initial is not None and (
            handles != self.initial[0] or len(counts) != len(self.latest[1]) or any(
                current < previous for current, previous in zip(counts, self.latest[1])
            )
        ):
            raise ValueError("the installed nftables table changed or counters regressed")
        if self.initial is None:
            self.initial = snapshot
        self.latest = snapshot
        self.verified_after_start |= after_start

    def install(self):
        self.command("test", "-d", f"/sys/class/net/{self.bridge}/bridge", entrypoint="/bin/busybox")
        tables = json.loads(self.command("-j", "list", "tables"))["nftables"]
        if any(item.get("table", {}).get("name") == self.table for item in tables):
            raise ValueError("an nftables table already uses this run's name")
        first, *rules = self.expected
        commands = canonical({"nftables": [{"create": first}, *({"add": item} for item in rules)]})
        self.installed = True  # Cleanup also covers an interrupted CLI after a committed transaction.
        self.command("-j", "-f", "-", input_data=commands)
        self.verify()

    def report(self):
        return {
            "policy": self.policy, "helper_digest": self.helper,
            "table": self.table, "bridge": self.bridge, "peer_mac": self.peer_mac,
            "layout_sha256": hashlib.sha256(canonical(self.expected)).hexdigest(),
            "verified_after_start": self.verified_after_start, "counters": self.latest[2],
            "handles": self.latest[0], "rule_packets": self.latest[1],
        }

    def cleanup(self):
        if self.installed:
            self.command("destroy", "table", "bridge", self.table)
