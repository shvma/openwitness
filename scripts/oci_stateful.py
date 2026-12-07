"""Install and verify connection tracking policy inside a trusted service namespace."""

import hashlib
import json
import re
from ipaddress import IPv4Address
from pathlib import Path

import oci_firewall
from oci_firewall import canonical, match, run_nft_helper, verify_table
from oci_watch import WatchViolation


POLICY_MARK = 0x4F575346
COUNTER_NAMES = (
    "loopback_packets",
    "allowed_original_packets",
    "allowed_reply_packets",
    "dropped_input_packets",
    "dropped_output_packets",
)


def compiler_digest():
    digest = hashlib.sha256(b"openwitness.stateful-nft-compiler/v1\0")
    for source in (oci_firewall.__file__, __file__):
        digest.update(hashlib.sha256(Path(source).read_bytes()).digest())
    return f"sha256:{digest.hexdigest()}"


STATEFUL_COMPILER_DIGEST = compiler_digest()


def conntrack(field, value, operator="=="):
    return {"match": {"op": operator, "left": {"ct": {"key": field}}, "right": value}}


# Only initial SYN packets may open a TCP flow. Linux conntrack can otherwise
# pick up previously untracked TCP traffic in the middle of a connection.
INITIAL_TCP = {"match": {
    "op": "==",
    "left": {"&": [
        {"payload": {"protocol": "tcp", "field": "flags"}},
        {"|": ["fin", "syn", "rst", "ack"]},
    ]},
    "right": "syn",
}}


def stateful_layout(table, address, rules):
    address = str(IPv4Address(address))
    references = {"family": "inet", "table": table}
    objects = [{"table": {"family": "inet", "name": table}}]
    chains = ("input", "output")
    pending = {chain: [] for chain in chains}
    allowed = set()

    def rule(chain, expressions, verdict, counter):
        pending[chain].append(({"rule": {
            **references, "chain": chain,
            "expr": [*expressions, {"counter": {"packets": 0, "bytes": 0}}, {verdict: None}],
        }}, counter))

    for chain in chains:
        objects.append({"chain": {
            **references, "name": chain, "type": "filter",
            "hook": chain, "prio": 0, "policy": "drop",
        }})

    rule("input", [match("meta", "iifname", "lo")], "accept", "loopback_packets")
    rule("output", [match("meta", "oifname", "lo")], "accept", "loopback_packets")
    for entry in rules:
        protocol, port = entry["protocol"], entry["port"]
        if (
            protocol not in {"tcp", "udp"} or type(port) is not int or not 1 <= port <= 65535
            or (protocol, port) in allowed
        ):
            raise ValueError("invalid or duplicate stateful service rule")
        allowed.add((protocol, port))
        original = [
            match("ip", "daddr", address), match(protocol, "dport", port),
            conntrack("direction", "original"),
        ]
        new_flow = [*original, conntrack("state", "new", "in")]
        if protocol == "tcp":
            new_flow.append(INITIAL_TCP)
        new_flow.append({"mangle": {"key": {"ct": {"key": "mark"}}, "value": POLICY_MARK}})
        rule("input", new_flow, "accept", "allowed_original_packets")
        marked_established = [
            conntrack("state", "established", "in"), conntrack("mark", POLICY_MARK),
        ]
        rule("input", [*original, *marked_established], "accept", "allowed_original_packets")
        rule("output", [
            match("ip", "saddr", address), match(protocol, "sport", port),
            conntrack("direction", "reply"), *marked_established,
        ], "accept", "allowed_reply_packets")

    rule("input", [], "drop", "dropped_input_packets")
    rule("output", [], "drop", "dropped_output_packets")
    labels = []
    for chain in chains:
        for object_, label in pending[chain]:
            objects.append(object_)
            labels.append(label)
    return objects, labels


class StatefulPeerFirewall:
    def __init__(self, network, peer_id, peer_address, rules):
        if not re.fullmatch(r"[0-9a-f]{64}", peer_id):
            raise ValueError("stateful policy requires a full service container ID")
        self.network = network
        self.helper = network.controller.options.acl_helper
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.helper):
            raise ValueError("stateful policy requires a pinned nftables helper")
        self.peer_id = peer_id
        self.peer_address = str(IPv4Address(peer_address))
        self.table = f"ow_stateful_{peer_id[:20]}"
        self.expected, self.labels = stateful_layout(self.table, self.peer_address, rules)
        self.layout_sha256 = hashlib.sha256(canonical(self.expected)).hexdigest()
        self.peer_started_at = None
        self.peer_endpoint_id = None
        self.initial = None
        self.latest = None
        self.verified_after_start = False

    def verify_namespace_owner(self):
        [actual] = json.loads(self.network.controller.engine(
            "container", "inspect", self.peer_id, capture=True,
        ))
        self.check_namespace_owner(actual)

    def check_namespace_owner(self, actual):
        state = actual["State"]
        started_at = state["StartedAt"]
        if actual["Id"] != self.peer_id:
            raise ValueError("Docker reported a different stateful service")
        if self.peer_started_at is not None and started_at != self.peer_started_at:
            raise WatchViolation("service_restarted", f"stateful service {self.peer_id} restarted")
        if state["Running"] is not True or state["Paused"] or state["Restarting"]:
            raise WatchViolation("service_unavailable", f"stateful service {self.peer_id} is unavailable")
        [endpoint] = actual["NetworkSettings"]["Networks"].values()
        endpoint_id = endpoint["EndpointID"]
        if not (
            isinstance(started_at, str) and started_at and not started_at.startswith("0001-")
            and isinstance(endpoint_id, str) and re.fullmatch(r"[0-9a-f]{64}", endpoint_id)
            and endpoint["NetworkID"] == self.network.id
            and endpoint["IPAddress"] == self.peer_address
        ):
            raise ValueError("the service no longer owns its approved network namespace")
        if self.peer_endpoint_id is not None and endpoint_id != self.peer_endpoint_id:
            raise ValueError("the stateful service changed its bridge endpoint")
        self.peer_started_at = started_at
        self.peer_endpoint_id = endpoint_id

    def command(self, *args, input_data=None):
        self.verify_namespace_owner()
        result = run_nft_helper(
            self.network, self.helper, f"container:{self.peer_id}", *args, input_data=input_data,
        )
        self.verify_namespace_owner()
        return result

    def install(self):
        tables = json.loads(self.command("-j", "list", "tables"))["nftables"]
        if any(item.get("table", {}).get("name") == self.table for item in tables):
            raise ValueError("a stateful table already uses this service's name")
        first, *rules = self.expected
        transaction = canonical({"nftables": [
            {"create": first}, *({"add": item} for item in rules),
        ]})
        self.command("-j", "-f", "-", input_data=transaction)
        self.verify()

    def verify(self, *, after_start=False):
        actual = json.loads(self.command("-j", "list", "table", "inet", self.table))
        try:
            snapshot = verify_table(actual, self.expected, self.labels, counter_names=COUNTER_NAMES)
        except ValueError as error:
            raise WatchViolation("rules_changed", f"service {self.peer_id} {error}") from error
        handles, counts, _ = snapshot
        if self.initial is not None and (
            handles != self.initial[0] or len(counts) != len(self.latest[1])
            or any(current < previous for current, previous in zip(counts, self.latest[1]))
        ):
            raise WatchViolation("rules_changed", f"service {self.peer_id} table changed or counters regressed")
        if self.initial is None:
            self.initial = snapshot
        self.latest = snapshot
        self.verified_after_start |= after_start

    def restore(self, previous):
        """Restore the original packet/counter baseline for a retained audit."""
        if (
            not isinstance(previous, dict)
            or previous.get("mode") != "inet-conntrack/v1"
            or previous.get("peer_id") != self.peer_id
            or previous.get("peer_address") != self.peer_address
            or previous.get("helper_digest") != self.helper
            or previous.get("table") != self.table
            or previous.get("layout_sha256") != self.layout_sha256
            or previous.get("verified_after_start") is not True
        ):
            raise ValueError("runtime report does not match the pinned stateful rules")
        started_at = previous.get("peer_started_at")
        endpoint_id = previous.get("peer_endpoint_id")
        handles = previous.get("handles")
        counts = previous.get("rule_packets")
        if (
            not isinstance(started_at, str) or not started_at or started_at.startswith("0001-")
            or not isinstance(endpoint_id, str) or not re.fullmatch(r"[0-9a-f]{64}", endpoint_id)
            or not isinstance(handles, list) or len(handles) != len(self.expected)
            or any(type(value) is not int or value <= 0 for value in handles)
            or not isinstance(counts, list) or len(counts) != len(self.labels)
            or any(type(value) is not int or value < 0 for value in counts)
        ):
            raise ValueError("runtime report has an invalid stateful audit baseline")
        self.peer_started_at = started_at
        self.peer_endpoint_id = endpoint_id
        self.initial = self.latest = (handles.copy(), counts.copy(), None)

    def report(self):
        handles, counts, counters = self.latest
        return {
            "mode": "inet-conntrack/v1",
            "peer_id": self.peer_id,
            "peer_address": self.peer_address,
            "peer_started_at": self.peer_started_at,
            "peer_endpoint_id": self.peer_endpoint_id,
            "helper_digest": self.helper,
            "table": self.table,
            "layout_sha256": self.layout_sha256,
            "verified_after_start": self.verified_after_start,
            "counters": counters,
            "handles": handles,
            "rule_packets": counts,
        }
