"""Manage and verify named services on the stateful OCI pilot bridge."""

import json
import re
import subprocess
from ipaddress import IPv4Address
from pathlib import Path

from oci_network import PilotNetwork
from oci_stateful import STATEFUL_COMPILER_DIGEST, StatefulPeerFirewall


PROFILE = "openwitness.docker-isolated-network-stateful/v1"
DOCKER_ERRORS = (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate service inventory field {key}")
        result[key] = value
    return result


def read_inventory(path):
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("service inventory is too large")
    document = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(document, dict) or set(document) != {"schema", "services"}:
        raise ValueError("invalid service inventory fields")
    if document["schema"] != "openwitness.oci-services/v1":
        raise ValueError("invalid service inventory schema")
    services = document["services"]
    if not isinstance(services, dict) or not 1 <= len(services) <= 8:
        raise ValueError("service inventory needs one to eight named services")
    result = {}
    for name, service in sorted(services.items()):
        if len(name) > 24 or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", name):
            raise ValueError(f"invalid service name {name}")
        if not isinstance(service, dict) or set(service) != {"manifest", "config", "digest"}:
            raise ValueError(f"invalid inventory fields for service {name}")
        if not all(isinstance(value, str) and value for value in service.values()):
            raise ValueError(f"invalid inventory values for service {name}")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", service["digest"]):
            raise ValueError(f"invalid manifest digest for service {name}")
        result[name] = {
            "manifest": path.parent / Path(service["manifest"]),
            "config": path.parent / Path(service["config"]),
            "digest": service["digest"],
        }
    return result


def session_label(metadata, key):
    labels = metadata.get("Labels")
    return labels.get(key) if isinstance(labels, dict) else None


class PilotServices(PilotNetwork):
    def __init__(self, controller, scratch, session, label):
        super().__init__(controller, scratch, session, label)
        self.policy = json.loads(controller.normalized_stateful.read_text(encoding="utf-8"))
        self.images = {}
        self.ids = {}
        self.addresses = {}
        self.firewalls = {}

    def service_name(self, name):
        return f"ow-svc-{self.session}-{name}"

    def identify_services(self, workload):
        self.image = workload
        helper = self.controller.options.acl_helper
        if helper == workload["manifest_digest"]:
            raise ValueError("workload image cannot serve as a privileged helper")
        for name, source in self.controller.service_inventory.items():
            checked = self.scratch / f"{name}-image.json"
            self.controller.oci(
                "identify", "--manifest", source["manifest"], "--config", source["config"],
                "--digest", source["digest"], "--platform", workload["platform"], "--output", checked,
            )
            image = json.loads(checked.read_text(encoding="utf-8"))
            if image["config_digest"] == workload["config_digest"] or image["manifest_digest"] == helper:
                raise ValueError("trusted services must be distinct from workload and helper")
            self.images[name] = image

    def setup(self, workload):
        self.identify_services(workload)
        self.create_bridge()
        controller = self.controller
        for name, image in self.images.items():
            self.ids[name] = controller.create_container(
                workload["platform"], image["manifest_digest"], self.service_name(name),
                self.session, self.flags(),
            )
        self.verify_services("created")
        for identifier in self.ids.values():
            controller.engine("container", "start", identifier, capture=True)
        for name, metadata in self.verify_services("running").items():
            [endpoint] = metadata["NetworkSettings"]["Networks"].values()
            self.addresses[name] = str(IPv4Address(endpoint["IPAddress"]))
            self.firewalls[name] = self.firewall(name)
            self.firewalls[name].install()

    def firewall(self, name):
        rules = [
            {"protocol": rule["protocol"], "port": rule["port"]}
            for rule in self.policy["rules"] if rule["service"] == name
        ]
        return StatefulPeerFirewall(self, self.ids[name], self.addresses[name], rules)

    def flags(self, *, workload=False):
        args = super().flags()
        if workload:
            for name, address in self.addresses.items():
                args.extend(["--add-host", f"ow-{name}:{address}"])
        return args

    def observer_environment(self):
        return {"OW_OCI_SERVICE_IDS": json.dumps(self.ids, separators=(",", ":"))}

    def verify_firewalls(self, *, after_start):
        for firewall in self.firewalls.values():
            firewall.verify(after_start=after_start)

    def service_snapshots(self, phase):
        bridge_path = self.scratch / f"{phase}-network-inspect.json"
        services_path = self.scratch / f"{phase}-services-inspect.json"
        bridge = self.controller.engine("network", "inspect", self.id, capture=True)
        [bridge_meta] = json.loads(bridge)
        if session_label(bridge_meta, self.label) != self.session:
            raise ValueError("bridge does not belong to the workload session")
        bridge_path.write_bytes(bridge)
        rows = []
        metadata = {}
        for name, identifier in self.ids.items():
            raw = self.controller.engine("container", "inspect", identifier, capture=True).decode("utf-8")
            [service] = json.loads(raw)
            if session_label(service["Config"], self.label) != self.session:
                raise ValueError(f"service {name} does not belong to the workload session")
            if name in self.firewalls:
                self.firewalls[name].check_namespace_owner(service)
            if name in self.addresses:
                [endpoint] = service["NetworkSettings"]["Networks"].values()
                if endpoint["IPAddress"] != self.addresses[name]:
                    raise ValueError(f"service {name} has a different IPv4 address")
            rows.append({
                "name": name, "id": identifier, "image": self.images[name], "inspection": raw,
            })
            metadata[name] = service
        services_path.write_text(json.dumps(rows), encoding="utf-8")
        return bridge_path, services_path, metadata

    def verify_services(self, phase):
        bridge, services, metadata = self.service_snapshots(f"services-{phase}")
        checked = self.scratch / f"services-{phase}.json"
        self.controller.oci(
            "inspect-services", "--services-inspect", services,
            "--network-id", self.id, "--network-inspect", bridge, "--output", checked,
        )
        result = json.loads(checked.read_text(encoding="utf-8"))
        if set(result) != set(self.images) or any(record["status"] != phase for record in result.values()):
            raise ValueError(f"all services must be {phase}")
        return metadata

    def runtime_args(self, phase):
        bridge, services, _ = self.service_snapshots(phase)
        return [
            "--network-id", self.id, "--network-inspect", bridge,
            "--services-inspect", services, "--stateful-policy", self.controller.normalized_stateful,
            "--acl-helper", self.controller.options.acl_helper,
            "--stateful-compiler-digest", STATEFUL_COMPILER_DIGEST,
        ]

    def restore(self, workload, network):
        self.identify_services(workload)
        if (
            network["profile"] != PROFILE or network["policy"] != self.policy
            or network["helper_digest"] != self.controller.options.acl_helper
            or network.get("compiler_digest", STATEFUL_COMPILER_DIGEST) != STATEFUL_COMPILER_DIGEST
            or set(network["services"]) != set(self.images)
        ):
            raise ValueError("runtime does not match the approved services, helper, compiler and stateful policy")
        self.id = network["id"]
        if not re.fullmatch(r"[0-9a-f]{64}", self.id):
            raise ValueError("invalid stateful bridge ID")
        for name, report in sorted(network["services"].items()):
            if report["image"] != self.images[name] or not re.fullmatch(r"[0-9a-f]{64}", report["id"]):
                raise ValueError(f"runtime has a different service identity for {name}")
            self.ids[name] = report["id"]
            self.addresses[name] = str(IPv4Address(report["address"]))
            self.firewalls[name] = self.firewall(name)
            self.firewalls[name].restore(report["firewall"])

    def report(self):
        return {
            "id": self.id, "profile": PROFILE, "policy": self.policy,
            "helper_digest": self.controller.options.acl_helper,
            "compiler_digest": STATEFUL_COMPILER_DIGEST,
            "services": {
                name: {"id": self.ids[name], "image": self.images[name], "address": self.addresses[name],
                       "firewall": self.firewalls[name].report()}
                for name in self.ids
            },
        }

    def cleanup(self):
        controller = self.controller
        if self.id is None:
            self.id = controller.find_owned("network", self.name, self.session)
        if self.id is None:
            return
        failures = []
        for name in self.images:
            try:
                controller.remove(self.ids.get(name), self.service_name(name), self.session)
            except DOCKER_ERRORS as error:
                failures.append(error)
        try:
            controller.engine("network", "rm", self.id, capture=True)
        except DOCKER_ERRORS as error:
            failures.append(error)
        if failures:
            raise ValueError(f"failed to clean {len(failures)} stateful Docker resources") from failures[0]
