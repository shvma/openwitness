"""Own the disposable Docker bridge and approved service for a networked OCI run."""

import json
from ipaddress import IPv4Address

from oci_firewall import EgressFirewall


GATEWAY_MODE = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
PEER_HOST = "ow-peer"


class PilotNetwork:
    def __init__(self, controller, scratch, session, label):
        self.controller = controller
        self.scratch = scratch
        self.session = session
        self.label = label
        self.name = f"ow-net-{session}"
        self.peer_name = f"ow-peer-{session}"
        self.id = None
        self.peer_id = None
        self.peer_address = None
        self.image_file = controller.output / "peer-image.json"
        self.image = None
        self.acl = None

    def setup(self, workload):
        controller = self.controller
        options = controller.options
        platform = workload["platform"]
        controller.oci(
            "identify", "--manifest", options.peer_manifest, "--config", options.peer_config,
            "--digest", options.peer_digest, "--platform", platform, "--output", self.image_file,
        )
        self.image = json.loads(self.image_file.read_text(encoding="utf-8"))
        if self.image["config_digest"] == workload["config_digest"]:
            raise ValueError("the trusted peer and workload must identify different image configurations")
        if options.acl_helper in {self.image["manifest_digest"], workload["manifest_digest"]}:
            raise ValueError("the nftables helper must be distinct from the peer and workload")
        self.create_bridge()
        self.peer_id = controller.create_container(
            platform, self.image["manifest_digest"], self.peer_name, self.session, self.flags(),
        )
        self.verify_peer("created")
        controller.engine("container", "start", self.peer_id, capture=True)
        peer = self.verify_peer("running")
        [endpoint] = peer["NetworkSettings"]["Networks"].values()
        self.peer_address = IPv4Address(endpoint["IPAddress"])
        if controller.normalized_policy is not None:
            self.acl = EgressFirewall(
                self, endpoint["MacAddress"],
                json.loads(controller.normalized_policy.read_text(encoding="utf-8")),
            )
            self.acl.install()

    def create_bridge(self):
        controller = self.controller
        response = controller.engine(
            "network", "create", "--driver", "bridge", "--internal", "--ipv4=true", "--ipv6=false",
            "--opt", GATEWAY_MODE, "--label", f"{self.label}={self.session}", self.name,
            capture=True,
        )
        self.id = controller.checked_id(response)

    def observer_environment(self):
        return {"OW_OCI_PEER_ID": self.peer_id}

    def verify_firewalls(self, *, after_start):
        if self.acl is not None:
            self.acl.verify(after_start=after_start)

    def flags(self, *, workload=False):
        args = [
            "--network", self.id, "--dns", "127.0.0.1",
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
            "--sysctl", "net.ipv6.conf.default.disable_ipv6=1",
        ]
        if workload:
            args.extend(["--add-host", f"{PEER_HOST}:{self.peer_address}"])
        return args

    def snapshots(self, phase):
        network = self.scratch / f"{phase}-network-inspect.json"
        peer = self.scratch / f"{phase}-peer-inspect.json"
        network.write_bytes(self.controller.engine("network", "inspect", self.id, capture=True))
        peer.write_bytes(self.controller.engine("container", "inspect", self.peer_id, capture=True))
        return network, peer

    def verify_peer(self, phase):
        network, peer = self.snapshots(f"peer-{phase}")
        checked = self.scratch / f"peer-{phase}.json"
        self.controller.oci(
            "inspect-peer", "--image", self.image_file, "--inspect", peer,
            "--container-id", self.peer_id, "--network-id", self.id,
            "--network-inspect", network, "--output", checked,
        )
        if json.loads(checked.read_text(encoding="utf-8"))["status"] != phase:
            raise ValueError(f"peer must be {phase}")
        [document] = json.loads(peer.read_text(encoding="utf-8"))
        return document

    def runtime_args(self, phase):
        network, peer = self.snapshots(phase)
        args = [
            "--network-id", self.id, "--network-inspect", network,
            "--peer-id", self.peer_id, "--peer-image", self.image_file, "--peer-inspect", peer,
        ]
        if self.acl is not None:
            [inspect] = json.loads(peer.read_text(encoding="utf-8"))
            [endpoint] = inspect["NetworkSettings"]["Networks"].values()
            if endpoint["IPAddress"] != str(self.peer_address) or endpoint["MacAddress"] != self.acl.peer_mac:
                raise ValueError("the peer's active IP or MAC no longer matches the nftables policy")
            args.extend([
                "--egress-policy", self.controller.normalized_policy, "--acl-helper", self.acl.helper,
            ])
        return args

    def report(self):
        report = {
            "id": self.id, "peer_id": self.peer_id, "peer_image": self.image,
            "peer_address": str(self.peer_address), "profile": "openwitness.docker-isolated-network/v1",
        }
        if self.acl is not None:
            report["profile"] = "openwitness.docker-isolated-network-acl/v1"
            report["egress"] = self.acl.report()
        return report

    def cleanup(self):
        controller = self.controller
        if self.id is None:
            # Docker may finish a create after the CLI loses its response.
            self.id = controller.find_owned("network", self.name, self.session)
        if self.id is not None:
            try:
                controller.remove(self.peer_id, self.peer_name, self.session)
            finally:
                if self.acl is not None:
                    self.acl.cleanup()
                controller.engine("network", "rm", self.id, capture=True)
