//! Runtime profile and signed provenance for isolated, digest-bound Docker measurements.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, ensure};
use ow_core::effects::Contract;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::oci_identity::{ContainerObservation, OciImageIdentity, verify_container};
use crate::{Execution, minimized_evidence, parse_json};

const SCHEMA: &str = "openwitness.oci-evidence/v1";
const PROFILE: &str = "openwitness.docker-isolation/v1";
const NETWORK_PROFILE: &str = "openwitness.docker-isolated-network/v1";
const ACL_PROFILE: &str = "openwitness.docker-isolated-network-acl/v1";
const STATEFUL_PROFILE: &str = "openwitness.docker-isolated-network-stateful/v1";
const EGRESS_SCHEMA: &str = "openwitness.oci-egress/v1";
const STATEFUL_SCHEMA: &str = "openwitness.oci-stateful-egress/v1";
const MAX_EGRESS_RULES: usize = 128;
const MAX_SERVICES: usize = 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    schema: String,
    isolation_profile: String,
    image: OciImageIdentity,
    measurement: ContainerObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network: Option<MeasuredNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stateful: Option<MeasuredStateful>,
    evidence: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeasuredNetwork {
    network_id: String,
    peer_id: String,
    peer_image: OciImageIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acl: Option<MeasuredAcl>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeasuredAcl {
    policy: EgressPolicy,
    helper_digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeasuredStateful {
    network_id: String,
    services: BTreeMap<String, MeasuredService>,
    policy: StatefulPolicy,
    helper_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compiler_digest: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeasuredService {
    container_id: String,
    image: OciImageIdentity,
}

enum RuntimeMeasurement {
    Isolated,
    Network(MeasuredNetwork),
    Stateful(MeasuredStateful),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    schema: String,
    rules: Vec<EgressRule>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressRule {
    address: String,
    protocol: Transport,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatefulPolicy {
    schema: String,
    rules: Vec<StatefulRule>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatefulRule {
    service: String,
    protocol: Transport,
    port: u16,
}

impl StatefulPolicy {
    pub fn parse(document: &str) -> Result<Self> {
        let mut policy: Self = parse_json(document)?;
        policy.rules.sort_unstable();
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == STATEFUL_SCHEMA,
            "invalid OCI stateful policy schema"
        );
        ensure!(
            self.rules.len() <= MAX_EGRESS_RULES
                && self.rules.windows(2).all(|pair| pair[0] < pair[1]),
            "OCI stateful rules must be bounded, unique and in canonical order"
        );
        for rule in &self.rules {
            validate_stateful_service_name(&rule.service)?;
            ensure!(rule.port != 0, "invalid OCI stateful destination port");
        }
        Ok(())
    }

    fn verify_services(&self, names: impl ExactSizeIterator<Item = impl AsRef<str>>) -> Result<()> {
        self.validate()?;
        validate_service_count(names.len())?;
        let names: BTreeSet<_> = names.map(|name| name.as_ref().to_owned()).collect();
        ensure!(
            self.rules.iter().all(|rule| names.contains(&rule.service)),
            "OCI stateful rule references an unapproved service"
        );
        Ok(())
    }
}

pub fn validate_stateful_service_name(name: &str) -> Result<()> {
    ensure!(
        (1..=24).contains(&name.len())
            && name.as_bytes()[0].is_ascii_lowercase()
            && name.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }),
        "invalid OCI stateful service name"
    );
    Ok(())
}

fn validate_service_count(count: usize) -> Result<()> {
    ensure!(
        (1..=MAX_SERVICES).contains(&count),
        "OCI stateful profile requires between 1 and {MAX_SERVICES} services"
    );
    Ok(())
}

impl EgressPolicy {
    pub fn parse(document: &str) -> Result<Self> {
        let mut policy: Self = parse_json(document)?;
        policy.rules.sort_unstable();
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EGRESS_SCHEMA,
            "invalid OCI egress policy schema"
        );
        ensure!(
            self.rules.len() <= MAX_EGRESS_RULES,
            "OCI egress policy contains too many rules"
        );
        ensure!(
            self.rules.windows(2).all(|pair| pair[0] < pair[1]),
            "OCI egress rules must be unique and in canonical order"
        );
        for rule in &self.rules {
            ensure!(rule.port != 0, "invalid OCI egress destination port");
            if rule.address != "peer" {
                let address: Ipv4Addr = rule
                    .address
                    .parse()
                    .context("OCI egress address must be peer or literal IPv4")?;
                ensure!(
                    !address.is_unspecified() && address.to_string() == rule.address,
                    "OCI egress destination requires a canonical nonzero IPv4 address"
                );
            }
        }
        Ok(())
    }

    /// The Docker pilot admits literal addresses only when the verified peer owns them.
    pub fn verify_peer(&self, address: Ipv4Addr) -> Result<()> {
        self.validate()?;
        let address = address.to_string();
        let mut resolved = std::collections::BTreeSet::new();
        for rule in &self.rules {
            ensure!(
                rule.address == "peer" || rule.address == address,
                "OCI egress rule address does not belong to the trusted peer"
            );
            ensure!(
                resolved.insert((rule.protocol, rule.port)),
                "OCI egress rules repeat the same peer, protocol and port after address resolution"
            );
        }
        Ok(())
    }
}

pub struct NetworkMeasurement<'a> {
    pub network_id: &'a str,
    pub peer_id: &'a str,
    pub peer_image: &'a OciImageIdentity,
}

pub struct AclMeasurement<'a> {
    pub policy: &'a EgressPolicy,
    pub helper_digest: &'a str,
}

pub struct AclNetworkMeasurement<'a> {
    pub network: NetworkMeasurement<'a>,
    pub acl: AclMeasurement<'a>,
}

pub struct StatefulBinding<'a> {
    pub services: &'a BTreeMap<String, OciImageIdentity>,
    pub policy: &'a StatefulPolicy,
    pub helper_digest: &'a str,
    pub compiler_digest: Option<&'a str>,
}

pub struct StatefulMeasurement<'a> {
    pub network_id: &'a str,
    pub service_ids: &'a BTreeMap<String, String>,
    pub binding: StatefulBinding<'a>,
}

pub struct ContainerInspection<'a> {
    pub document: &'a str,
    pub id: &'a str,
    pub image: &'a OciImageIdentity,
}

pub struct StatefulPeerInspection<'a> {
    pub name: &'a str,
    pub container: ContainerInspection<'a>,
}

pub fn subject_digest(image: &OciImageIdentity) -> Result<&str> {
    image
        .manifest_digest
        .strip_prefix("sha256:")
        .context("expected SHA-256 manifest digest")
}

pub fn inspect(
    document: &str,
    container_id: &str,
    image: &OciImageIdentity,
) -> Result<ContainerObservation> {
    let inspection = ContainerInspection {
        document,
        id: container_id,
        image,
    };
    let (container, value) = inspect_profile(&inspection, "none")?;
    let networks = attached_networks(&value[0])?;
    ensure!(
        networks.len() == 1 && networks.contains_key("none"),
        "container has a network beyond the none driver"
    );
    Ok(container)
}

fn inspect_profile(
    inspection: &ContainerInspection<'_>,
    network_mode: &str,
) -> Result<(ContainerObservation, Value)> {
    let container = verify_container(
        inspection.document.as_bytes(),
        inspection.id,
        inspection.image,
    )?;
    let value: Value = parse_json(inspection.document)?;
    let actual = &value[0];
    require_fields(
        &actual["HostConfig"],
        &json!({
            "NetworkMode": network_mode,
            "IpcMode": "private",
            "PidMode": "",
            "UTSMode": "",
            "UsernsMode": "",
            "CgroupnsMode": "private",
            "Privileged": false,
            "ReadonlyRootfs": true,
            "AutoRemove": false,
            "PublishAllPorts": false,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges=true"],
            "Runtime": "runc",
            "LogConfig": {"Type": "none", "Config": {}},
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777"},
            "ShmSize": 16777216,
            "PidsLimit": 64,
            "Memory": 134217728,
            "MemorySwap": 134217728,
            "NanoCpus": 1000000000,
        }),
    )?;
    require_fields(
        &actual["Config"],
        &json!({
            "Tty": false,
            "OpenStdin": true,
            "StdinOnce": true,
            "User": "65532:65532",
            "Healthcheck": {"Test": ["NONE"]},
            "StopTimeout": 2
        }),
    )?;
    for field in [
        "Binds",
        "CapAdd",
        "Devices",
        "DeviceRequests",
        "DeviceCgroupRules",
        "GroupAdd",
        "Links",
        "Mounts",
        "PortBindings",
        "VolumesFrom",
    ] {
        ensure!(
            actual["HostConfig"].get(field).is_none_or(empty),
            "unexpected container HostConfig.{field}"
        );
    }
    ensure!(
        actual["Mounts"].as_array().is_some_and(Vec::is_empty),
        "container has a filesystem mount outside the fixed tmpfs profile"
    );
    Ok((container, value))
}

fn attached_networks(actual: &Value) -> Result<&serde_json::Map<String, Value>> {
    actual["NetworkSettings"]["Networks"]
        .as_object()
        .context("missing container network settings")
}

/// Verify the trusted peer before start or as the bridge's only live member.
pub fn inspect_peer(
    peer: ContainerInspection<'_>,
    network_document: &str,
    network_id: &str,
) -> Result<ContainerObservation> {
    let network = IsolatedNetwork::parse(network_document, network_id)?;
    let (peer, _) = network.inspect_peer(&peer)?;
    ensure!(
        peer.status == "created" || peer.running,
        "trusted network peer has exited"
    );
    network.require_members(usize::from(peer.running))?;
    Ok(peer)
}

/// Verify that the workload can attach only to the isolated network and its sole peer.
pub fn inspect_networked(
    target: ContainerInspection<'_>,
    network_document: &str,
    peer: ContainerInspection<'_>,
    network_id: &str,
) -> Result<ContainerObservation> {
    let (target, _) = inspect_networked_runtime(target, network_document, peer, network_id)?;
    Ok(target)
}

/// Verify the network peer and configured destinations against fresh daemon state.
pub fn inspect_acl_networked(
    target: ContainerInspection<'_>,
    network_document: &str,
    peer: ContainerInspection<'_>,
    network_id: &str,
    policy: &EgressPolicy,
) -> Result<ContainerObservation> {
    let (target, peer_address) =
        inspect_networked_runtime(target, network_document, peer, network_id)?;
    policy.verify_peer(peer_address)?;
    Ok(target)
}

fn inspect_networked_runtime(
    target: ContainerInspection<'_>,
    network_document: &str,
    peer: ContainerInspection<'_>,
    network_id: &str,
) -> Result<(ContainerObservation, Ipv4Addr)> {
    let network = IsolatedNetwork::parse(network_document, network_id)?;
    ensure!(target.id != peer.id, "workload is the trusted network peer");
    let (_, peer_address) = network.inspect_peer(&peer)?;
    let peer_address = peer_address.context("trusted network peer must be running")?;
    let (target, actual) = inspect_profile(&target, network.id)?;
    let expected_hosts = json!([format!("ow-peer:{peer_address}")]);
    ensure!(
        actual[0]["HostConfig"]["ExtraHosts"] == expected_hosts,
        "workload peer host must map to the inspected peer"
    );
    if let Some(address) = network.inspect_endpoint(&actual[0], &target)? {
        ensure!(
            address != peer_address,
            "workload and peer addresses must differ"
        );
    }
    network.require_members(if target.running { 2 } else { 1 })?;
    Ok((target, peer_address))
}

struct InspectedServices {
    observations: BTreeMap<String, ContainerObservation>,
    addresses: BTreeMap<String, Ipv4Addr>,
}

/// Verify the complete setup group while the services are being created or started.
pub fn inspect_stateful_peers(
    peers: &[StatefulPeerInspection<'_>],
    network_document: &str,
    network_id: &str,
) -> Result<BTreeMap<String, ContainerObservation>> {
    let network = IsolatedNetwork::parse(network_document, network_id)?;
    let services = inspect_services(&network, peers)?;
    network.require_members(services.addresses.len())?;
    Ok(services.observations)
}

/// Verify the named service group and the workload's exact bridge attachment.
pub fn inspect_stateful_networked(
    target: ContainerInspection<'_>,
    network_document: &str,
    peers: &[StatefulPeerInspection<'_>],
    network_id: &str,
    policy: &StatefulPolicy,
) -> Result<ContainerObservation> {
    let network = IsolatedNetwork::parse(network_document, network_id)?;
    let services = inspect_services(&network, peers)?;
    ensure!(
        services.addresses.len() == peers.len(),
        "all trusted OCI services must be running"
    );
    ensure!(
        peers.iter().all(|peer| peer.container.id != target.id),
        "workload is a trusted OCI service"
    );
    policy.verify_services(services.addresses.keys())?;
    let (target, actual) = inspect_profile(&target, network.id)?;
    let hosts: Vec<_> = services
        .addresses
        .iter()
        .map(|(name, address)| format!("ow-{name}:{address}"))
        .collect();
    ensure!(
        actual[0]["HostConfig"]["ExtraHosts"] == json!(hosts),
        "workload host aliases differ from the verified OCI services"
    );
    if let Some(address) = network.inspect_endpoint(&actual[0], &target)? {
        ensure!(
            !services
                .addresses
                .values()
                .any(|service| *service == address),
            "workload and service addresses must differ"
        );
    }
    network.require_members(services.addresses.len() + usize::from(target.running))?;
    Ok(target)
}

fn inspect_services(
    network: &IsolatedNetwork<'_>,
    peers: &[StatefulPeerInspection<'_>],
) -> Result<InspectedServices> {
    validate_service_count(peers.len())?;
    let mut observations = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    let mut distinct_ids = BTreeSet::new();
    let mut distinct_addresses = BTreeSet::new();
    for peer in peers {
        validate_stateful_service_name(peer.name)?;
        ensure!(
            distinct_ids.insert(peer.container.id) && !observations.contains_key(peer.name),
            "duplicate OCI service name or container ID"
        );
        let (observation, address) = network.inspect_peer(&peer.container)?;
        ensure!(
            observation.status == "created" || observation.running,
            "trusted OCI service has exited"
        );
        if let Some(address) = address {
            ensure!(
                distinct_addresses.insert(address),
                "trusted OCI services share the same IPv4 address"
            );
            addresses.insert(peer.name.to_owned(), address);
        }
        observations.insert(peer.name.to_owned(), observation);
    }
    Ok(InspectedServices {
        observations,
        addresses,
    })
}

struct IsolatedNetwork<'a> {
    document: Value,
    id: &'a str,
    subnet: u32,
    prefix: u8,
}

impl<'a> IsolatedNetwork<'a> {
    fn parse(document: &str, id: &'a str) -> Result<Self> {
        crate::validate_sha256(id).context("invalid Docker network ID")?;
        let [document]: [Value; 1] = parse_json(document)?;
        require_fields(
            &document,
            &json!({
                "Id": id,
                "Scope": "local",
                "Driver": "bridge",
                "EnableIPv4": true,
                "EnableIPv6": false,
                "Internal": true,
                "Attachable": false,
                "Ingress": false,
                "ConfigOnly": false,
                "ConfigFrom": {"Network": ""},
                "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
            }),
        )?;
        let configs = document["IPAM"]["Config"]
            .as_array()
            .context("missing isolated bridge IPAM configuration")?;
        ensure!(
            document["IPAM"]["Driver"] == "default"
                && document["IPAM"]["Options"].is_object()
                && empty(&document["IPAM"]["Options"])
                && configs.len() == 1,
            "unexpected isolated bridge IPAM configuration"
        );
        let config = configs[0].as_object().context("invalid IPAM subnet")?;
        ensure!(config.len() == 1, "unexpected isolated bridge IPAM options");
        let (subnet, prefix) = config
            .get("Subnet")
            .and_then(Value::as_str)
            .and_then(|value| value.split_once('/'))
            .context("missing IPv4 subnet")?;
        let prefix: u8 = prefix.parse().context("invalid IPv4 prefix")?;
        let subnet = u32::from(subnet.parse::<Ipv4Addr>().context("invalid IPv4 subnet")?);
        ensure!(
            (1..=30).contains(&prefix) && subnet.trailing_zeros() >= (32 - u32::from(prefix)),
            "invalid isolated bridge IPv4 subnet"
        );
        Ok(Self {
            document,
            id,
            subnet,
            prefix,
        })
    }

    fn inspect_peer(
        &self,
        peer: &ContainerInspection<'_>,
    ) -> Result<(ContainerObservation, Option<Ipv4Addr>)> {
        let (peer, actual) = inspect_profile(peer, self.id)?;
        ensure!(
            actual[0]["HostConfig"].get("ExtraHosts").is_none_or(empty),
            "peer has unexpected extra host mappings"
        );
        let address = self.inspect_endpoint(&actual[0], &peer)?;
        Ok((peer, address))
    }

    fn require_members(&self, expected: usize) -> Result<()> {
        ensure!(
            self.document["Containers"]
                .as_object()
                .is_some_and(|members| members.len() == expected),
            "isolated bridge has unexpected container memberships"
        );
        Ok(())
    }

    fn inspect_endpoint(
        &self,
        actual: &Value,
        container: &ContainerObservation,
    ) -> Result<Option<Ipv4Addr>> {
        require_fields(
            &actual["HostConfig"],
            &json!({
                "Dns": ["127.0.0.1"],
                "DnsOptions": [],
                "DnsSearch": [],
                "Sysctls": {
                    "net.ipv6.conf.all.disable_ipv6": "1",
                    "net.ipv6.conf.default.disable_ipv6": "1",
                },
            }),
        )?;
        let settings = &actual["NetworkSettings"];
        let ports = settings
            .get("Ports")
            .context("missing container port table")?;
        ensure!(
            (!container.running && ports.is_null())
                || ports
                    .as_object()
                    .is_some_and(|ports| ports.values().all(Value::is_null)),
            "container has a published network port"
        );
        let network_name = self.document["Name"]
            .as_str()
            .context("missing bridge name")?;
        let networks = attached_networks(actual)?;
        let endpoint = networks
            .get(network_name)
            .context("missing isolated network attachment")?;
        ensure!(
            networks.len() == 1,
            "container has an unexpected network attachment"
        );
        require_fields(
            endpoint,
            &json!({
                "Gateway": "",
                "IPv6Gateway": "",
                "GlobalIPv6Address": "",
                "GlobalIPv6PrefixLen": 0,
                "GwPriority": 0,
            }),
        )?;
        for field in ["IPAMConfig", "Links", "Aliases", "DriverOpts"] {
            ensure!(
                endpoint.get(field).is_none_or(empty),
                "unexpected container network endpoint {field}"
            );
        }
        let membership = self.document["Containers"].get(&container.id);
        if !container.running {
            ensure!(
                membership.is_none()
                    && matches!(endpoint["NetworkID"].as_str(), Some(id) if id.is_empty() || id == self.id),
                "stopped container has an unexpected network attachment"
            );
            require_fields(
                endpoint,
                &json!({"EndpointID": "", "IPAddress": "", "IPPrefixLen": 0}),
            )?;
            return Ok(None);
        }
        let endpoint_id = endpoint["EndpointID"]
            .as_str()
            .context("missing endpoint ID")?;
        crate::validate_sha256(endpoint_id).context("invalid Docker endpoint ID")?;
        let address: Ipv4Addr = endpoint["IPAddress"]
            .as_str()
            .context("missing container IPv4 address")?
            .parse()
            .context("invalid container IPv4 address")?;
        let mask = u32::MAX << (32 - self.prefix);
        let numeric = u32::from(address);
        ensure!(
            numeric & mask == self.subnet
                && numeric > self.subnet
                && numeric < (self.subnet | !mask),
            "container IPv4 address is outside the usable isolated subnet"
        );
        require_fields(
            endpoint,
            &json!({"NetworkID": self.id, "IPPrefixLen": self.prefix}),
        )?;
        require_fields(
            membership.context("running container is absent from isolated bridge")?,
            &json!({
                "EndpointID": endpoint_id,
                "IPv4Address": format!("{address}/{}", self.prefix),
                "IPv6Address": "",
            }),
        )?;
        Ok(Some(address))
    }
}

fn require_fields(actual: &Value, expected: &Value) -> Result<()> {
    for (key, expected) in expected.as_object().expect("fixed profile fields") {
        ensure!(
            actual.get(key) == Some(expected),
            "container profile mismatch at {key}"
        );
    }
    Ok(())
}

fn empty(value: &Value) -> bool {
    value.is_null()
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(serde_json::Map::is_empty)
}

/// The trusted runner supplies the terminal inspect of the container it measured.
pub fn issue_payload(
    capture: Execution,
    raw_observations: &str,
    launcher_sha256: &str,
    contract: &Contract,
    image: OciImageIdentity,
    container: &ContainerObservation,
) -> Result<Value> {
    issue_for_profile(
        capture,
        raw_observations,
        launcher_sha256,
        contract,
        image,
        container,
        RuntimeMeasurement::Isolated,
    )
}

/// Issue evidence tied to the trusted peer's immutable image and the measured local bridge.
pub fn issue_network_payload(
    capture: Execution,
    raw_observations: &str,
    launcher_sha256: &str,
    contract: &Contract,
    image: OciImageIdentity,
    container: &ContainerObservation,
    network: NetworkMeasurement<'_>,
) -> Result<Value> {
    issue_for_profile(
        capture,
        raw_observations,
        launcher_sha256,
        contract,
        image,
        container,
        RuntimeMeasurement::Network(MeasuredNetwork::new(network, None)),
    )
}

/// Issue the enforcement profile, allowing the verifier to pin both rules and helper image.
pub fn issue_acl_payload(
    capture: Execution,
    raw_observations: &str,
    launcher_sha256: &str,
    contract: &Contract,
    image: OciImageIdentity,
    container: &ContainerObservation,
    measurement: AclNetworkMeasurement<'_>,
) -> Result<Value> {
    let acl = MeasuredAcl {
        policy: measurement.acl.policy.clone(),
        helper_digest: measurement.acl.helper_digest.to_owned(),
    };
    issue_for_profile(
        capture,
        raw_observations,
        launcher_sha256,
        contract,
        image,
        container,
        RuntimeMeasurement::Network(MeasuredNetwork::new(measurement.network, Some(acl))),
    )
}

/// Issue the stateful profile that binds each service name to the image and measured instance.
pub fn issue_stateful_payload(
    capture: Execution,
    raw_observations: &str,
    launcher_sha256: &str,
    contract: &Contract,
    image: OciImageIdentity,
    container: &ContainerObservation,
    measurement: StatefulMeasurement<'_>,
) -> Result<Value> {
    let binding = measurement.binding;
    ensure!(
        binding.services.keys().eq(measurement.service_ids.keys()),
        "stateful measurement is missing the observed service identities"
    );
    let services = binding
        .services
        .iter()
        .map(|(name, image)| {
            (
                name.clone(),
                MeasuredService {
                    container_id: measurement.service_ids[name].clone(),
                    image: image.clone(),
                },
            )
        })
        .collect();
    issue_for_profile(
        capture,
        raw_observations,
        launcher_sha256,
        contract,
        image,
        container,
        RuntimeMeasurement::Stateful(MeasuredStateful {
            network_id: measurement.network_id.to_owned(),
            services,
            policy: binding.policy.clone(),
            helper_digest: binding.helper_digest.to_owned(),
            compiler_digest: binding.compiler_digest.map(str::to_owned),
        }),
    )
}

impl MeasuredNetwork {
    fn new(network: NetworkMeasurement<'_>, acl: Option<MeasuredAcl>) -> Self {
        Self {
            network_id: network.network_id.to_owned(),
            peer_id: network.peer_id.to_owned(),
            peer_image: network.peer_image.clone(),
            acl,
        }
    }

    fn validate(&self, target_id: &str) -> Result<()> {
        crate::validate_sha256(&self.network_id).context("invalid measured Docker network ID")?;
        crate::oci_identity::validate_container_id(&self.peer_id)?;
        ensure!(
            self.peer_id != target_id,
            "measurement identifies workload as the network peer"
        );
        self.peer_image.validate()?;
        if let Some(acl) = &self.acl {
            acl.policy.validate()?;
            crate::oci_identity::validate_digest(&acl.helper_digest)
                .context("invalid measured OCI egress helper manifest digest")?;
        }
        Ok(())
    }
}

impl MeasuredStateful {
    fn validate(&self, target_id: &str) -> Result<()> {
        crate::validate_sha256(&self.network_id).context("invalid measured Docker network ID")?;
        crate::oci_identity::validate_digest(&self.helper_digest)
            .context("invalid measured stateful helper manifest digest")?;
        if let Some(digest) = &self.compiler_digest {
            crate::oci_identity::validate_digest(digest)
                .context("invalid measured stateful compiler digest")?;
        }
        self.policy.verify_services(self.services.keys())?;
        let mut ids = BTreeSet::from([target_id]);
        for (name, service) in &self.services {
            validate_stateful_service_name(name)?;
            crate::oci_identity::validate_container_id(&service.container_id)?;
            ensure!(
                ids.insert(&service.container_id),
                "signed OCI services repeat a container ID or identify the workload"
            );
            service.image.validate()?;
        }
        Ok(())
    }
}

fn issue_for_profile(
    mut capture: Execution,
    raw_observations: &str,
    launcher_sha256: &str,
    contract: &Contract,
    image: OciImageIdentity,
    container: &ContainerObservation,
    profile: RuntimeMeasurement,
) -> Result<Value> {
    container.verify_completed_measurement()?;
    ensure!(
        capture.run_id == container.id,
        "capture does not belong to the inspected container"
    );
    let (isolation_profile, network, stateful) = match profile {
        RuntimeMeasurement::Network(network) => {
            network.validate(&container.id)?;
            let profile = if network.acl.is_some() {
                ACL_PROFILE
            } else {
                NETWORK_PROFILE
            };
            (profile, Some(network), None)
        }
        RuntimeMeasurement::Stateful(stateful) => {
            stateful.validate(&container.id)?;
            (STATEFUL_PROFILE, None, Some(stateful))
        }
        RuntimeMeasurement::Isolated => (PROFILE, None, None),
    };
    let observations = capture.verify(raw_observations, launcher_sha256)?;
    capture.artifact_sha256 = subject_digest(&image)?.to_owned();
    let evidence = minimized_evidence(capture, &observations, contract)?;
    Ok(serde_json::to_value(Claim {
        schema: SCHEMA.to_owned(),
        isolation_profile: isolation_profile.to_owned(),
        image,
        measurement: container.clone(),
        network,
        stateful,
        evidence,
    })?)
}

pub(crate) fn effect_evidence(payload: &Value, image: &OciImageIdentity) -> Result<Value> {
    let claim = validated_claim(payload, image)?;
    ensure!(
        claim.isolation_profile == PROFILE && claim.network.is_none() && claim.stateful.is_none(),
        "signed measurement does not use the air-gapped isolation profile"
    );
    Ok(claim.evidence)
}

pub(crate) fn network_effect_evidence(
    payload: &Value,
    image: &OciImageIdentity,
    peer_image: &OciImageIdentity,
) -> Result<Value> {
    let (evidence, network) = validated_network_claim(payload, image, peer_image, NETWORK_PROFILE)?;
    ensure!(
        network.acl.is_none(),
        "signed peer-only profile carries an unexpected OCI egress policy"
    );
    Ok(evidence)
}

pub(crate) fn acl_effect_evidence(
    payload: &Value,
    image: &OciImageIdentity,
    peer_image: &OciImageIdentity,
    expected: AclMeasurement<'_>,
) -> Result<Value> {
    expected.policy.validate()?;
    crate::oci_identity::validate_digest(expected.helper_digest)?;
    let (evidence, network) = validated_network_claim(payload, image, peer_image, ACL_PROFILE)?;
    let measured = network.acl.context("signed OCI egress policy is missing")?;
    ensure!(
        &measured.policy == expected.policy && measured.helper_digest == expected.helper_digest,
        "signed measurement uses a different OCI egress policy or helper image"
    );
    Ok(evidence)
}

pub(crate) fn stateful_effect_evidence(
    payload: &Value,
    image: &OciImageIdentity,
    expected: StatefulBinding<'_>,
) -> Result<Value> {
    expected.policy.verify_services(expected.services.keys())?;
    crate::oci_identity::validate_digest(expected.helper_digest)?;
    if let Some(digest) = expected.compiler_digest {
        crate::oci_identity::validate_digest(digest)
            .context("invalid expected stateful compiler digest")?;
    }
    for (name, service) in expected.services {
        validate_stateful_service_name(name)?;
        service.validate()?;
    }
    let claim = validated_claim(payload, image)?;
    ensure!(
        claim.isolation_profile == STATEFUL_PROFILE && claim.network.is_none(),
        "signed measurement does not use the required stateful network profile"
    );
    let measured = claim
        .stateful
        .context("signed stateful OCI measurement is missing")?;
    measured.validate(&claim.measurement.id)?;
    ensure!(
        &measured.policy == expected.policy && measured.helper_digest == expected.helper_digest,
        "signed measurement uses a different stateful policy or helper image"
    );
    ensure!(
        measured.compiler_digest.as_deref() == expected.compiler_digest,
        "signed measurement uses a different stateful compiler digest"
    );
    ensure!(
        measured
            .services
            .iter()
            .map(|(name, service)| (name, &service.image))
            .eq(expected.services.iter()),
        "signed measurement uses a different trusted OCI service set"
    );
    Ok(claim.evidence)
}

fn validated_network_claim(
    payload: &Value,
    image: &OciImageIdentity,
    peer_image: &OciImageIdentity,
    expected_profile: &str,
) -> Result<(Value, MeasuredNetwork)> {
    let claim = validated_claim(payload, image)?;
    ensure!(
        claim.isolation_profile == expected_profile && claim.stateful.is_none(),
        "signed measurement does not use the required isolated network profile"
    );
    let network = claim
        .network
        .context("signed network measurement is missing")?;
    network.validate(&claim.measurement.id)?;
    ensure!(
        &network.peer_image == peer_image,
        "signed measurement is for a different trusted peer image or platform"
    );
    Ok((claim.evidence, network))
}

fn validated_claim(payload: &Value, image: &OciImageIdentity) -> Result<Claim> {
    let claim: Claim = serde_json::from_value(payload.clone()).context("expected OCI evidence")?;
    ensure!(claim.schema == SCHEMA, "invalid OCI evidence schema");
    ensure!(
        &claim.image == image,
        "signed measurement is for a different OCI image or platform"
    );
    claim.measurement.verify_completed_measurement()?;
    ensure!(
        claim.evidence["execution"]["run_id"].as_str() == Some(&claim.measurement.id),
        "signed evidence does not match the measurement container"
    );
    Ok(claim)
}

#[cfg(test)]
mod stateful_tests {
    use super::*;

    fn rule(service: &str, protocol: &str, port: u32) -> Value {
        json!({"service": service, "protocol": protocol, "port": port})
    }

    fn policy(rules: Vec<Value>) -> Result<StatefulPolicy> {
        StatefulPolicy::parse(&json!({"schema": STATEFUL_SCHEMA, "rules": rules}).to_string())
    }

    fn image(seed: char) -> OciImageIdentity {
        OciImageIdentity {
            manifest_digest: format!("sha256:{}", seed.to_string().repeat(64)),
            manifest_size: 512,
            manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            config_digest: format!("sha256:{}", "1".repeat(64)),
            platform: "linux/arm64".into(),
        }
    }

    #[test]
    fn canonicalizes_stateful_rules_and_rejects_unknown_or_ambiguous_rules() {
        let tcp = rule("api-one", "tcp", 443);
        let udp = rule("api-two", "udp", 443);
        assert_eq!(
            policy(vec![tcp.clone(), udp.clone()]).unwrap(),
            policy(vec![udp, tcp.clone()]).unwrap()
        );
        assert!(policy(vec![tcp.clone(), tcp]).is_err());
        for invalid in [
            rule("API", "tcp", 1),
            rule("api--one", "tcp", 1),
            rule("api-", "tcp", 1),
            rule("1api", "tcp", 1),
            rule("172.17.0.1", "tcp", 1),
            rule("alpha", "icmp", 1),
            rule("alpha", "tcp", 0),
            rule("alpha", "udp", 65_536),
            rule(&"a".repeat(25), "tcp", 443),
        ] {
            assert!(policy(vec![invalid.clone()]).is_err(), "{invalid}");
        }
        assert!(
            policy(vec![rule("api-one", "tcp", 443)])
                .unwrap()
                .verify_services(["api-two"].into_iter())
                .is_err()
        );
        assert!(
            policy(vec![])
                .unwrap()
                .verify_services(["api-one", "api-two"].into_iter())
                .is_ok()
        );
    }

    #[test]
    fn stateful_claim_binds_named_images_policy_helper_compiler_and_runtime_instances() {
        let target_image = image('a');
        let alpha_image = image('b');
        let beta_image = image('c');
        let helper = format!("sha256:{}", "d".repeat(64));
        let compiler = format!("sha256:{}", "f".repeat(64));
        let services = BTreeMap::from([
            ("alpha".into(), alpha_image.clone()),
            ("beta".into(), beta_image.clone()),
        ]);
        let expected_policy =
            policy(vec![rule("alpha", "tcp", 443), rule("beta", "udp", 53)]).unwrap();
        let binding = |compiler_digest| StatefulBinding {
            services: &services,
            policy: &expected_policy,
            helper_digest: &helper,
            compiler_digest,
        };
        let id = "e".repeat(64);
        let payload = json!({
            "schema": SCHEMA,
            "isolation_profile": STATEFUL_PROFILE,
            "image": target_image,
            "measurement": {
                "id": id, "status": "exited", "running": false, "exit_code": 0,
                "started_at": "2026-11-30T12:00:00.000000001Z",
                "finished_at": "2026-11-30T12:00:01.000000001Z"
            },
            "stateful": {
                "network_id": "a".repeat(64),
                "services": {
                    "alpha": {"container_id": "b".repeat(64), "image": alpha_image},
                    "beta": {"container_id": "c".repeat(64), "image": beta_image}
                },
                "policy": expected_policy,
                "helper_digest": helper,
                "compiler_digest": compiler
            },
            "evidence": {"execution": {"run_id": id}}
        });
        assert!(
            stateful_effect_evidence(&payload, &target_image, binding(Some(&compiler))).is_ok()
        );
        assert!(stateful_effect_evidence(&payload, &target_image, binding(None)).is_err());
        let mut legacy = payload.clone();
        legacy["stateful"]
            .as_object_mut()
            .unwrap()
            .remove("compiler_digest");
        assert!(
            stateful_effect_evidence(&legacy, &target_image, binding(Some(&compiler))).is_err()
        );
        assert!(stateful_effect_evidence(&legacy, &target_image, binding(None)).is_ok());
        assert!(effect_evidence(&payload, &target_image).is_err());
        assert!(network_effect_evidence(&payload, &target_image, &alpha_image).is_err());

        for (path, value) in [
            ("/isolation_profile", json!(NETWORK_PROFILE)),
            ("/stateful/helper_digest", json!(image('f').manifest_digest)),
            (
                "/stateful/compiler_digest",
                json!(image('b').manifest_digest),
            ),
            ("/stateful/compiler_digest", json!("malformed")),
            ("/stateful/policy/rules/0/port", json!(80)),
            ("/stateful/policy/rules/0/protocol", json!("udp")),
            ("/stateful/services/alpha/image", json!(beta_image)),
            (
                "/stateful/services/beta/container_id",
                json!("b".repeat(64)),
            ),
            ("/stateful/services/beta/container_id", json!(id)),
        ] {
            let mut changed = payload.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(
                stateful_effect_evidence(&changed, &target_image, binding(Some(&compiler)))
                    .is_err(),
                "{path}"
            );
        }
    }
}

#[cfg(test)]
mod acl_tests {
    use super::*;

    fn rule(address: &str, protocol: &str, port: u32) -> Value {
        json!({"address": address, "protocol": protocol, "port": port})
    }

    fn policy(rules: Vec<Value>) -> Result<EgressPolicy> {
        EgressPolicy::parse(&json!({"schema": EGRESS_SCHEMA, "rules": rules}).to_string())
    }

    #[test]
    fn policy_canonicalizes_order_and_keeps_default_deny() {
        let tcp = rule("peer", "tcp", 8080);
        let udp = rule("peer", "udp", 8080);
        assert_eq!(
            policy(vec![tcp.clone(), udp.clone()]).unwrap(),
            policy(vec![udp, tcp]).unwrap()
        );
        assert!(
            policy(Vec::new())
                .unwrap()
                .verify_peer("172.24.0.2".parse().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn rejects_unsupported_or_ambiguous_network_rules() {
        for invalid in [
            rule("0.0.0.0", "tcp", 443),
            rule("172.24.00.2", "tcp", 443),
            rule("172.24.0.0/16", "tcp", 443),
            rule("::1", "tcp", 443),
            rule("peer", "icmp", 1),
            rule("peer", "tcp", 0),
            rule("peer", "udp", 65_536),
            json!({"address": "peer", "protocol": "tcp", "port": 443, "action": "deny"}),
        ] {
            assert!(policy(vec![invalid.clone()]).is_err(), "{invalid}");
        }
        let duplicate = rule("peer", "tcp", 443);
        assert!(policy(vec![duplicate.clone(), duplicate]).is_err());
        let oversized = (1..=129).map(|port| rule("peer", "tcp", port)).collect();
        assert!(policy(oversized).is_err());
    }

    #[test]
    fn rules_pin_the_observed_peer_address_and_resolve_without_duplicates() {
        let address = "172.24.0.2".parse().unwrap();
        let exact = rule("172.24.0.2", "tcp", 443);
        assert!(
            policy(vec![exact.clone()])
                .unwrap()
                .verify_peer(address)
                .is_ok()
        );
        assert!(
            policy(vec![rule("172.24.0.3", "tcp", 443)])
                .unwrap()
                .verify_peer(address)
                .is_err()
        );
        assert!(
            policy(vec![exact, rule("peer", "tcp", 443)])
                .unwrap()
                .verify_peer(address)
                .is_err()
        );
    }

    fn image(seed: char) -> OciImageIdentity {
        OciImageIdentity {
            manifest_digest: format!("sha256:{}", seed.to_string().repeat(64)),
            manifest_size: 512,
            manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            config_digest: format!("sha256:{}", "1".repeat(64)),
            platform: "linux/arm64".into(),
        }
    }

    #[test]
    fn signed_network_profiles_reject_policy_or_helper_changes_and_downgrades() {
        let image = image('a');
        let peer = self::image('b');
        let helper = format!("sha256:{}", "d".repeat(64));
        let policy = policy(vec![rule("peer", "tcp", 443)]).unwrap();
        let target_id = "e".repeat(64);
        let expected = || AclMeasurement {
            policy: &policy,
            helper_digest: &helper,
        };
        let mut payload = json!({
            "schema": SCHEMA,
            "isolation_profile": ACL_PROFILE,
            "image": image,
            "measurement": {
                "id": target_id, "status": "exited", "running": false, "exit_code": 0,
                "started_at": "2026-11-30T12:00:00.000000001Z",
                "finished_at": "2026-11-30T12:00:01.000000001Z"
            },
            "network": {
                "network_id": "c".repeat(64), "peer_id": "f".repeat(64), "peer_image": peer,
                "acl": {"policy": policy, "helper_digest": helper}
            },
            "evidence": {"execution": {"run_id": target_id}}
        });
        assert!(acl_effect_evidence(&payload, &image, &peer, expected()).is_ok());
        assert!(network_effect_evidence(&payload, &image, &peer).is_err());
        assert!(effect_evidence(&payload, &image).is_err());

        payload["network"]["acl"]["policy"]["rules"][0]["port"] = json!(80);
        assert!(acl_effect_evidence(&payload, &image, &peer, expected()).is_err());
        payload["network"]["acl"]["policy"]["rules"][0]["port"] = json!(443);
        payload["network"]["acl"]["helper_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
        assert!(acl_effect_evidence(&payload, &image, &peer, expected()).is_err());

        payload["isolation_profile"] = json!(NETWORK_PROFILE);
        assert!(network_effect_evidence(&payload, &image, &peer).is_err());
        payload["network"].as_object_mut().unwrap().remove("acl");
        assert!(network_effect_evidence(&payload, &image, &peer).is_ok());
        assert!(acl_effect_evidence(&payload, &image, &peer, expected()).is_err());
    }
}
