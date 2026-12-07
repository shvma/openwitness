use ow_platform::oci::{ContainerInspection, inspect_networked, inspect_peer};
use ow_platform::oci_identity::OciImageIdentity;
use serde_json::{Value, json};

const NETWORK: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PEER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TARGET: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const PEER_ENDPOINT: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const TARGET_ENDPOINT: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const ZERO: &str = "0001-01-01T00:00:00Z";
const STARTED: &str = "2026-11-30T12:00:00.000000001Z";
const FINISHED: &str = "2026-11-30T12:00:01.000000001Z";

fn image(seed: char) -> OciImageIdentity {
    OciImageIdentity {
        manifest_digest: format!("sha256:{}", seed.to_string().repeat(64)),
        manifest_size: 512,
        manifest_media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        config_digest: format!("sha256:{}", "1".repeat(64)),
        platform: "linux/arm64".to_owned(),
    }
}

fn network(peer_running: bool, target_running: bool) -> Value {
    let mut networks = json!([{
        "Id": NETWORK, "Name": "pilot", "Scope": "local", "Driver": "bridge",
        "EnableIPv4": true, "EnableIPv6": false, "Internal": true,
        "Attachable": false, "Ingress": false, "ConfigOnly": false, "ConfigFrom": {"Network": ""},
        "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        "IPAM": {"Driver": "default", "Options": {}, "Config": [{"Subnet": "172.24.0.0/16"}]},
        "Containers": {},
    }]);
    if peer_running {
        networks[0]["Containers"][PEER] =
            json!({"EndpointID": PEER_ENDPOINT, "IPv4Address": "172.24.0.1/16", "IPv6Address": ""});
    }
    if target_running {
        networks[0]["Containers"][TARGET] = json!({"EndpointID": TARGET_ENDPOINT, "IPv4Address": "172.24.0.2/16", "IPv6Address": ""});
    }
    networks
}

fn container(id: &str, image: &OciImageIdentity, status: &str) -> Value {
    let running = status == "running";
    let created = status == "created";
    let peer = id == PEER;
    let (address, endpoint_id) = match (running, peer) {
        (true, true) => ("172.24.0.1", PEER_ENDPOINT),
        (true, false) => ("172.24.0.2", TARGET_ENDPOINT),
        (false, _) => ("", ""),
    };
    let extra_hosts = if peer {
        Value::Null
    } else {
        json!(["ow-peer:172.24.0.1"])
    };
    json!([{
        "Id": id, "Image": &image.config_digest, "Platform": "linux", "RestartCount": 0,
        "ImageManifestDescriptor": {
            "digest": &image.manifest_digest, "size": image.manifest_size,
            "mediaType": &image.manifest_media_type,
        },
        "State": {
            "Status": status, "Running": running, "Paused": false, "Restarting": false,
            "OOMKilled": false, "Dead": false, "Pid": if running { 88 } else { 0 },
            "ExitCode": 0, "Error": "", "StartedAt": if created { ZERO } else { STARTED },
            "FinishedAt": if status == "exited" { FINISHED } else { ZERO },
        },
        "HostConfig": {
            "NetworkMode": NETWORK, "IpcMode": "private", "PidMode": "", "UTSMode": "",
            "UsernsMode": "", "CgroupnsMode": "private", "Privileged": false,
            "ReadonlyRootfs": true, "AutoRemove": false, "PublishAllPorts": false,
            "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"], "Runtime": "runc",
            "LogConfig": {"Type": "none", "Config": {}},
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777"}, "ShmSize": 16777216,
            "PidsLimit": 64, "Memory": 134217728, "MemorySwap": 134217728, "NanoCpus": 1000000000,
            "Dns": ["127.0.0.1"], "DnsOptions": [], "DnsSearch": [], "ExtraHosts": extra_hosts,
            "Sysctls": {
                "net.ipv6.conf.all.disable_ipv6": "1",
                "net.ipv6.conf.default.disable_ipv6": "1",
            },
        },
        "Config": {
            "Tty": false, "OpenStdin": true, "StdinOnce": true, "User": "65532:65532",
            "Healthcheck": {"Test": ["NONE"]}, "StopTimeout": 2,
        },
        "Mounts": [],
        "NetworkSettings": {
            "Ports": if running { json!({"8080/tcp": null}) } else { Value::Null },
            "Networks": {"pilot": {
                "NetworkID": if created { "" } else { NETWORK }, "EndpointID": endpoint_id,
                "Gateway": "", "IPv6Gateway": "", "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0,
                "IPAddress": address, "IPPrefixLen": if running { 16 } else { 0 }, "GwPriority": 0,
            }},
        },
    }])
}

fn inspect(
    target: &Value,
    peer: &Value,
    network: &Value,
) -> anyhow::Result<ow_platform::oci_identity::ContainerObservation> {
    inspect_networked(
        ContainerInspection {
            document: &target.to_string(),
            id: TARGET,
            image: &image('2'),
        },
        &network.to_string(),
        ContainerInspection {
            document: &peer.to_string(),
            id: PEER,
            image: &image('3'),
        },
        NETWORK,
    )
}

#[test]
fn validates_created_running_and_exited_attachments() {
    let peer_image = image('3');
    for status in ["created", "running"] {
        let result = inspect_peer(
            ContainerInspection {
                document: &container(PEER, &peer_image, status).to_string(),
                id: PEER,
                image: &peer_image,
            },
            &network(status == "running", false).to_string(),
            NETWORK,
        )
        .expect("trusted peer has the expected stage");
        assert_eq!(result.status, status);
    }
    let peer = container(PEER, &peer_image, "running");
    for status in ["created", "running", "exited"] {
        let runtime = inspect(
            &container(TARGET, &image('2'), status),
            &peer,
            &network(true, status == "running"),
        )
        .expect("target has only the expected peer and network");
        assert_eq!(runtime.status, status);
    }
}

#[test]
fn rejects_other_bridge_properties_or_members() {
    let target = container(TARGET, &image('2'), "running");
    let peer = container(PEER, &image('3'), "running");
    let cases = [
        ("/0/Internal", json!(false)),
        ("/0/EnableIPv6", json!(true)),
        ("/0/Driver", json!("overlay")),
        (
            "/0/Options",
            json!({"com.docker.network.bridge.gateway_mode_ipv4": "nat"}),
        ),
        (
            "/0/IPAM/Config/0",
            json!({"Subnet": "172.24.0.0/16", "Gateway": "172.24.0.1"}),
        ),
        (
            "/0/Containers",
            json!({PEER: {}, TARGET: {}, "unknown": {}}),
        ),
        ("/0/Id", json!(PEER)),
    ];
    for (path, value) in cases {
        let mut bridge = network(true, true);
        *bridge.pointer_mut(path).unwrap() = value;
        assert!(inspect(&target, &peer, &bridge).is_err(), "{path}");
    }
    let mut bridge = network(true, true);
    bridge[0]["Containers"][PEER]["IPv4Address"] = json!("172.24.0.4/16");
    assert!(inspect(&target, &peer, &bridge).is_err());
}

#[test]
fn rejects_other_workload_attachments_ports_resolvers_or_mappings() {
    let peer = container(PEER, &image('3'), "running");
    let bridge = network(true, true);
    let cases = [
        ("/0/HostConfig/NetworkMode", json!("pilot")),
        ("/0/HostConfig/Dns", json!(["172.24.0.1"])),
        ("/0/HostConfig/Sysctls", json!({})),
        ("/0/HostConfig/ExtraHosts", json!(["ow-peer:172.24.0.3"])),
        (
            "/0/NetworkSettings/Ports",
            json!({"8080/tcp": [{"HostPort": "8080"}]}),
        ),
        (
            "/0/NetworkSettings/Networks/pilot/IPv6Gateway",
            json!("fc00::1"),
        ),
        (
            "/0/NetworkSettings/Networks/pilot/Gateway",
            json!("172.24.0.1"),
        ),
        (
            "/0/NetworkSettings/Networks/pilot/IPAddress",
            json!("172.25.0.2"),
        ),
        ("/0/NetworkSettings/Networks/pilot/NetworkID", json!(TARGET)),
        (
            "/0/NetworkSettings/Networks/pilot/EndpointID",
            json!(PEER_ENDPOINT),
        ),
    ];
    for (path, value) in cases {
        let mut target = container(TARGET, &image('2'), "running");
        *target.pointer_mut(path).unwrap() = value;
        assert!(inspect(&target, &peer, &bridge).is_err(), "{path}");
    }
    let mut target = container(TARGET, &image('2'), "running");
    target[0]["NetworkSettings"]["Networks"]["extra"] = json!({});
    assert!(inspect(&target, &peer, &bridge).is_err());
}

#[test]
fn requires_a_live_peer_with_the_approved_image() {
    let target = container(TARGET, &image('2'), "running");
    let peer = container(PEER, &image('4'), "running");
    assert!(inspect(&target, &peer, &network(true, true)).is_err());
    let peer = container(PEER, &image('3'), "created");
    assert!(inspect(&target, &peer, &network(false, true)).is_err());
}
