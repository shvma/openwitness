use ow_platform::oci::{
    ContainerInspection, StatefulPeerInspection, StatefulPolicy, inspect_stateful_networked,
    inspect_stateful_peers,
};
use ow_platform::oci_identity::OciImageIdentity;
use serde_json::{Value, json};

const BRIDGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ALPHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BETA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const WORKLOAD: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const STARTED: &str = "2026-11-30T12:00:00.000000001Z";
const ZERO: &str = "0001-01-01T00:00:00Z";

fn image(seed: char) -> OciImageIdentity {
    OciImageIdentity {
        manifest_digest: format!("sha256:{}", seed.to_string().repeat(64)),
        manifest_size: 512,
        manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
        config_digest: format!("sha256:{}", "1".repeat(64)),
        platform: "linux/arm64".into(),
    }
}

fn bridge(members: &[(&str, &str, char)]) -> Value {
    let members: serde_json::Map<String, Value> = members
        .iter()
        .map(|(id, ip, endpoint)| {
            (
                (*id).into(),
                json!({
                    "EndpointID": endpoint.to_string().repeat(64),
                    "IPv4Address": format!("{ip}/16"),
                    "IPv6Address": "",
                }),
            )
        })
        .collect();
    json!([{
        "Id": BRIDGE, "Name": "pilot", "Scope": "local", "Driver": "bridge",
        "EnableIPv4": true, "EnableIPv6": false, "Internal": true, "Attachable": false,
        "Ingress": false, "ConfigOnly": false, "ConfigFrom": {"Network": ""},
        "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        "IPAM": {"Driver": "default", "Options": {}, "Config": [{"Subnet": "172.24.0.0/16"}]},
        "Containers": members,
    }])
}

fn container(id: &str, identity: &OciImageIdentity, address: &str, endpoint: char) -> Value {
    let running = !address.is_empty();
    let hosts = if id == WORKLOAD {
        json!(["ow-alpha:172.24.0.2", "ow-beta:172.24.0.3"])
    } else {
        Value::Null
    };
    json!([{
        "Id": id, "Image": &identity.config_digest, "Platform": "linux", "RestartCount": 0,
        "ImageManifestDescriptor": {
            "digest": &identity.manifest_digest, "size": identity.manifest_size,
            "mediaType": &identity.manifest_media_type,
        },
        "State": {
            "Status": if running { "running" } else { "created" },
            "Running": running, "Paused": false, "Restarting": false,
            "OOMKilled": false, "Dead": false, "Pid": if running { 88 } else { 0 },
            "ExitCode": 0, "Error": "", "StartedAt": if running { STARTED } else { ZERO },
            "FinishedAt": ZERO,
        },
        "HostConfig": {
            "NetworkMode": BRIDGE, "IpcMode": "private", "PidMode": "", "UTSMode": "",
            "UsernsMode": "", "CgroupnsMode": "private", "Privileged": false,
            "ReadonlyRootfs": true, "AutoRemove": false, "PublishAllPorts": false,
            "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"], "Runtime": "runc",
            "LogConfig": {"Type": "none", "Config": {}},
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777"}, "ShmSize": 16777216,
            "PidsLimit": 64, "Memory": 134217728, "MemorySwap": 134217728, "NanoCpus": 1000000000,
            "Dns": ["127.0.0.1"], "DnsOptions": [], "DnsSearch": [], "ExtraHosts": hosts,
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
                "NetworkID": if running { BRIDGE } else { "" },
                "EndpointID": if running { endpoint.to_string().repeat(64) } else { String::new() },
                "Gateway": "", "IPv6Gateway": "", "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0,
                "IPAddress": address, "IPPrefixLen": if running { 16 } else { 0 }, "GwPriority": 0,
            }},
        },
    }])
}

fn inspection<'a>(
    document: &'a str,
    id: &'a str,
    image: &'a OciImageIdentity,
) -> ContainerInspection<'a> {
    ContainerInspection {
        document,
        id,
        image,
    }
}

fn policy() -> StatefulPolicy {
    StatefulPolicy::parse(
        r#"{"schema":"openwitness.oci-stateful-egress/v1","rules":[
            {"service":"beta","protocol":"udp","port":18080},
            {"service":"alpha","protocol":"tcp","port":18080}
        ]}"#,
    )
    .unwrap()
}

#[test]
fn checks_each_created_service_and_requires_all_running_before_workload() {
    let identity = image('1');
    let alpha = container(ALPHA, &identity, "172.24.0.2", '2').to_string();
    let beta = container(BETA, &identity, "", '3').to_string();
    let peers = [
        StatefulPeerInspection {
            name: "alpha",
            container: inspection(&alpha, ALPHA, &identity),
        },
        StatefulPeerInspection {
            name: "beta",
            container: inspection(&beta, BETA, &identity),
        },
    ];
    let bridge = bridge(&[(ALPHA, "172.24.0.2", '2')]).to_string();
    let checked = inspect_stateful_peers(&peers, &bridge, BRIDGE).unwrap();
    assert_eq!(checked["alpha"].status, "running");
    assert_eq!(checked["beta"].status, "created");
    let workload = container(WORKLOAD, &identity, "", '4').to_string();
    assert!(
        inspect_stateful_networked(
            inspection(&workload, WORKLOAD, &identity),
            &bridge,
            &peers,
            BRIDGE,
            &policy(),
        )
        .is_err()
    );
}

#[test]
fn requires_exact_named_endpoints_members_and_workload_hosts() {
    let identity = image('1');
    let alpha = container(ALPHA, &identity, "172.24.0.2", '2').to_string();
    let beta = container(BETA, &identity, "172.24.0.3", '3').to_string();
    let peers = [
        StatefulPeerInspection {
            name: "beta",
            container: inspection(&beta, BETA, &identity),
        },
        StatefulPeerInspection {
            name: "alpha",
            container: inspection(&alpha, ALPHA, &identity),
        },
    ];
    let members = [
        (ALPHA, "172.24.0.2", '2'),
        (BETA, "172.24.0.3", '3'),
        (WORKLOAD, "172.24.0.4", '4'),
    ];
    let topology = bridge(&members);
    let workload = container(WORKLOAD, &identity, "172.24.0.4", '4');
    let check = |workload: &Value, network: &Value, peers: &[StatefulPeerInspection<'_>]| {
        inspect_stateful_networked(
            inspection(&workload.to_string(), WORKLOAD, &identity),
            &network.to_string(),
            peers,
            BRIDGE,
            &policy(),
        )
    };
    assert_eq!(
        check(&workload, &topology, &peers).unwrap().status,
        "running"
    );
    assert!(check(&workload, &bridge(&members[..2]), &peers).is_err());

    let mut extra = topology.clone();
    extra[0]["Containers"]["unapproved"] = json!({});
    assert!(check(&workload, &extra, &peers).is_err());

    let mut misbound = topology.clone();
    misbound[0]["Containers"][BETA]["IPv4Address"] = json!("172.24.0.5/16");
    assert!(check(&workload, &misbound, &peers).is_err());

    let mut alias = workload.clone();
    alias[0]["HostConfig"]["ExtraHosts"] = json!(["ow-alpha:172.24.0.3", "ow-beta:172.24.0.2"]);
    assert!(check(&alias, &topology, &peers).is_err());

    let duplicate = [
        StatefulPeerInspection {
            name: "alpha",
            container: inspection(&alpha, ALPHA, &identity),
        },
        StatefulPeerInspection {
            name: "beta",
            container: inspection(&alpha, ALPHA, &identity),
        },
    ];
    assert!(check(&workload, &topology, &duplicate).is_err());
}
