use ow_platform::{oci, oci_identity::OciImageIdentity};
use serde_json::{Value, json};

const ID: &str = "394f619623e542c1ca390966895daa1daa0eb8f633dac913d0b34580aafae76b";
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

fn fixture() -> (OciImageIdentity, Value) {
    let image = OciImageIdentity {
        manifest_digest: format!("sha256:{}", "1".repeat(64)),
        manifest_size: 198,
        manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
        config_digest: format!("sha256:{}", "2".repeat(64)),
        platform: "linux/arm64".into(),
    };
    let inspect = json!({
        "Id": ID,
        "Image": format!("sha256:{}", "3".repeat(64)),
        "ImageManifestDescriptor": {
            "digest": image.manifest_digest,
            "mediaType": image.manifest_media_type,
            "size": image.manifest_size,
            "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"},
        },
        "Platform": "linux",
        "RestartCount": 0,
        "State": {
            "Status": "created", "Running": false, "Paused": false, "Restarting": false,
            "OOMKilled": false, "Dead": false, "Pid": 0, "ExitCode": 0, "Error": "",
            "StartedAt": ZERO_TIME, "FinishedAt": ZERO_TIME,
        },
        "HostConfig": {
            "NetworkMode": "none", "IpcMode": "private", "PidMode": "", "UTSMode": "",
            "UsernsMode": "", "CgroupnsMode": "private", "Privileged": false,
            "ReadonlyRootfs": true, "AutoRemove": false, "PublishAllPorts": false,
            "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"], "Runtime": "runc",
            "LogConfig": {"Type": "none", "Config": {}},
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777"},
            "ShmSize": 16777216, "PidsLimit": 64, "Memory": 134217728, "MemorySwap": 134217728,
            "NanoCpus": 1000000000,
            "Binds": null, "CapAdd": null, "Devices": [], "DeviceRequests": null,
            "Mounts": [], "PortBindings": {}, "VolumesFrom": null,
        },
        "Config": {
            "Tty": false, "OpenStdin": true, "StdinOnce": true, "User": "65532:65532",
            "Healthcheck": {"Test": ["NONE"]}, "StopTimeout": 2,
        },
        "NetworkSettings": {"Networks": {"none": {}}},
        "Mounts": [],
    });
    (image, json!([inspect]))
}

#[test]
fn accepts_exact_isolation_profile_for_a_created_container() {
    let (image, inspect) = fixture();
    let value = oci::inspect(&inspect.to_string(), ID, &image).unwrap();
    assert_eq!(value.id, ID);
    assert_eq!(value.status, "created");
    assert!(!value.running);
}

#[test]
fn requires_identity_and_isolation_evidence() {
    let (image, fixture) = fixture();
    for key in [
        "HostConfig",
        "Config",
        "NetworkSettings",
        "Mounts",
        "ImageManifestDescriptor",
    ] {
        let mut inspect = fixture.clone();
        inspect[0].as_object_mut().unwrap().remove(key);
        assert!(
            oci::inspect(&inspect.to_string(), ID, &image).is_err(),
            "missing {key}"
        );
    }
    let mut inspect = fixture.clone();
    inspect[0]["HostConfig"]
        .as_object_mut()
        .unwrap()
        .remove("ReadonlyRootfs");
    assert!(oci::inspect(&inspect.to_string(), ID, &image).is_err());

    let mut other_image = image;
    other_image.manifest_digest = format!("sha256:{}", "4".repeat(64));
    assert!(oci::inspect(&fixture.to_string(), ID, &other_image).is_err());
}

#[test]
fn rejects_shared_or_weaker_runtime_settings() {
    let (image, fixture) = fixture();
    for (pointer, replacement) in [
        ("/0/HostConfig/Privileged", json!(true)),
        ("/0/HostConfig/ReadonlyRootfs", json!(false)),
        ("/0/HostConfig/NetworkMode", json!("host")),
        ("/0/HostConfig/PidMode", json!("host")),
        ("/0/HostConfig/IpcMode", json!("host")),
        ("/0/HostConfig/UTSMode", json!("host")),
        ("/0/HostConfig/UsernsMode", json!("host")),
        ("/0/HostConfig/CgroupnsMode", json!("host")),
        ("/0/HostConfig/CapDrop", json!([])),
        ("/0/HostConfig/CapAdd", json!(["AUDIT_WRITE"])),
        (
            "/0/HostConfig/Devices",
            json!([{"PathInContainer": "/dev/mock"}]),
        ),
        (
            "/0/HostConfig/SecurityOpt",
            json!(["no-new-privileges=true", "seccomp=unconfined"]),
        ),
        ("/0/HostConfig/PidsLimit", json!(-1)),
        ("/0/Config/User", json!("0")),
        ("/0/Config/Healthcheck/Test", json!(["CMD", "true"])),
        (
            "/0/NetworkSettings/Networks",
            json!({"none": {}, "bridge": {}}),
        ),
        (
            "/0/Mounts",
            json!([{"Type": "volume", "Destination": "/data"}]),
        ),
    ] {
        let mut inspect = fixture.clone();
        *inspect.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            oci::inspect(&inspect.to_string(), ID, &image).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn rejects_ambiguous_isolation_fields() {
    let (image, fixture) = fixture();
    let inspect = fixture.to_string().replace(
        "\"Privileged\":false",
        "\"Privileged\":false,\"Privileged\":false",
    );
    assert_ne!(inspect, fixture.to_string());
    assert!(oci::inspect(&inspect, ID, &image).is_err());
}
