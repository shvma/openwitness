//! Verify the identity reported by a trusted Docker containerd image store.

use anyhow::{Context, Result, ensure};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{parse_json, validate_sha256};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";
pub const MAX_OCI_JSON_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciImageIdentity {
    pub manifest_digest: String,
    pub manifest_size: u64,
    pub manifest_media_type: String,
    pub config_digest: String,
    pub platform: String,
}

impl OciImageIdentity {
    pub fn validate(&self) -> Result<()> {
        validate_digest(&self.manifest_digest).context("invalid manifest digest")?;
        validate_digest(&self.config_digest).context("invalid image config digest")?;
        ensure!(
            (1..=MAX_OCI_JSON_BYTES as u64).contains(&self.manifest_size),
            "invalid manifest size"
        );
        ensure!(
            matches!(
                self.manifest_media_type.as_str(),
                OCI_MANIFEST | DOCKER_MANIFEST
            ),
            "unsupported image manifest media type"
        );
        ensure!(
            canonical_platform(&self.platform)? == self.platform,
            "image identity must use a canonical platform"
        );
        Ok(())
    }
}

/// A complete container ID is required to correlate create, start and wait.
pub fn validate_container_id(id: &str) -> Result<()> {
    validate_sha256(id).context("expected a full hexadecimal Docker container ID")
}

pub fn validate_digest(digest: &str) -> Result<()> {
    validate_sha256(
        digest
            .strip_prefix("sha256:")
            .context("expected sha256: prefix")?,
    )
}

/// The pilot uses Linux OCI platforms. Containerd treats these default CPU
/// variants as aliases for their architecture without an explicit variant.
pub fn canonical_platform(platform: &str) -> Result<String> {
    let mut parts = platform.split('/');
    let os = parts.next().context("missing platform operating system")?;
    let arch = parts.next().context("missing platform architecture")?;
    let variant = parts.next();
    let component = |value: &str| {
        (1..=32).contains(&value.len())
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    };
    ensure!(
        os == "linux" && component(arch) && variant.is_none_or(component) && parts.next().is_none(),
        "expected a Linux platform in os/architecture[/variant] form"
    );
    match (arch, variant) {
        (_, None) | ("arm64", Some("v8")) | ("amd64", Some("v1")) => Ok(format!("linux/{arch}")),
        (_, Some(variant)) => Ok(format!("linux/{arch}/{variant}")),
    }
}

fn sha256_digest(contents: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(contents))
}

fn parse_document<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(
        (1..=MAX_OCI_JSON_BYTES).contains(&bytes.len()),
        "OCI JSON document exceeds the permitted size or is empty"
    );
    parse_json(std::str::from_utf8(bytes)?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    #[serde(default)]
    variant: String,
}

impl Platform {
    fn canonical(&self) -> Result<String> {
        if self.variant.is_empty() {
            canonical_platform(&format!("{}/{}", self.os, self.architecture))
        } else {
            canonical_platform(&format!(
                "{}/{}/{}",
                self.os, self.architecture, self.variant
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u64,
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct ImageConfig {
    #[serde(flatten)]
    platform: Platform,
    rootfs: RootFs,
}

#[derive(Deserialize)]
struct RootFs {
    r#type: String,
    diff_ids: Vec<String>,
}

/// Bind the exact platform manifest bytes to a trusted digest and validate the
/// image config whose digest is named by that manifest.
pub fn parse_image(
    manifest: &[u8],
    config: &[u8],
    expected_manifest: &str,
    expected_platform: &str,
) -> Result<OciImageIdentity> {
    validate_digest(expected_manifest).context("invalid expected manifest digest")?;
    let platform = canonical_platform(expected_platform)?;
    let document: Value = parse_document(manifest).context("invalid image manifest JSON")?;
    ensure!(
        sha256_digest(manifest) == expected_manifest,
        "manifest bytes do not match the expected platform digest"
    );
    ensure!(
        ["manifests", "artifactType", "subject"]
            .iter()
            .all(|field| document.get(field).is_none()),
        "expected a runnable single-platform image manifest"
    );
    let manifest_size = manifest.len() as u64;
    let manifest: Manifest = serde_json::from_value(document).context("invalid image manifest")?;
    ensure!(
        manifest.schema_version == 2,
        "unsupported image manifest schema"
    );
    let media_type = match manifest.config.media_type.as_str() {
        OCI_CONFIG => OCI_MANIFEST,
        DOCKER_CONFIG => DOCKER_MANIFEST,
        _ => anyhow::bail!("unsupported image config media type"),
    };
    ensure!(
        manifest
            .media_type
            .as_ref()
            .is_none_or(|value| value == media_type),
        "image manifest media type does not match its config"
    );
    ensure!(
        manifest.config.size == config.len() as u64
            && manifest.config.size > 0
            && config.len() <= MAX_OCI_JSON_BYTES,
        "image config size does not match the manifest"
    );
    let config_digest = sha256_digest(config);
    ensure!(
        manifest.config.digest == config_digest,
        "image config bytes do not match the manifest"
    );
    let config: ImageConfig = parse_document(config).context("invalid image config JSON")?;
    ensure!(
        config.platform.canonical()? == platform,
        "image config platform does not match the required platform"
    );
    if let Some(advertised) = manifest.config.platform {
        ensure!(
            advertised.canonical()? == platform,
            "image config descriptor platform does not match the required platform"
        );
    }
    ensure!(
        config.rootfs.r#type == "layers" && config.rootfs.diff_ids.len() == manifest.layers.len(),
        "image config rootfs does not match the manifest layers"
    );
    for (layer, diff_id) in manifest.layers.iter().zip(config.rootfs.diff_ids) {
        validate_digest(&layer.digest).context("invalid manifest layer digest")?;
        validate_digest(&diff_id).context("invalid image config diff ID")?;
        ensure!(
            layer.size > 0
                && matches!(
                    layer.media_type.as_str(),
                    "application/vnd.oci.image.layer.v1.tar"
                        | "application/vnd.oci.image.layer.v1.tar+gzip"
                        | "application/vnd.oci.image.layer.v1.tar+zstd"
                        | "application/vnd.docker.image.rootfs.diff.tar"
                        | "application/vnd.docker.image.rootfs.diff.tar.gzip"
                ),
            "unsupported image layer"
        );
    }
    Ok(OciImageIdentity {
        manifest_digest: expected_manifest.to_owned(),
        manifest_size,
        manifest_media_type: media_type.to_owned(),
        config_digest,
        platform,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerObservation {
    pub id: String,
    pub status: String,
    pub running: bool,
    pub exit_code: i64,
    pub started_at: String,
    pub finished_at: String,
}

impl ContainerObservation {
    pub fn verify_completed_measurement(&self) -> Result<()> {
        validate_container_id(&self.id)?;
        ensure!(
            self.status == "exited"
                && !self.running
                && self.exit_code == 0
                && recorded_utc_time(&self.started_at)
                && recorded_utc_time(&self.finished_at),
            "measurement container did not exit successfully"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspect {
    id: String,
    image: String,
    platform: String,
    image_manifest_descriptor: Descriptor,
    restart_count: u64,
    state: State,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    status: String,
    running: bool,
    paused: bool,
    restarting: bool,
    #[serde(rename = "OOMKilled")]
    oom_killed: bool,
    dead: bool,
    pid: u64,
    exit_code: i64,
    error: String,
    started_at: String,
    finished_at: String,
}

fn recorded_utc_time(value: &str) -> bool {
    let bytes = value.as_bytes();
    if value == ZERO_TIME || !(20..=30).contains(&bytes.len()) || !value.ends_with('Z') {
        return false;
    }
    let date = &bytes[..19];
    let valid_date = date.iter().enumerate().all(|(index, byte)| match index {
        4 | 7 => *byte == b'-',
        10 => *byte == b'T',
        13 | 16 => *byte == b':',
        _ => byte.is_ascii_digit(),
    });
    let fraction = &bytes[19..bytes.len() - 1];
    valid_date
        && (fraction.is_empty()
            || (fraction.len() >= 2
                && fraction[0] == b'.'
                && fraction[1..].iter().all(u8::is_ascii_digit)))
}

/// Interpret a fresh `docker container inspect` response supplied by the
/// runner. Only the daemon's platform-specific descriptor establishes image
/// identity. The top-level image ID can refer to the multi-platform index.
pub fn verify_container(
    inspect: &[u8],
    expected_id: &str,
    identity: &OciImageIdentity,
) -> Result<ContainerObservation> {
    validate_container_id(expected_id)?;
    identity.validate()?;
    let [container]: [Inspect; 1] = parse_document(inspect).context(
        "expected Docker inspect to report one container with an image manifest descriptor",
    )?;
    ensure!(
        container.id == expected_id,
        "Docker reported a different container ID"
    );
    validate_digest(&container.image).context("invalid Docker image ID")?;
    ensure!(
        container.platform == "linux",
        "Docker container platform must be Linux"
    );
    let descriptor = container.image_manifest_descriptor;
    ensure!(
        descriptor.media_type == identity.manifest_media_type
            && descriptor.digest == identity.manifest_digest
            && descriptor.size == identity.manifest_size,
        "Docker container has a different platform image manifest"
    );
    if let Some(advertised) = descriptor.platform {
        ensure!(
            advertised.canonical()? == identity.platform,
            "Docker container has a different image platform"
        );
    }
    let state = container.state;
    ensure!(
        container.restart_count == 0
            && !state.paused
            && !state.restarting
            && !state.dead
            && !state.oom_killed
            && state.error.is_empty(),
        "Docker container state is unsuitable for qualification"
    );
    let coherent = match state.status.as_str() {
        "created" => {
            !state.running
                && state.pid == 0
                && state.exit_code == 0
                && state.started_at == ZERO_TIME
                && state.finished_at == ZERO_TIME
        }
        "running" => {
            state.running
                && state.pid > 0
                && state.exit_code == 0
                && recorded_utc_time(&state.started_at)
                && state.finished_at == ZERO_TIME
        }
        "exited" => {
            !state.running
                && state.pid == 0
                && (0..=255).contains(&state.exit_code)
                && recorded_utc_time(&state.started_at)
                && recorded_utc_time(&state.finished_at)
        }
        _ => false,
    };
    ensure!(
        coherent,
        "Docker reported an inconsistent container lifecycle state"
    );
    Ok(ContainerObservation {
        id: container.id,
        status: state.status,
        running: state.running,
        exit_code: state.exit_code,
        started_at: state.started_at,
        finished_at: state.finished_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn image() -> (Value, Vec<u8>) {
        let config = serde_json::to_vec(&json!({
            "os": "linux",
            "architecture": "arm64",
            "rootfs": {"type": "layers", "diff_ids": [sha256_digest(b"diff")]},
        }))
        .unwrap();
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": sha256_digest(&config),
                "size": config.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": sha256_digest(b"layer"),
                "size": 1024,
            }],
        });
        (manifest, config)
    }

    fn parse_manifest(manifest: &Value, config: &[u8], platform: &str) -> Result<OciImageIdentity> {
        let manifest = serde_json::to_vec(manifest)?;
        parse_image(&manifest, config, &sha256_digest(&manifest), platform)
    }

    fn inspection(id: &str, identity: &OciImageIdentity) -> Value {
        json!({
            "Id": id,
            "Image": sha256_digest(b"index target"),
            "Platform": "linux",
            "RestartCount": 0,
            "ImageManifestDescriptor": {
                "mediaType": identity.manifest_media_type,
                "digest": identity.manifest_digest,
                "size": identity.manifest_size,
                "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"},
            },
            "State": {
                "Status": "running",
                "Running": true,
                "Paused": false,
                "Restarting": false,
                "OOMKilled": false,
                "Dead": false,
                "Error": "",
                "Pid": 23,
                "ExitCode": 0,
                "StartedAt": "2026-11-30T13:45:02.242116518Z",
                "FinishedAt": ZERO_TIME,
            },
        })
    }

    fn verify_document(
        inspect: &Value,
        id: &str,
        identity: &OciImageIdentity,
    ) -> Result<ContainerObservation> {
        verify_container(&serde_json::to_vec(&[inspect])?, id, identity)
    }

    #[test]
    fn accepts_exact_manifest_and_config_with_default_arm_variant() -> Result<()> {
        let (manifest, config) = image();
        let bytes = serde_json::to_vec(&manifest)?;
        let identity = parse_manifest(&manifest, &config, "linux/arm64/v8")?;
        assert_eq!(identity.manifest_digest, sha256_digest(&bytes));
        assert_eq!(identity.manifest_size, bytes.len() as u64);
        assert_eq!(identity.config_digest, sha256_digest(&config));
        assert_eq!(identity.platform, "linux/arm64");
        identity.validate()?;
        assert!(parse_manifest(&manifest, &config, "linux/arm64/v9").is_err());
        assert!(parse_manifest(&manifest, &config, "linux/amd64").is_err());
        Ok(())
    }

    #[test]
    fn distinguishes_single_image_manifest_media_families() -> Result<()> {
        let (mut manifest, config) = image();
        manifest.as_object_mut().unwrap().remove("mediaType");
        assert_eq!(
            parse_manifest(&manifest, &config, "linux/arm64")?.manifest_media_type,
            OCI_MANIFEST
        );
        manifest["mediaType"] = json!(DOCKER_MANIFEST);
        assert!(parse_manifest(&manifest, &config, "linux/arm64").is_err());
        manifest["config"]["mediaType"] = json!(DOCKER_CONFIG);
        manifest["layers"][0]["mediaType"] =
            json!("application/vnd.docker.image.rootfs.diff.tar.gzip");
        assert_eq!(
            parse_manifest(&manifest, &config, "linux/arm64")?.manifest_media_type,
            DOCKER_MANIFEST
        );
        Ok(())
    }

    #[test]
    fn rejects_different_bytes_or_wrong_descriptor_size() -> Result<()> {
        let (mut manifest, config) = image();
        let bytes = serde_json::to_vec(&manifest)?;
        let approved = sha256_digest(&bytes);
        let with_whitespace = [bytes.as_slice(), b"\n"].concat();
        assert!(parse_image(&with_whitespace, &config, &approved, "linux/arm64").is_err());
        let mut changed_config = config.clone();
        let index = changed_config
            .iter()
            .position(|byte| *byte == b'l')
            .unwrap();
        changed_config[index] = b'L';
        assert!(parse_image(&bytes, &changed_config, &approved, "linux/arm64").is_err());
        manifest["config"]["size"] = json!(config.len() + 1);
        assert!(parse_manifest(&manifest, &config, "linux/arm64").is_err());
        Ok(())
    }

    #[test]
    fn rejects_index_and_non_runnable_documents() -> Result<()> {
        let (manifest, config) = image();
        for bad in [
            json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}),
            json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"config":manifest["config"],"layers":[]}),
            json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"config":manifest["config"],"layers":manifest["layers"],"artifactType":"example/report"}),
        ] {
            assert!(parse_manifest(&bad, &config, "linux/arm64").is_err());
        }
        let duplicate = br#"{"schemaVersion":2,"schemaVersion":2,"config":{},"layers":[]}"#;
        assert!(parse_image(duplicate, &config, &sha256_digest(duplicate), "linux/arm64").is_err());
        let large = vec![b' '; MAX_OCI_JSON_BYTES + 1];
        assert!(parse_image(&large, &config, &sha256_digest(&large), "linux/arm64").is_err());
        Ok(())
    }

    #[test]
    fn inspection_uses_exact_platform_manifest_not_index_or_config_id() -> Result<()> {
        let (mut manifest, config) = image();
        let approved = parse_manifest(&manifest, &config, "linux/arm64")?;
        manifest["annotations"] = json!({"org.example.name": "different manifest"});
        let other = parse_manifest(&manifest, &config, "linux/arm64")?;
        assert_eq!(approved.config_digest, other.config_digest);
        assert_ne!(approved.manifest_digest, other.manifest_digest);
        let id = sha256_hex(b"fixture container");
        let inspect = inspection(&id, &approved);
        let actual = verify_document(&inspect, &id, &approved)?;
        assert!(actual.running);
        assert_eq!(actual.id, id);
        assert!(verify_document(&inspect, &id, &other).is_err());
        assert!(verify_document(&inspect, &sha256_hex(b"different container"), &approved).is_err());

        let mut inspect = inspect;
        inspect["Image"] = json!(approved.manifest_digest);
        inspect
            .as_object_mut()
            .unwrap()
            .remove("ImageManifestDescriptor");
        assert!(verify_document(&inspect, &id, &approved).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unexpected_descriptor_platform_size_or_media_type() -> Result<()> {
        let (manifest, config) = image();
        let identity = parse_manifest(&manifest, &config, "linux/arm64")?;
        let id = sha256_hex(b"fixture container");
        for (field, value) in [
            ("platform", json!({"os":"linux","architecture":"amd64"})),
            ("mediaType", json!(DOCKER_MANIFEST)),
            ("size", json!(identity.manifest_size + 1)),
        ] {
            let mut inspect = inspection(&id, &identity);
            inspect["ImageManifestDescriptor"][field] = value;
            assert!(verify_document(&inspect, &id, &identity).is_err());
        }
        let mut inspect = inspection(&id, &identity);
        inspect["ImageManifestDescriptor"]
            .as_object_mut()
            .unwrap()
            .remove("platform");
        assert!(verify_document(&inspect, &id, &identity).is_ok());
        Ok(())
    }

    #[test]
    fn accepts_coherent_created_and_exited_states_and_rejects_failed_coverage() -> Result<()> {
        let (manifest, config) = image();
        let identity = parse_manifest(&manifest, &config, "linux/arm64")?;
        let id = sha256_hex(b"fixture container");
        let mut inspect = inspection(&id, &identity);
        inspect["State"]["Running"] = json!(false);
        inspect["State"]["Pid"] = json!(0);
        inspect["State"]["Status"] = json!("exited");
        inspect["State"]["FinishedAt"] = json!("2026-11-30T13:45:05Z");
        assert_eq!(verify_document(&inspect, &id, &identity)?.status, "exited");
        inspect["State"]["StartedAt"] = json!(ZERO_TIME);
        assert!(verify_document(&inspect, &id, &identity).is_err());
        inspect["State"]["Status"] = json!("created");
        inspect["State"]["FinishedAt"] = json!(ZERO_TIME);
        assert_eq!(verify_document(&inspect, &id, &identity)?.status, "created");
        for (field, value) in [
            ("Paused", json!(true)),
            ("OOMKilled", json!(true)),
            ("Dead", json!(true)),
        ] {
            let mut changed = inspect.clone();
            changed["State"][field] = value;
            assert!(verify_document(&changed, &id, &identity).is_err());
        }
        inspect["RestartCount"] = json!(1);
        assert!(verify_document(&inspect, &id, &identity).is_err());
        Ok(())
    }
}
