//! Verify published OCI evidence for every image in a Kubernetes Pod admission request.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use ow_admission::{Envelope, MAX_SIGNATURES};
use ow_core::{effects::parse_exact_json, interface::sha256_hex};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    files::ReadBudget,
    oci_identity::{OciImageIdentity, parse_image, validate_digest},
    parse_json,
    suite::parse_attestations,
    validate_sha256,
};

pub(crate) const MAX_REVIEW_BYTES: usize = 2 * 1024 * 1024;
const MAX_RELEASES: usize = 128;
const MAX_ATTESTATIONS_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMAGES: usize = 16;
const VERSION: &str = "admission.k8s.io/v1";
const KIND: &str = "AdmissionReview";

#[derive(Clone, Copy, Debug)]
pub(crate) enum DenialReason {
    InvalidPodProfile,
    ImageNotConfigured,
    PodProfileMismatch,
    EvidenceRejected,
    VerificationBudgetExceeded,
}

impl DenialReason {
    fn status(self) -> Value {
        let (reason, message) = match self {
            Self::InvalidPodProfile => (
                "OpenWitnessInvalidPodProfile",
                "OpenWitness requires a supported platform-pinned OCI Pod profile",
            ),
            Self::ImageNotConfigured => (
                "OpenWitnessImageNotConfigured",
                "OpenWitness requires an OCI release for every Pod image in the requested namespace and platform",
            ),
            Self::PodProfileMismatch => (
                "OpenWitnessPodProfileMismatch",
                "OpenWitness requires the Pod spec pinned by the release policy",
            ),
            Self::EvidenceRejected => (
                "OpenWitnessEvidenceRejected",
                "OpenWitness requires valid OCI evidence for every platform-pinned Pod image",
            ),
            Self::VerificationBudgetExceeded => (
                "OpenWitnessVerificationBudgetExceeded",
                "OpenWitness could not check the OCI evidence within its verification budget",
            ),
        };
        json!({"code": 403, "reason": reason, "message": message})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KubernetesReleaseFile {
    namespace: String,
    image: String,
    subject: String,
    platform: String,
    manifest: PathBuf,
    config: PathBuf,
    attestation: Option<PathBuf>,
    scenario_attestations: Option<PathBuf>,
    #[serde(default)]
    pod_profile_sha256: Option<String>,
}

pub(crate) struct KubernetesRelease {
    pub(crate) subject: String,
    pub(crate) image: OciImageIdentity,
    pub(crate) evidence: KubernetesEvidence,
    attestation_sha256: String,
    pod_profile_sha256: Option<String>,
}

pub(crate) enum KubernetesEvidence {
    Single(Envelope),
    Suite(BTreeMap<String, Envelope>),
}

fn validate_envelope(envelope: &Envelope) -> Result<()> {
    ensure!(
        !envelope.signatures.is_empty() && envelope.signatures.len() <= MAX_SIGNATURES,
        "invalid number of Kubernetes OCI attestation signatures"
    );
    Ok(())
}

#[derive(Default)]
pub(crate) struct KubernetesCatalog(BTreeMap<String, BTreeMap<String, KubernetesRelease>>);

impl KubernetesCatalog {
    pub(crate) fn load(
        parent: &Path,
        files: Vec<KubernetesReleaseFile>,
        budget: &mut ReadBudget,
    ) -> Result<Self> {
        ensure!(files.len() <= MAX_RELEASES, "too many Kubernetes releases");
        let mut catalog = Self::default();
        let mut evidence_bytes = 0;
        for file in files {
            ensure!(
                valid_namespace(&file.namespace),
                "invalid Kubernetes namespace"
            );
            let digest = image_digest(&file.image)?;
            if let Some(profile) = &file.pod_profile_sha256 {
                validate_sha256(profile).context("invalid Kubernetes Pod profile pin")?;
            }
            ensure!(
                matches!(file.platform.as_str(), "linux/amd64" | "linux/arm64"),
                "Kubernetes releases require linux/amd64 or linux/arm64"
            );
            let manifest = budget.read_text(&parent.join(&file.manifest))?;
            let config = budget.read_text(&parent.join(&file.config))?;
            let image = parse_image(
                manifest.as_bytes(),
                config.as_bytes(),
                digest,
                &file.platform,
            )?;
            let (path, suite) = match (&file.attestation, &file.scenario_attestations) {
                (Some(path), None) => (path, false),
                (None, Some(path)) => (path, true),
                _ => anyhow::bail!(
                    "Kubernetes release requires exactly one attestation or scenario_attestations file"
                ),
            };
            let attestation = budget.read_text(&parent.join(path))?;
            evidence_bytes += attestation.len();
            ensure!(
                evidence_bytes <= MAX_ATTESTATIONS_BYTES,
                "Kubernetes catalog evidence exceeds byte budget"
            );
            let evidence = if suite {
                let scenarios = parse_attestations(&attestation)?;
                for envelope in scenarios.values() {
                    validate_envelope(envelope)?;
                }
                KubernetesEvidence::Suite(scenarios)
            } else {
                let envelope = parse_json(&attestation)
                    .context("invalid Kubernetes OCI attestation envelope")?;
                validate_envelope(&envelope)?;
                KubernetesEvidence::Single(envelope)
            };
            let release = KubernetesRelease {
                subject: file.subject,
                image,
                attestation_sha256: sha256_hex(attestation.as_bytes()),
                evidence,
                pod_profile_sha256: file.pod_profile_sha256,
            };
            let previous = catalog
                .0
                .entry(file.namespace)
                .or_default()
                .insert(file.image, release);
            ensure!(
                previous.is_none(),
                "duplicate Kubernetes image in namespace"
            );
        }
        Ok(catalog)
    }

    pub(crate) fn releases(&self) -> impl Iterator<Item = &KubernetesRelease> {
        self.0.values().flat_map(|namespace| namespace.values())
    }

    pub(crate) fn revision(&self) -> Result<Option<String>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let entries = self
            .0
            .iter()
            .flat_map(|(namespace, releases)| {
                releases.iter().map(move |(reference, release)| {
                    (
                        namespace,
                        reference,
                        &release.subject,
                        &release.image,
                        &release.attestation_sha256,
                    )
                })
            })
            .collect::<Vec<_>>();
        let profiles: Vec<_> = self
            .0
            .iter()
            .flat_map(|(namespace, releases)| {
                releases.iter().filter_map(move |(reference, release)| {
                    release
                        .pod_profile_sha256
                        .as_deref()
                        .map(|profile| (namespace, reference, profile))
                })
            })
            .collect();
        let encoded = if profiles.is_empty() {
            serde_json::to_vec(&entries)?
        } else {
            serde_json::to_vec(&(
                "openwitness.kubernetes-catalog-profiles/v1",
                entries,
                profiles,
            ))?
        };
        Ok(Some(sha256_hex(&encoded)))
    }

    pub(crate) fn verify(
        &self,
        request: &PodRequest,
        mut decide: impl FnMut(&KubernetesRelease) -> Result<(), DenialReason>,
    ) -> Result<(), DenialReason> {
        let releases = self
            .0
            .get(&request.namespace)
            .ok_or(DenialReason::ImageNotConfigured)?;
        for image in &request.images {
            let release = releases
                .get(image)
                .filter(|release| {
                    release.image.platform.strip_prefix("linux/") == Some(request.arch.as_str())
                })
                .ok_or(DenialReason::ImageNotConfigured)?;
            if release
                .pod_profile_sha256
                .as_deref()
                .is_some_and(|expected| expected != request.profile_sha256)
            {
                return Err(DenialReason::PodProfileMismatch);
            }
            decide(release)?;
        }
        Ok(())
    }
}

/// Fingerprint the finalized Pod spec; scheduling owns nodeName after creation.
pub fn kubernetes_pod_profile_sha256(document: &str) -> Result<String> {
    let pod = parse_exact_json(document)?;
    ensure!(
        pod["apiVersion"] == "v1" && pod["kind"] == "Pod",
        "expected a v1 Pod"
    );
    profile_sha256(&pod["spec"])
}

fn profile_sha256(spec: &Value) -> Result<String> {
    let mut profile = spec.clone();
    profile
        .as_object_mut()
        .context("Pod spec is not an object")?
        .remove("nodeName");
    profile.sort_all_objects();
    Ok(sha256_hex(&serde_json::to_vec(&(
        "openwitness.kubernetes-pod-spec/v1",
        profile,
    ))?))
}

fn image_digest(reference: &str) -> Result<&str> {
    let (name, digest) = reference
        .split_once('@')
        .context("Kubernetes image is missing a digest")?;
    let (registry, repository) = name
        .split_once('/')
        .context("Kubernetes image needs an explicit registry")?;
    ensure!(
        name.len() <= 255
            && !repository.contains(':')
            && repository.split('/').all(|part| !part.is_empty())
            && (registry.contains('.') || registry.contains(':') || registry == "localhost")
            && name.bytes().all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || b".-_/:".contains(&byte)),
        "expected a digest-only image reference with an explicit registry"
    );
    validate_digest(digest)?;
    Ok(digest)
}

fn valid_namespace(namespace: &str) -> bool {
    let text = namespace.as_bytes();
    let label = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=63).contains(&text.len())
        && text.first().is_some_and(label)
        && text.last().is_some_and(label)
        && text.iter().all(|byte| label(byte) || *byte == b'-')
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Review {
    api_version: String,
    kind: String,
    request: AdmissionRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionRequest {
    uid: String,
    resource: Resource,
    #[serde(default)]
    sub_resource: String,
    operation: String,
    namespace: String,
    object: Value,
}

#[derive(Deserialize)]
struct Resource {
    group: String,
    version: String,
    resource: String,
}

pub(crate) struct PodRequest {
    namespace: String,
    arch: String,
    images: BTreeSet<String>,
    profile_sha256: String,
}

impl Review {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let review: Self = parse_json(text)?;
        ensure!(
            review.api_version == VERSION
                && review.kind == KIND
                && (1..=128).contains(&review.request.uid.len()),
            "invalid AdmissionReview envelope"
        );
        Ok(review)
    }

    pub(crate) fn pod(&self) -> Result<PodRequest> {
        let request = &self.request;
        let resource = &request.resource;
        let pod = &request.object;
        ensure!(
            resource.group.is_empty()
                && resource.version == "v1"
                && resource.resource == "pods"
                && matches!(
                    (request.operation.as_str(), request.sub_resource.as_str()),
                    ("CREATE", "") | ("UPDATE", "" | "ephemeralcontainers")
                )
                && pod["apiVersion"] == "v1"
                && pod["kind"] == "Pod"
                && valid_namespace(&request.namespace)
                && pod
                    .pointer("/metadata/namespace")
                    .is_none_or(|value| value == &request.namespace),
            "expected a supported namespaced Pod admission request"
        );
        let spec = &pod["spec"];
        ensure!(
            request.operation != "CREATE" || spec.get("nodeName").is_none_or(|name| name == ""),
            "Pods must be scheduled onto platform-labelled nodes"
        );
        ensure!(
            spec.get("schedulerName")
                .is_none_or(|name| name == "default-scheduler"),
            "Pods must use the default scheduler"
        );
        if let Some(volumes) = spec.get("volumes") {
            let volumes = volumes.as_array().context("invalid Pod volume list")?;
            ensure!(
                volumes.iter().all(|volume| volume.get("image").is_none()),
                "image volumes are outside the admitted OCI profile"
            );
        }
        ensure!(
            spec.pointer("/nodeSelector/kubernetes.io~1os")
                .is_some_and(|value| value == "linux"),
            "Pod must select Linux nodes"
        );
        let arch = spec
            .pointer("/nodeSelector/kubernetes.io~1arch")
            .and_then(Value::as_str)
            .filter(|arch| matches!(*arch, "amd64" | "arm64"))
            .context("Pod must select one supported node architecture")?;
        let app = spec["containers"]
            .as_array()
            .context("missing Pod containers")?;
        ensure!(!app.is_empty(), "Pod has no application containers");
        let mut count = 0;
        let mut images = BTreeSet::new();
        for kind in ["containers", "initContainers", "ephemeralContainers"] {
            let Some(containers) = spec.get(kind) else {
                continue;
            };
            for container in containers
                .as_array()
                .context("invalid Pod container list")?
            {
                count += 1;
                ensure!(count <= MAX_IMAGES, "Pod exceeds the container limit");
                let image = container["image"]
                    .as_str()
                    .context("Pod container is missing an image")?;
                image_digest(image)?;
                images.insert(image.to_owned());
            }
        }
        Ok(PodRequest {
            namespace: request.namespace.clone(),
            arch: arch.to_owned(),
            images,
            profile_sha256: profile_sha256(spec)?,
        })
    }

    pub(crate) fn response(&self, denial: Option<DenialReason>) -> Value {
        let mut response = json!({"uid": self.request.uid, "allowed": denial.is_none()});
        if let Some(reason) = denial {
            response["status"] = reason.status();
        }
        json!({"apiVersion": VERSION, "kind": KIND, "response": response})
    }
}
