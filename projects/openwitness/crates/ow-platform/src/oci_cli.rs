use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use ow_admission::{Envelope, Subject};
use ow_core::effects::Contract;
use ow_core::interface::sha256_hex;
use ow_platform::oci::{
    self, AclMeasurement, AclNetworkMeasurement, ContainerInspection, EgressPolicy,
    NetworkMeasurement, StatefulBinding, StatefulMeasurement, StatefulPeerInspection,
    StatefulPolicy,
};
use ow_platform::oci_identity::{
    ContainerObservation, OciImageIdentity, parse_image, validate_digest,
};

use super::{
    CaptureFiles, ReleasePolicy, decision_exit, digest_file, evidence, load, protect_output,
    read_text, unix_time, write_json,
};

#[derive(Args)]
pub(crate) struct RuntimeFiles {
    #[arg(long)]
    image: PathBuf,
    #[arg(long)]
    inspect: PathBuf,
    #[arg(long)]
    container_id: String,
    #[arg(long, requires = "network_inspect")]
    network_id: Option<String>,
    #[arg(long, requires = "network_id")]
    network_inspect: Option<PathBuf>,
    #[arg(long, requires = "network_id")]
    peer_image: Option<PathBuf>,
    #[arg(long, requires = "network_id")]
    peer_inspect: Option<PathBuf>,
    #[arg(long, requires = "network_id")]
    peer_id: Option<String>,
    #[arg(long, requires_all = ["acl_helper", "network_id"])]
    egress_policy: Option<PathBuf>,
    #[arg(long)]
    acl_helper: Option<String>,
    #[arg(long, requires_all = ["network_id", "stateful_policy", "acl_helper"],
        conflicts_with_all = ["peer_image", "peer_inspect", "peer_id", "egress_policy"])]
    services_inspect: Option<PathBuf>,
    #[arg(long, requires = "services_inspect")]
    stateful_policy: Option<PathBuf>,
    #[arg(long, requires = "services_inspect")]
    stateful_compiler_digest: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceFile {
    name: String,
    id: String,
    image: OciImageIdentity,
    inspection: String,
}

fn service_inspections(files: &[ServiceFile]) -> Vec<StatefulPeerInspection<'_>> {
    files
        .iter()
        .map(|file| StatefulPeerInspection {
            name: &file.name,
            container: ContainerInspection {
                document: &file.inspection,
                id: &file.id,
                image: &file.image,
            },
        })
        .collect()
}

struct StatefulRuntime {
    policy: StatefulPolicy,
    services: BTreeMap<String, OciImageIdentity>,
    service_ids: BTreeMap<String, String>,
}

impl StatefulRuntime {
    fn binding<'a>(&'a self, options: &'a RuntimeFiles) -> Result<StatefulBinding<'a>> {
        Ok(StatefulBinding {
            services: &self.services,
            policy: &self.policy,
            helper_digest: options
                .acl_helper
                .as_deref()
                .context("missing ACL helper digest")?,
            compiler_digest: options.stateful_compiler_digest.as_deref(),
        })
    }
}

struct VerifiedRuntime {
    image: OciImageIdentity,
    observation: ContainerObservation,
    peer_image: Option<OciImageIdentity>,
    egress_policy: Option<EgressPolicy>,
    stateful: Option<StatefulRuntime>,
}

impl RuntimeFiles {
    fn inputs(&self) -> Vec<&Path> {
        let mut inputs = vec![self.image.as_path(), self.inspect.as_path()];
        inputs.extend(self.network_inspect.as_deref());
        inputs.extend(self.peer_image.as_deref());
        inputs.extend(self.peer_inspect.as_deref());
        inputs.extend(self.egress_policy.as_deref());
        inputs.extend(self.services_inspect.as_deref());
        inputs.extend(self.stateful_policy.as_deref());
        inputs
    }

    fn verified(&self) -> Result<VerifiedRuntime> {
        let image = load(&self.image)?;
        let inspect = read_text(&self.inspect)?;
        let egress_policy = self
            .egress_policy
            .as_ref()
            .map(|path| EgressPolicy::parse(&read_text(path)?))
            .transpose()?;
        if let Some(digest) = &self.acl_helper {
            validate_digest(digest)?;
            ensure!(
                egress_policy.is_some() || self.services_inspect.is_some(),
                "ACL helper requires a filtering policy"
            );
        }
        if let Some(services) = &self.services_inspect {
            if let Some(digest) = &self.stateful_compiler_digest {
                validate_digest(digest).context("invalid stateful compiler digest")?;
            }
            let files: Vec<ServiceFile> = load(services)?;
            let peers = service_inspections(&files);
            let policy = StatefulPolicy::parse(&read_text(
                self.stateful_policy
                    .as_ref()
                    .context("missing stateful policy")?,
            )?)?;
            let observation = oci::inspect_stateful_networked(
                ContainerInspection {
                    document: &inspect,
                    id: &self.container_id,
                    image: &image,
                },
                &read_text(
                    self.network_inspect
                        .as_ref()
                        .context("missing network inspect")?,
                )?,
                &peers,
                self.network_id.as_deref().context("missing network ID")?,
                &policy,
            )?;
            let service_ids = files
                .iter()
                .map(|file| (file.name.clone(), file.id.clone()))
                .collect();
            let services = files
                .into_iter()
                .map(|file| (file.name, file.image))
                .collect();
            return Ok(VerifiedRuntime {
                image,
                observation,
                peer_image: None,
                egress_policy: None,
                stateful: Some(StatefulRuntime {
                    policy,
                    services,
                    service_ids,
                }),
            });
        }
        let (observation, peer_image) = if let Some(network_id) = &self.network_id {
            let peer_image = load(self.peer_image.as_ref().context("missing peer image")?)?;
            let target = ContainerInspection {
                document: &inspect,
                id: &self.container_id,
                image: &image,
            };
            let network_document = read_text(
                self.network_inspect
                    .as_ref()
                    .context("missing network inspect")?,
            )?;
            let peer_document =
                read_text(self.peer_inspect.as_ref().context("missing peer inspect")?)?;
            let peer = ContainerInspection {
                document: &peer_document,
                id: self.peer_id.as_deref().context("missing peer ID")?,
                image: &peer_image,
            };
            let observation = match &egress_policy {
                Some(policy) => {
                    oci::inspect_acl_networked(target, &network_document, peer, network_id, policy)?
                }
                None => oci::inspect_networked(target, &network_document, peer, network_id)?,
            };
            (observation, Some(peer_image))
        } else {
            (oci::inspect(&inspect, &self.container_id, &image)?, None)
        };
        Ok(VerifiedRuntime {
            image,
            observation,
            peer_image,
            egress_policy,
            stateful: None,
        })
    }

    fn acl<'a>(&'a self, policy: Option<&'a EgressPolicy>) -> Result<Option<AclMeasurement<'a>>> {
        policy
            .map(|policy| {
                Ok(AclMeasurement {
                    policy,
                    helper_digest: self
                        .acl_helper
                        .as_deref()
                        .context("missing ACL helper digest")?,
                })
            })
            .transpose()
    }
}

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Normalize a consumer's egress policy before preparing runtime objects.
    EgressPolicy {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Normalize the named-service policy for stateful filtering.
    StatefulPolicy {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check the approved platform manifest and the image configuration it references.
    Identify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        platform: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Validate trusted Docker inspect data for the exact container and profile.
    Inspect {
        #[command(flatten)]
        runtime: RuntimeFiles,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check the managed peer before or after it starts on the isolated bridge.
    InspectPeer {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        inspect: PathBuf,
        #[arg(long)]
        container_id: String,
        #[arg(long)]
        network_id: String,
        #[arg(long)]
        network_inspect: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check all managed services and their owned bridge before attaching a workload.
    InspectServices {
        #[arg(long)]
        services_inspect: PathBuf,
        #[arg(long)]
        network_id: String,
        #[arg(long)]
        network_inspect: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Sign a completed measurement from the trusted OCI runner.
    Issue {
        #[command(flatten)]
        capture: CaptureFiles,
        #[command(flatten)]
        runtime: RuntimeFiles,
        #[arg(long)]
        launcher: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long, default_value_t = 86400)]
        ttl_seconds: u64,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Evaluate signed OCI evidence for a new launch or a watched invocation.
    Admit {
        #[command(flatten)]
        runtime: RuntimeFiles,
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        requirements: PathBuf,
        /// Recheck the same running invocation at its exact Docker StartedAt.
        #[arg(long)]
        running_started_at: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    match operation {
        Operation::EgressPolicy { input, output } => {
            protect_output(output.as_deref(), &[&input])?;
            write_json(
                output.as_deref(),
                &EgressPolicy::parse(&read_text(&input)?)?,
            )?;
            Ok(0)
        }
        Operation::StatefulPolicy { input, output } => {
            protect_output(output.as_deref(), &[&input])?;
            write_json(
                output.as_deref(),
                &StatefulPolicy::parse(&read_text(&input)?)?,
            )?;
            Ok(0)
        }
        Operation::Identify {
            manifest,
            config,
            digest,
            platform,
            output,
        } => {
            protect_output(output.as_deref(), &[&manifest, &config])?;
            let image = parse_image(
                read_text(&manifest)?.as_bytes(),
                read_text(&config)?.as_bytes(),
                &digest,
                &platform,
            )?;
            write_json(output.as_deref(), &image)?;
            Ok(0)
        }
        Operation::Inspect { runtime, output } => {
            protect_output(output.as_deref(), &runtime.inputs())?;
            write_json(output.as_deref(), &runtime.verified()?.observation)?;
            Ok(0)
        }
        Operation::InspectPeer {
            image,
            inspect,
            container_id,
            network_id,
            network_inspect,
            output,
        } => {
            protect_output(output.as_deref(), &[&image, &inspect, &network_inspect])?;
            let observation = oci::inspect_peer(
                ContainerInspection {
                    document: &read_text(&inspect)?,
                    id: &container_id,
                    image: &load(&image)?,
                },
                &read_text(&network_inspect)?,
                &network_id,
            )?;
            write_json(output.as_deref(), &observation)?;
            Ok(0)
        }
        Operation::InspectServices {
            services_inspect,
            network_id,
            network_inspect,
            output,
        } => {
            protect_output(output.as_deref(), &[&services_inspect, &network_inspect])?;
            let files: Vec<ServiceFile> = load(&services_inspect)?;
            let result = oci::inspect_stateful_peers(
                &service_inspections(&files),
                &read_text(&network_inspect)?,
                &network_id,
            )?;
            write_json(output.as_deref(), &result)?;
            Ok(0)
        }
        Operation::Issue {
            capture,
            runtime,
            launcher,
            contract,
            subject,
            issuer,
            private_key,
            ttl_seconds,
            output,
        } => {
            let mut inputs = runtime.inputs();
            inputs.extend(
                [
                    &capture.observations,
                    &capture.capture,
                    &launcher,
                    &contract,
                    &private_key,
                ]
                .map(PathBuf::as_path),
            );
            protect_output(output.as_deref(), &inputs)?;
            let VerifiedRuntime {
                image,
                observation,
                peer_image,
                egress_policy,
                stateful,
            } = runtime.verified()?;
            let sha256 = oci::subject_digest(&image)?.to_owned();
            let contract_text = read_text(&contract)?;
            let contract = Contract::parse(&contract_text)?;
            let capture = evidence(&capture.observations, &capture.capture)?;
            let issued_at = capture.execution.completed_at;
            ensure!(
                issued_at <= unix_time()?,
                "capture completion time is in the future"
            );
            let expires_at = issued_at.checked_add(ttl_seconds).context("TTL overflow")?;
            let launcher = digest_file(&launcher)?;
            let payload = if let Some(stateful) = &stateful {
                oci::issue_stateful_payload(
                    capture.execution,
                    &capture.observations,
                    &launcher,
                    &contract,
                    image,
                    &observation,
                    StatefulMeasurement {
                        network_id: runtime
                            .network_id
                            .as_deref()
                            .context("missing network ID")?,
                        service_ids: &stateful.service_ids,
                        binding: stateful.binding(&runtime)?,
                    },
                )?
            } else if let Some(peer_image) = &peer_image {
                let network = NetworkMeasurement {
                    network_id: runtime
                        .network_id
                        .as_deref()
                        .context("missing network ID")?,
                    peer_id: runtime.peer_id.as_deref().context("missing peer ID")?,
                    peer_image,
                };
                match runtime.acl(egress_policy.as_ref())? {
                    Some(acl) => oci::issue_acl_payload(
                        capture.execution,
                        &capture.observations,
                        &launcher,
                        &contract,
                        image,
                        &observation,
                        AclNetworkMeasurement { network, acl },
                    )?,
                    None => oci::issue_network_payload(
                        capture.execution,
                        &capture.observations,
                        &launcher,
                        &contract,
                        image,
                        &observation,
                        network,
                    )?,
                }
            } else {
                oci::issue_payload(
                    capture.execution,
                    &capture.observations,
                    &launcher,
                    &contract,
                    image,
                    &observation,
                )?
            };
            let envelope = ow_admission::issue(
                &issuer,
                read_text(&private_key)?.trim(),
                Subject {
                    name: subject,
                    sha256,
                },
                &sha256_hex(contract_text.as_bytes()),
                issued_at,
                expires_at,
                payload,
            )?;
            write_json(output.as_deref(), &envelope)?;
            Ok(0)
        }
        Operation::Admit {
            runtime,
            attestation,
            contract,
            subject,
            policy,
            requirements,
            running_started_at,
            output,
        } => {
            let mut inputs = runtime.inputs();
            inputs.extend([&attestation, &contract, &policy, &requirements].map(PathBuf::as_path));
            protect_output(output.as_deref(), &inputs)?;
            let policy = ReleasePolicy::load(&contract, &policy, &requirements)?;
            let VerifiedRuntime {
                image,
                observation,
                peer_image,
                egress_policy,
                stateful,
            } = runtime.verified()?;
            if let Some(started_at) = running_started_at {
                ensure!(
                    observation.status == "running" && observation.started_at == started_at,
                    "admission recheck requires the original running invocation"
                );
            } else {
                ensure!(
                    observation.status == "created",
                    "admission requires an unstarted container"
                );
            }
            let envelope: Option<Envelope> = attestation
                .try_exists()?
                .then(|| load(&attestation))
                .transpose()?;
            let now = unix_time()?;
            let decision = if let Some(stateful) = &stateful {
                policy.decide_oci_stateful(
                    subject,
                    &image,
                    stateful.binding(&runtime)?,
                    envelope.as_ref(),
                    now,
                )?
            } else {
                policy.decide_oci_with_acl(
                    subject,
                    &image,
                    peer_image.as_ref(),
                    runtime.acl(egress_policy.as_ref())?,
                    envelope.as_ref(),
                    now,
                )?
            };
            write_json(output.as_deref(), &decision)?;
            Ok(decision_exit(decision.status))
        }
    }
}
