//! Authorize one exact call and durably retain dispatch intent before forwarding.
//!
//! The trusted runner supplies the independently established principal and execution
//! scope. Keep the store on a private local Unix filesystem outside the tool's
//! control. Preserve the store across restarts to retain one-use decisions.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ow_admission::{DISPATCH_PERMIT_PAYLOAD_TYPE, Envelope, Subject, sign_record, verify_record};
use ow_core::interface::sha256_hex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;

use crate::provenance::{Policy, Role, read_record};
use crate::{parse_json, validate_sha256};

pub const PERMIT_SCHEMA: &str = "openwitness.dispatch-permit/v1";
pub const MAX_PERMIT_LIFETIME_SECONDS: u64 = 300;
const MAX_DOCUMENT_BYTES: usize = 24 * 1024;
const INTENT_SCHEMA: &str = "openwitness.dispatch-intent/v1";
const COMPLETION_SCHEMA: &str = "openwitness.dispatch-outcome/v1";
const RECEIPT_SCHEMA: &str = "openwitness.dispatch-receipt/v1";

/// Stable business identity selected by the trusted operator and signed in a permit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BusinessOperation {
    pub tenant: String,
    pub id: String,
    pub source_id: String,
}

impl BusinessOperation {
    pub fn validate(&self) -> Result<()> {
        for (field, value) in [("tenant", &self.tenant), ("operation ID", &self.id)] {
            ensure!(
                (1..=128).contains(&value.len())
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    }),
                "invalid business operation {field}"
            );
        }
        validate_sha256(&self.source_id).context("invalid business operation source ID")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub principal: String,
    pub run_id: String,
    pub artifact_sha256: String,
    pub scenario_sha256: String,
    pub configuration_sha256: String,
    pub interface_sha256: String,
    pub call_id: String,
    pub tool: String,
    pub arguments_sha256: String,
    pub policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_operation: Option<BusinessOperation>,
}

impl Scope {
    fn validate(&self) -> Result<()> {
        for (field, value) in [
            ("principal", &self.principal),
            ("run ID", &self.run_id),
            ("call ID", &self.call_id),
            ("tool", &self.tool),
        ] {
            Subject::validate_name(value).with_context(|| format!("invalid dispatch {field}"))?;
        }
        for (field, value) in [
            ("artifact", &self.artifact_sha256),
            ("scenario", &self.scenario_sha256),
            ("configuration", &self.configuration_sha256),
            ("interface", &self.interface_sha256),
            ("arguments", &self.arguments_sha256),
            ("policy", &self.policy_sha256),
        ] {
            validate_sha256(value).with_context(|| format!("invalid dispatch {field} digest"))?;
        }
        if let Some(operation) = &self.business_operation {
            operation.validate()?;
        }
        Ok(())
    }

    /// Bind a recipient-side retry to the same approved operation across runners.
    pub fn business_request_sha256(&self) -> Result<Option<String>> {
        self.business_operation
            .as_ref()
            .map(|operation| {
                let bytes = serde_json::to_vec(&(
                    "openwitness.business-mutation/v1",
                    operation,
                    &self.principal,
                    &self.artifact_sha256,
                    &self.interface_sha256,
                    &self.tool,
                    &self.arguments_sha256,
                ))?;
                Ok(sha256_hex(&bytes))
            })
            .transpose()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub schema: String,
    pub issuer: String,
    pub scope: Scope,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Permit {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == PERMIT_SCHEMA,
            "invalid dispatch permit schema"
        );
        Subject::validate_name(&self.issuer).context("invalid dispatch permit issuer")?;
        self.scope.validate()?;
        ensure!(
            self.issued_at > 0
                && self
                    .expires_at
                    .checked_sub(self.issued_at)
                    .is_some_and(|duration| (1..=MAX_PERMIT_LIFETIME_SECONDS).contains(&duration)),
            "dispatch permit validity must last between 1 and {MAX_PERMIT_LIFETIME_SECONDS} seconds"
        );
        Ok(())
    }
}

/// A permit authenticated against independently pinned bytes and policy.
#[derive(Debug)]
pub struct VerifiedPermit {
    permit: Permit,
    permit_sha256: String,
}

impl VerifiedPermit {
    pub fn scope(&self) -> &Scope {
        &self.permit.scope
    }

    pub fn expires_at(&self) -> u64 {
        self.permit.expires_at
    }

    pub fn authorize(&self, expected: &Scope, now: u64) -> Result<()> {
        ensure!(
            &self.permit.scope == expected,
            "dispatch permit does not match the call scope"
        );
        ensure!(
            self.permit.issued_at <= now && now < self.permit.expires_at,
            "dispatch permit is outside its validity window"
        );
        Ok(())
    }
}

pub fn policy_sha256(policy: &Policy) -> Result<String> {
    policy.fingerprint()
}

pub fn sign(permit: &Permit, private_key_hex: &str) -> Result<Envelope> {
    permit.validate()?;
    sign_record(
        DISPATCH_PERMIT_PAYLOAD_TYPE,
        &serde_json::to_vec(permit)?,
        &permit.issuer,
        private_key_hex,
    )
}

pub fn authenticate(
    permit_text: &str,
    pinned_permit_sha256: &str,
    policy: &Policy,
    pinned_policy_sha256: &str,
) -> Result<VerifiedPermit> {
    validate_sha256(pinned_permit_sha256).context("invalid expected dispatch permit digest")?;
    validate_sha256(pinned_policy_sha256).context("invalid expected dispatch policy digest")?;
    ensure!(
        permit_text.len() <= MAX_DOCUMENT_BYTES,
        "dispatch permit exceeds byte limit"
    );
    ensure!(
        sha256_hex(permit_text.as_bytes()) == pinned_permit_sha256,
        "dispatch permit does not match its independently supplied digest"
    );
    ensure!(
        policy_sha256(policy)? == pinned_policy_sha256,
        "dispatch policy does not match its independently supplied digest"
    );
    let (envelope, permit): (_, Permit) = read_record(permit_text, DISPATCH_PERMIT_PAYLOAD_TYPE)?;
    permit.validate()?;
    ensure!(
        permit.scope.policy_sha256 == pinned_policy_sha256,
        "dispatch permit belongs to a different policy"
    );
    let key = policy.key(&permit.issuer, Role::Authorizer)?;
    verify_record(&envelope, DISPATCH_PERMIT_PAYLOAD_TYPE, &permit.issuer, key)?;
    Ok(VerifiedPermit {
        permit,
        permit_sha256: pinned_permit_sha256.to_owned(),
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Unknown,
    Succeeded,
    Failed,
}

/// Identity of the loopback test service selected by the trusted runner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StandTarget {
    pub address: SocketAddrV4,
    pub epoch: String,
}

impl StandTarget {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.address.ip() == &Ipv4Addr::LOCALHOST && self.address.port() != 0,
            "attribution stand must be an IPv4 loopback endpoint"
        );
        validate_sha256(&self.epoch).context("invalid attribution stand epoch")
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub schema: String,
    pub scope: Scope,
    pub issuer: String,
    pub permit_sha256: String,
    pub intent_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_stand: Option<StandTarget>,
}

impl Intent {
    fn validate(&self, run_id: &str, call_id: &str) -> Result<()> {
        ensure!(
            self.schema == INTENT_SCHEMA,
            "invalid dispatch intent schema"
        );
        self.scope.validate()?;
        ensure!(
            self.scope.run_id == run_id && self.scope.call_id == call_id,
            "dispatch intent belongs to a different run or call"
        );
        Subject::validate_name(&self.issuer).context("invalid dispatch intent issuer")?;
        validate_sha256(&self.permit_sha256)?;
        ensure!(self.intent_at > 0, "invalid dispatch intent time");
        ensure!(
            self.scope.business_operation.is_none() || self.attribution_stand.is_some(),
            "business operation requires an attribution stand"
        );
        if let Some(stand) = &self.attribution_stand {
            stand.validate()?;
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    schema: String,
    intent_sha256: String,
    outcome: Outcome,
    recorded_at: u64,
}

impl Completion {
    fn validate(&self, intent: &Intent) -> Result<()> {
        ensure!(
            self.schema == COMPLETION_SCHEMA,
            "invalid dispatch outcome schema"
        );
        ensure!(
            self.intent_sha256 == intent.digest()?,
            "dispatch outcome belongs to a different intent"
        );
        ensure!(self.outcome != Outcome::Unknown, "invalid dispatch outcome");
        ensure!(
            self.recorded_at >= intent.intent_at,
            "dispatch outcome predates its intent"
        );
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Receipt {
    pub schema: &'static str,
    pub intent: Intent,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<u64>,
}

impl Receipt {
    fn new(intent: Intent, completion: Option<Completion>) -> Self {
        let (outcome, recorded_at) = completion.map_or((Outcome::Unknown, None), |record| {
            (record.outcome, Some(record.recorded_at))
        });
        Self {
            schema: RECEIPT_SCHEMA,
            intent,
            outcome,
            recorded_at,
        }
    }
}

/// A durable one-use authorization store managed by the trusted runner.
pub struct Store {
    path: PathBuf,
    directory: File,
    metadata: Metadata,
}

/// Proof that the intent was durably recorded. Dropping this handle leaves the outcome unknown.
pub struct Pending<'store> {
    store: &'store Store,
    key: String,
    intent: Intent,
}

impl Pending<'_> {
    pub fn intent(&self) -> &Intent {
        &self.intent
    }

    /// Record the outcome only after receiving a confirmed reply.
    pub fn finish(self, outcome: Outcome, now: u64) -> Result<Receipt> {
        let completion = Completion {
            schema: COMPLETION_SCHEMA.to_owned(),
            intent_sha256: self.intent.digest()?,
            outcome,
            recorded_at: now,
        };
        completion.validate(&self.intent)?;
        self.store
            .write_immutable(&self.key, "outcome", &completion)?;
        Ok(Receipt::new(self.intent, Some(completion)))
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = path;
            anyhow::bail!("the dispatch store requires a local Unix filesystem");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let expected = path
                .symlink_metadata()
                .context("inspect dispatch store directory")?;
            let path = path
                .canonicalize()
                .context("resolve dispatch store directory")?;
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&path)
                .context("open dispatch store directory")?;
            let metadata = directory.metadata()?;
            check_directory(&expected, &metadata)?;
            Ok(Self {
                path,
                directory,
                metadata,
            })
        }
    }

    /// Reserve the exact run and call slot before sending any bytes upstream.
    pub fn begin(&self, permit: &VerifiedPermit, scope: &Scope, now: u64) -> Result<Pending<'_>> {
        self.begin_with_stand(permit, scope, now, None)
    }

    pub fn begin_with_stand(
        &self,
        permit: &VerifiedPermit,
        scope: &Scope,
        now: u64,
        attribution_stand: Option<StandTarget>,
    ) -> Result<Pending<'_>> {
        permit.authorize(scope, now)?;
        ensure!(
            scope.business_operation.is_none() || attribution_stand.is_some(),
            "business operation requires an attribution stand"
        );
        if let Some(stand) = &attribution_stand {
            stand.validate()?;
        }
        let key = record_key(&scope.run_id, &scope.call_id)?;
        match self.record_path(&key, "outcome").symlink_metadata() {
            Ok(_) => anyhow::bail!("dispatch slot already has a recorded outcome"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect previous dispatch outcome"),
        }
        let intent = Intent {
            schema: INTENT_SCHEMA.to_owned(),
            scope: scope.clone(),
            issuer: permit.permit.issuer.clone(),
            permit_sha256: permit.permit_sha256.clone(),
            intent_at: now,
            attribution_stand,
        };
        self.write_immutable(&key, "intent", &intent)
            .context("could not reserve dispatch slot")?;
        Ok(Pending {
            store: self,
            key,
            intent,
        })
    }

    pub fn read(&self, run_id: &str, call_id: &str) -> Result<Receipt> {
        self.check_directory()?;
        let key = record_key(run_id, call_id)?;
        let intent: Intent = self
            .read_file(&key, "intent")?
            .context("no recorded dispatch intent for this run and call")?;
        intent.validate(run_id, call_id)?;
        let completion: Option<Completion> = self.read_file(&key, "outcome")?;
        if let Some(record) = &completion {
            record.validate(&intent)?;
        }
        self.check_directory()?;
        Ok(Receipt::new(intent, completion))
    }

    fn write_immutable(&self, key: &str, kind: &str, record: &impl Serialize) -> Result<()> {
        self.check_directory()?;
        let mut pending = NamedTempFile::new_in(&self.path)?;
        self.check_file(&pending.as_file().metadata()?)?;
        serde_json::to_writer(&mut pending, record)?;
        pending.write_all(b"\n")?;
        pending
            .as_file()
            .sync_all()
            .context("sync dispatch record")?;
        self.check_directory()?;
        pending
            .persist_noclobber(self.record_path(key, kind))
            .with_context(|| {
                format!("store dispatch {kind} without overwriting an existing record")
            })?;
        self.directory
            .sync_all()
            .context("sync dispatch store directory")?;
        self.check_directory()
    }

    fn read_file<T: DeserializeOwned>(&self, key: &str, kind: &str) -> Result<Option<T>> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match options.open(self.record_path(key, kind)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("open dispatch {kind}")),
        };
        self.check_file(&file.metadata()?)?;
        let mut text = String::new();
        file.take(MAX_DOCUMENT_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("read dispatch {kind}"))?;
        ensure!(
            text.len() <= MAX_DOCUMENT_BYTES,
            "dispatch record exceeds byte limit"
        );
        Ok(Some(
            parse_json(&text).with_context(|| format!("invalid dispatch {kind}"))?,
        ))
    }

    fn record_path(&self, key: &str, kind: &str) -> PathBuf {
        self.path.join(format!("{key}.{kind}.json"))
    }

    fn check_directory(&self) -> Result<()> {
        check_directory(&self.path.symlink_metadata()?, &self.metadata)
    }

    fn check_file(&self, metadata: &Metadata) -> Result<()> {
        ensure!(
            metadata.is_file(),
            "dispatch store entries must be regular files"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                metadata.uid() == self.metadata.uid()
                    && metadata.dev() == self.metadata.dev()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o077 == 0,
                "dispatch store files must be private and owned by the directory owner"
            );
        }
        Ok(())
    }
}

fn check_directory(expected: &Metadata, actual: &Metadata) -> Result<()> {
    ensure!(
        expected.is_dir() && actual.is_dir(),
        "dispatch store must be a directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            expected.mode() & 0o077 == 0 && actual.mode() & 0o077 == 0,
            "dispatch store must be private"
        );
        ensure!(
            (expected.dev(), expected.ino(), expected.uid())
                == (actual.dev(), actual.ino(), actual.uid()),
            "dispatch store directory changed"
        );
    }
    Ok(())
}

fn record_key(run_id: &str, call_id: &str) -> Result<String> {
    Subject::validate_name(run_id).context("invalid dispatch run ID")?;
    Subject::validate_name(call_id).context("invalid dispatch call ID")?;
    Ok(sha256_hex(&serde_json::to_vec(&(run_id, call_id))?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ow_admission::generate_keypair;

    use super::*;
    use crate::provenance::{Issuer, POLICY_SCHEMA};

    struct Fixture {
        policy: Policy,
        permit: Permit,
        authorizer_key: String,
        observer_key: String,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let (authorizer_key, authorizer_public) = generate_keypair()?;
            let (observer_key, observer_public) = generate_keypair()?;
            let (_, checkpoint_public) = generate_keypair()?;
            let policy = Policy {
                schema: POLICY_SCHEMA.to_owned(),
                issuers: BTreeMap::from([
                    (
                        "authorizer".to_owned(),
                        Issuer {
                            role: Role::Authorizer,
                            public_key: authorizer_public,
                        },
                    ),
                    (
                        "observer".to_owned(),
                        Issuer {
                            role: Role::Observer,
                            public_key: observer_public,
                        },
                    ),
                    (
                        "checkpoint".to_owned(),
                        Issuer {
                            role: Role::Checkpoint,
                            public_key: checkpoint_public,
                        },
                    ),
                ]),
            };
            let permit = Permit {
                schema: PERMIT_SCHEMA.to_owned(),
                issuer: "authorizer".to_owned(),
                issued_at: 10,
                expires_at: 12,
                scope: Scope {
                    principal: "fixture/operator".to_owned(),
                    run_id: "fixture-run".to_owned(),
                    artifact_sha256: "1".repeat(64),
                    scenario_sha256: "2".repeat(64),
                    configuration_sha256: "3".repeat(64),
                    interface_sha256: "4".repeat(64),
                    call_id: "1".to_owned(),
                    tool: "fixture_update".to_owned(),
                    arguments_sha256: "5".repeat(64),
                    policy_sha256: policy_sha256(&policy)?,
                    business_operation: None,
                },
            };
            Ok(Self {
                policy,
                permit,
                authorizer_key,
                observer_key,
            })
        }

        fn verified(&self) -> Result<VerifiedPermit> {
            let permitted = sealed(&self.permit, &self.authorizer_key)?;
            authenticate(
                &permitted,
                &sha256_hex(permitted.as_bytes()),
                &self.policy,
                &self.permit.scope.policy_sha256,
            )
        }
    }

    fn sealed(permit: &Permit, seed: &str) -> Result<String> {
        let envelope = sign(permit, seed)?;
        Ok(format!("{}\n", serde_json::to_string(&envelope)?))
    }

    #[test]
    fn business_fingerprint_separates_request_from_dispatch_attempt() -> Result<()> {
        let mut fixture = Fixture::new()?;
        assert_eq!(fixture.permit.scope.business_request_sha256()?, None);
        fixture.permit.scope.business_operation = Some(BusinessOperation {
            tenant: "tenant-1".to_owned(),
            id: "operation-1".to_owned(),
            source_id: "a".repeat(64),
        });
        let persisted = fixture.permit.scope.business_request_sha256()?;
        let verified = fixture.verified()?;
        let mut retry = fixture.permit.scope.clone();
        retry.run_id = "another-run".to_owned();
        retry.configuration_sha256 = "b".repeat(64);
        retry.policy_sha256 = "c".repeat(64);
        assert_eq!(retry.business_request_sha256()?, persisted);
        assert!(verified.authorize(&retry, 10).is_err());
        for change in [
            |scope: &mut Scope| scope.arguments_sha256 = "e".repeat(64),
            |scope: &mut Scope| scope.artifact_sha256 = "e".repeat(64),
            |scope: &mut Scope| scope.principal = "other-operator".to_owned(),
            |scope: &mut Scope| {
                scope.business_operation.as_mut().unwrap().id = "other-id".to_owned()
            },
            |scope: &mut Scope| {
                scope.business_operation.as_mut().unwrap().source_id = "f".repeat(64);
            },
        ] {
            let mut other = retry.clone();
            change(&mut other);
            assert_ne!(other.business_request_sha256()?, persisted);
        }
        Ok(())
    }

    #[test]
    fn requires_exact_scope_and_a_current_authorizer_permit() -> Result<()> {
        let fixture = Fixture::new()?;
        let verified = fixture.verified()?;
        verified.authorize(&fixture.permit.scope, 10)?;
        assert!(verified.authorize(&fixture.permit.scope, 9).is_err());
        assert!(verified.authorize(&fixture.permit.scope, 12).is_err());

        let expected = serde_json::to_value(&fixture.permit.scope)?;
        for field in expected.as_object().unwrap().keys() {
            let mut changed = expected.clone();
            changed[field] = serde_json::Value::String("f".repeat(64));
            let changed_scope = serde_json::from_value(changed)?;
            assert!(verified.authorize(&changed_scope, 11).is_err(), "{field}");
        }

        let mut long_lived = fixture.permit.clone();
        long_lived.expires_at = long_lived.issued_at + MAX_PERMIT_LIFETIME_SECONDS + 1;
        assert!(sign(&long_lived, &fixture.authorizer_key).is_err());

        let signed = sealed(&fixture.permit, &fixture.authorizer_key)?;
        let pin = sha256_hex(signed.as_bytes());
        let policy_pin = &fixture.permit.scope.policy_sha256;
        assert!(authenticate(signed.trim_end(), &pin, &fixture.policy, policy_pin).is_err());
        assert!(authenticate(&signed, &pin, &fixture.policy, &"0".repeat(64)).is_err());

        let wrong_key = sealed(&fixture.permit, &fixture.observer_key)?;
        let pin = sha256_hex(wrong_key.as_bytes());
        assert!(authenticate(&wrong_key, &pin, &fixture.policy, policy_pin).is_err());

        let mut wrong_role = fixture.permit.clone();
        wrong_role.issuer = "observer".to_owned();
        let signed = sealed(&wrong_role, &fixture.observer_key)?;
        let pin = sha256_hex(signed.as_bytes());
        assert!(authenticate(&signed, &pin, &fixture.policy, policy_pin).is_err());
        Ok(())
    }

    #[cfg(unix)]
    fn store_directory() -> Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    #[cfg(unix)]
    #[test]
    fn preserves_uncertain_intent_and_consumes_one_slot_across_restarts() -> Result<()> {
        let directory = store_directory()?;
        let mut fixture = Fixture::new()?;
        let verified = fixture.verified()?;
        let store = Store::open(directory.path())?;
        assert!(store.begin(&verified, verified.scope(), 12).is_err());
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        drop(store.begin(&verified, verified.scope(), 11)?);
        drop(store);

        let store = Store::open(directory.path())?;
        let receipt = store.read("fixture-run", "1")?;
        assert_eq!(receipt.outcome, Outcome::Unknown);
        assert_eq!(receipt.recorded_at, None);
        assert_eq!(receipt.intent.scope, *verified.scope());

        fixture.permit.issued_at = 15;
        fixture.permit.expires_at = 17;
        let renewed = fixture.verified()?;
        assert!(store.begin(&renewed, renewed.scope(), 16).is_err());
        assert_eq!(store.read("fixture-run", "1")?, receipt);

        fixture.permit.scope.call_id = "2".to_owned();
        let second = fixture.verified()?;
        let completion = store
            .begin(&second, second.scope(), 16)?
            .finish(Outcome::Succeeded, 18)?;
        assert_eq!(completion.outcome, Outcome::Succeeded);
        assert_eq!(completion.recorded_at, Some(18));
        assert_eq!(
            Store::open(directory.path())?.read("fixture-run", "2")?,
            completion
        );
        assert!(store.begin(&second, second.scope(), 16).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_runners_cannot_both_reserve_a_slot() -> Result<()> {
        use std::sync::Barrier;
        use std::thread;

        let directory = store_directory()?;
        let fixture = Fixture::new()?;
        let permit = fixture.verified()?;
        let ready = Barrier::new(2);
        let directory = directory.path();
        let outcomes = thread::scope(|scope| {
            let contenders = [0, 1].map(|_| {
                let ready = &ready;
                let permit = &permit;
                scope.spawn(move || -> Result<bool> {
                    ready.wait();
                    let store = Store::open(directory)?;
                    Ok(store.begin(permit, permit.scope(), 11).is_ok())
                })
            });
            contenders.map(|worker| worker.join().expect("dispatch worker panicked"))
        });
        let [first, second] = outcomes;
        assert_ne!(first?, second?);
        assert_eq!(
            Store::open(directory)?.read("fixture-run", "1")?.outcome,
            Outcome::Unknown
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_directory_and_orphaned_outcome() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = store_directory()?;
        let root = directory.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        assert!(Store::open(root).is_err());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        let store = Store::open(root)?;
        let fixture = Fixture::new()?;
        let permit = fixture.verified()?;
        store
            .begin(&permit, permit.scope(), 11)?
            .finish(Outcome::Failed, 12)?;
        let key = record_key("fixture-run", "1")?;
        std::fs::remove_file(store.record_path(&key, "intent"))?;
        assert!(store.read("fixture-run", "1").is_err());
        assert!(store.begin(&permit, permit.scope(), 11).is_err());
        Ok(())
    }
}
