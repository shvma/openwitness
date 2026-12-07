//! Wire format and backend for the local mutation attribution fixture.

use std::collections::BTreeMap;
use std::io::{BufReader, stdout};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::history::{Database, IdempotentWrite};
use crate::recipient::RecipientClient;
use crate::{DEADLINE, DeadlineStream, exchange, read_message, write_message};

pub const RESOURCE_ID: &str = "fixture";
pub const MAX_GRANT_LIFETIME_SECONDS: u64 = 300;
const MAX_ACTIVE_GRANTS: usize = 64;
const MAX_RETAINED_GRANTS: usize = 4096;
const MEMORY_RECEIPT_GRACE_SECONDS: u64 = 300;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionReadiness {
    pub address: SocketAddrV4,
    pub epoch: String,
    pub controller_token: String,
    pub writer_token: String,
    pub reader_token: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mutation {
    pub id: String,
    pub label: String,
}

impl Mutation {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.id == RESOURCE_ID,
            "invalid attribution fixture resource ID"
        );
        ensure!(
            !self.label.is_empty() && self.label.len() <= 200,
            "fixture label must be between 1 and 200 bytes"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotencyKey {
    pub source_id: String,
    pub tenant: String,
    pub id: String,
    pub request_sha256: String,
}

impl IdempotencyKey {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_digest(&self.source_id),
            "invalid idempotency source SHA-256"
        );
        ensure!(
            valid_digest(&self.request_sha256),
            "invalid idempotency request SHA-256"
        );
        for value in [&self.tenant, &self.id] {
            ensure!(
                (1..=128).contains(&value.len())
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    }),
                "invalid tenant or business operation ID"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyDisposition {
    Applied,
    Reused,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotencyReceipt {
    pub key: IdempotencyKey,
    pub disposition: IdempotencyDisposition,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub token: String,
    pub operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Arm {
        epoch: String,
        intent_sha256: String,
        mutation: Mutation,
        expires_at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency: Option<IdempotencyKey>,
    },
    Apply {
        mutation: Mutation,
    },
    Disarm {
        epoch: String,
        intent_sha256: String,
    },
    Write {
        mutation: Mutation,
    },
    SetVisibility {
        visibility: Visibility,
    },
    Observe {
        epoch: String,
        intent_sha256: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Private,
    Team,
}

impl Visibility {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Team => "team",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Armed { ticket: String },
    Disarmed,
    Written,
    Reused { receipt: Commit },
    Observed { observation: Observation },
    Conflict,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub epoch: String,
    pub id: String,
    pub label: String,
    pub revision: u64,
    pub receipt: Option<Commit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency: Option<IdempotencyReceipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub intent_sha256: String,
    pub mutation: Mutation,
    pub revision: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordSnapshot {
    pub label: String,
    pub revision: u64,
    pub receipt: Option<Commit>,
    pub idempotency: Option<IdempotencyReceipt>,
}

pub fn request(address: SocketAddrV4, token: String, operation: Operation) -> Result<Reply> {
    exchange(address, &Request { token, operation })
}

/// Run the single-resource loopback fixture until the caller stops it.
pub fn serve() -> Result<()> {
    serve_with_state(State::new())
}

pub(crate) fn serve_history() -> Result<()> {
    serve_with_state(State {
        records: Records::Postgres(Box::new(Database::writer()?)),
        grants: BTreeMap::new(),
        clock_floor: 0,
    })
}

pub(crate) fn serve_history_http() -> Result<()> {
    serve_with_state(State {
        records: Records::Recipient(RecipientClient::connect()?),
        grants: BTreeMap::new(),
        clock_floor: 0,
    })
}

fn serve_with_state(mut state: State) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("bind attribution stand to an ephemeral port on 127.0.0.1")?;
    let SocketAddr::V4(address) = listener.local_addr()? else {
        bail!("expected an IPv4 listener");
    };
    let readiness = AttributionReadiness {
        address,
        epoch: random_id()?,
        controller_token: random_id()?,
        writer_token: random_id()?,
        reader_token: random_id()?,
    };
    ensure!(
        readiness.controller_token != readiness.writer_token
            && readiness.controller_token != readiness.reader_token
            && readiness.writer_token != readiness.reader_token
            && readiness.epoch != readiness.controller_token
            && readiness.epoch != readiness.writer_token
            && readiness.epoch != readiness.reader_token,
        "could not generate distinct stand role tokens"
    );
    write_message(stdout().lock(), &readiness)?;

    for connection in listener.incoming() {
        let mut connection = connection?;
        if let Ok(request) = read_request(&mut connection) {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let reply = match state.handle(request, &readiness, now, Instant::now()) {
                Ok(reply) => reply,
                Err(_) if !matches!(state.records, Records::Memory { .. }) => {
                    // Closing this request preserves an unknown outcome without
                    // retrying the recipient or restarting the gateway.
                    eprintln!("history backend request did not complete");
                    continue;
                }
                Err(error) => return Err(error),
            };
            let _ = write_message(&mut connection, &reply);
        }
    }
    Ok(())
}

fn read_request(connection: &mut TcpStream) -> Result<Request> {
    connection.set_write_timeout(Some(DEADLINE))?;
    let stream = DeadlineStream::new(connection, Instant::now() + DEADLINE);
    let message =
        read_message(&mut BufReader::new(stream))?.context("missing attribution request")?;
    Ok(serde_json::from_slice(&message)?)
}

pub(crate) fn random_id() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("system random source: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub(crate) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

struct Grant {
    ticket: String,
    expires_at: u64,
    deadline: Instant,
    state: GrantState,
}

enum GrantState {
    Armed {
        mutation: Mutation,
        idempotency: Option<IdempotencyKey>,
    },
    Committed(Commit),
    Disarmed,
}

struct State {
    records: Records,
    grants: BTreeMap<String, Grant>,
    clock_floor: u64,
}

impl Grant {
    fn is_live(&self, now: u64, instant: Instant) -> bool {
        now < self.expires_at && instant < self.deadline
    }

    fn memory_receipt(&self, now: u64) -> Option<&Commit> {
        match &self.state {
            GrantState::Committed(commit)
                if now < self.expires_at.saturating_add(MEMORY_RECEIPT_GRACE_SECONDS) =>
            {
                Some(commit)
            }
            _ => None,
        }
    }
}

enum Records {
    Memory { label: String, revision: u64 },
    Postgres(Box<Database>),
    Recipient(RecipientClient),
}

impl Records {
    fn accepts(&self, mutation: &Mutation) -> bool {
        mutation.validate().is_ok()
            && (matches!(self, Self::Memory { .. }) || !mutation.label.contains('\0'))
    }

    fn accepts_idempotency(&self, key: Option<&IdempotencyKey>) -> bool {
        key.is_none_or(|key| {
            key.validate().is_ok()
                && match self {
                    Self::Memory { .. } => false,
                    Self::Postgres(database) => database.supports_idempotency(&key.source_id),
                    Self::Recipient(recipient) => recipient.source_id() == key.source_id,
                }
        })
    }

    fn write(&mut self, label: &str, intent: Option<(&str, u64)>) -> Result<Option<u64>> {
        match self {
            Self::Memory {
                label: stored_label,
                revision,
            } => {
                let Some(next) = revision.checked_add(1) else {
                    return Ok(None);
                };
                *revision = next;
                stored_label.clear();
                stored_label.push_str(label);
                Ok(Some(next))
            }
            Self::Postgres(db) => db.mutate(Some(label), None, intent),
            Self::Recipient(recipient) => recipient.write(label, intent),
        }
    }

    fn set_visibility(&self, visibility: Visibility) -> Result<Option<u64>> {
        match self {
            Self::Memory { .. } => Ok(None),
            Self::Postgres(db) => db.mutate(None, Some(visibility.as_str()), None),
            Self::Recipient(recipient) => recipient.set_visibility(visibility),
        }
    }

    fn write_idempotent(
        &self,
        label: &str,
        intent: &str,
        expires_at: u64,
        key: &IdempotencyKey,
    ) -> Result<IdempotentWrite> {
        match self {
            Self::Memory { .. } => Ok(IdempotentWrite::Rejected),
            Self::Postgres(db) => db.mutate_idempotent(label, intent, expires_at, key),
            Self::Recipient(recipient) => {
                recipient.write_idempotent(label, intent, expires_at, key)
            }
        }
    }
}

impl State {
    fn new() -> Self {
        Self {
            records: Records::Memory {
                label: "initial".to_owned(),
                revision: 0,
            },
            grants: BTreeMap::new(),
            clock_floor: 0,
        }
    }

    fn collect_expired_grants(&mut self, now: u64) {
        let in_memory = matches!(self.records, Records::Memory { .. });
        self.grants.retain(|_, grant| {
            now < grant.expires_at || (in_memory && grant.memory_receipt(now).is_some())
        });
    }

    fn handle(
        &mut self,
        request: Request,
        roles: &AttributionReadiness,
        now: u64,
        instant: Instant,
    ) -> Result<Reply> {
        // An expired ticket must not become live if wall-clock time moves backwards.
        self.clock_floor = self.clock_floor.max(now);
        let now = self.clock_floor;
        let token = request.token;
        match request.operation {
            Operation::Arm {
                epoch,
                intent_sha256,
                mutation,
                expires_at,
                idempotency,
            } if token == roles.controller_token && epoch == roles.epoch => {
                self.collect_expired_grants(now);
                let Some(lifetime) = expires_at
                    .checked_sub(now)
                    .filter(|seconds| (1..=MAX_GRANT_LIFETIME_SECONDS).contains(seconds))
                else {
                    return Ok(Reply::Rejected);
                };
                if !self.records.accepts(&mutation)
                    || !self.records.accepts_idempotency(idempotency.as_ref())
                    || !valid_digest(&intent_sha256)
                    || self.grants.len() >= MAX_RETAINED_GRANTS
                    || self
                        .grants
                        .values()
                        .filter(|grant| {
                            matches!(grant.state, GrantState::Armed { .. })
                                && grant.is_live(now, instant)
                        })
                        .count()
                        >= MAX_ACTIVE_GRANTS
                    || self.grants.contains_key(&intent_sha256)
                {
                    return Ok(Reply::Rejected);
                }
                let ticket = random_id()?;
                ensure!(
                    ticket != roles.controller_token
                        && ticket != roles.writer_token
                        && ticket != roles.reader_token
                        && ticket != roles.epoch
                        && !self.grants.values().any(|grant| grant.ticket == ticket),
                    "could not generate a distinct stand ticket"
                );
                self.grants.insert(
                    intent_sha256,
                    Grant {
                        ticket: ticket.clone(),
                        expires_at,
                        deadline: instant + Duration::from_secs(lifetime),
                        state: GrantState::Armed {
                            mutation,
                            idempotency,
                        },
                    },
                );
                Ok(Reply::Armed { ticket })
            }
            Operation::Apply { mutation } => self.apply(&token, mutation, now, instant),
            Operation::Disarm {
                epoch,
                intent_sha256,
            } if token == roles.controller_token
                && epoch == roles.epoch
                && valid_digest(&intent_sha256) =>
            {
                if let Some(grant) = self.grants.get_mut(&intent_sha256)
                    && matches!(grant.state, GrantState::Armed { .. })
                {
                    grant.state = GrantState::Disarmed;
                }
                Ok(Reply::Disarmed)
            }
            Operation::Write { mutation } if token == roles.writer_token => {
                if !self.records.accepts(&mutation) {
                    return Ok(Reply::Rejected);
                }
                Ok(written(self.records.write(&mutation.label, None)?))
            }
            Operation::SetVisibility { visibility } if token == roles.writer_token => {
                Ok(written(self.records.set_visibility(visibility)?))
            }
            Operation::Observe {
                epoch,
                intent_sha256,
            } if token == roles.reader_token
                && epoch == roles.epoch
                && valid_digest(&intent_sha256) =>
            {
                let observed = match &self.records {
                    Records::Memory { label, revision } => {
                        let receipt = self
                            .grants
                            .get(&intent_sha256)
                            .and_then(|grant| grant.memory_receipt(now))
                            .cloned();
                        RecordSnapshot {
                            label: label.clone(),
                            revision: *revision,
                            receipt,
                            idempotency: None,
                        }
                    }
                    Records::Postgres(database) => database.observe(&intent_sha256)?,
                    Records::Recipient(recipient) => recipient.observe(&intent_sha256)?,
                };
                Ok(Reply::Observed {
                    observation: Observation {
                        epoch,
                        id: RESOURCE_ID.to_owned(),
                        label: observed.label,
                        revision: observed.revision,
                        receipt: observed.receipt,
                        idempotency: observed.idempotency,
                    },
                })
            }
            _ => Ok(Reply::Rejected),
        }
    }

    fn apply(
        &mut self,
        token: &str,
        mutation: Mutation,
        now: u64,
        instant: Instant,
    ) -> Result<Reply> {
        let Some((intent, grant, expires_at, idempotency)) =
            self.grants.iter_mut().find_map(|(intent, grant)| {
                let GrantState::Armed {
                    mutation: planned,
                    idempotency,
                } = &grant.state
                else {
                    return None;
                };
                let expires_at = grant.expires_at;
                if grant.ticket != token || planned != &mutation || !grant.is_live(now, instant) {
                    return None;
                }
                let idempotency = idempotency.clone();
                Some((intent, grant, expires_at, idempotency))
            })
        else {
            return Ok(Reply::Rejected);
        };
        // Spend the ticket before writing. A missing backend reply can conceal a commit.
        grant.state = GrantState::Disarmed;
        if let Some(key) = idempotency {
            return Ok(
                match self
                    .records
                    .write_idempotent(&mutation.label, intent, expires_at, &key)?
                {
                    IdempotentWrite::Applied(receipt) => {
                        grant.state = GrantState::Committed(receipt);
                        Reply::Written
                    }
                    IdempotentWrite::Reused(receipt) => {
                        grant.state = GrantState::Committed(receipt.clone());
                        Reply::Reused { receipt }
                    }
                    IdempotentWrite::Conflict => {
                        grant.state = GrantState::Disarmed;
                        Reply::Conflict
                    }
                    IdempotentWrite::Rejected => Reply::Rejected,
                },
            );
        }
        let Some(revision) = self
            .records
            .write(&mutation.label, Some((intent, expires_at)))?
        else {
            return Ok(Reply::Rejected);
        };
        grant.state = GrantState::Committed(Commit {
            intent_sha256: intent.clone(),
            mutation,
            revision,
        });
        Ok(Reply::Written)
    }
}

fn written(revision: Option<u64>) -> Reply {
    if revision.is_some() {
        Reply::Written
    } else {
        Reply::Rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 10;
    const EPOCH: &str = "test-epoch";
    const CONTROLLER: &str = "test-controller";
    const WRITER: &str = "test-writer";
    const READER: &str = "test-reader";

    struct Fixture {
        state: State,
        roles: AttributionReadiness,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                state: State::new(),
                roles: AttributionReadiness {
                    address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                    epoch: EPOCH.to_owned(),
                    controller_token: CONTROLLER.to_owned(),
                    writer_token: WRITER.to_owned(),
                    reader_token: READER.to_owned(),
                },
            }
        }

        fn send(&mut self, token: &str, operation: Operation, now: u64) -> Result<Reply> {
            self.send_at(token, operation, now, Instant::now())
        }

        fn send_at(
            &mut self,
            token: &str,
            operation: Operation,
            now: u64,
            instant: Instant,
        ) -> Result<Reply> {
            self.state.handle(
                Request {
                    token: token.to_owned(),
                    operation,
                },
                &self.roles,
                now,
                instant,
            )
        }

        fn ticket(&mut self, intent: &str, expires_at: u64) -> Result<String> {
            let reply = self.send(CONTROLLER, arm(EPOCH, intent, expires_at), NOW)?;
            let Reply::Armed { ticket } = reply else {
                bail!("fixture did not arm the grant");
            };
            Ok(ticket)
        }

        fn observe(&mut self, intent: &str, now: u64) -> Result<Observation> {
            let reply = self.send(READER, observe(intent), now)?;
            let Reply::Observed { observation } = reply else {
                bail!("fixture did not return an observation");
            };
            Ok(observation)
        }
    }

    fn mutation(label: &str) -> Mutation {
        Mutation {
            id: RESOURCE_ID.to_owned(),
            label: label.to_owned(),
        }
    }

    fn arm(epoch: &str, intent: &str, expires_at: u64) -> Operation {
        Operation::Arm {
            epoch: epoch.to_owned(),
            intent_sha256: intent.to_owned(),
            mutation: mutation("ready"),
            expires_at,
            idempotency: None,
        }
    }

    fn apply(label: &str) -> Operation {
        Operation::Apply {
            mutation: mutation(label),
        }
    }

    fn disarm(epoch: &str, intent: &str) -> Operation {
        Operation::Disarm {
            epoch: epoch.to_owned(),
            intent_sha256: intent.to_owned(),
        }
    }

    fn observe(intent: &str) -> Operation {
        Operation::Observe {
            epoch: EPOCH.to_owned(),
            intent_sha256: intent.to_owned(),
        }
    }

    #[test]
    fn a_valid_business_key_requires_the_upgraded_postgres_fixture() -> Result<()> {
        let mut fixture = Fixture::new();
        let key = IdempotencyKey {
            source_id: "a".repeat(64),
            tenant: "tenant-1".to_owned(),
            id: "operation_1".to_owned(),
            request_sha256: "b".repeat(64),
        };
        key.validate()?;
        assert!(
            IdempotencyKey {
                tenant: "tenant/other".to_owned(),
                ..key.clone()
            }
            .validate()
            .is_err()
        );
        assert!(matches!(
            fixture.send(
                CONTROLLER,
                Operation::Arm {
                    epoch: EPOCH.to_owned(),
                    intent_sha256: "c".repeat(64),
                    mutation: mutation("ready"),
                    expires_at: NOW + 2,
                    idempotency: Some(key),
                },
                NOW,
            )?,
            Reply::Rejected
        ));
        Ok(())
    }

    #[test]
    fn authorizes_one_exact_mutation_and_has_separate_roles() -> Result<()> {
        let mut fixture = Fixture::new();
        let intent = "a".repeat(64);
        assert!(matches!(
            fixture.send(READER, arm(EPOCH, &intent, NOW + 2), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(CONTROLLER, arm("stale-epoch", &intent, NOW + 2), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(WRITER, apply("ready"), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(WRITER, observe(&intent), NOW)?,
            Reply::Rejected
        ));
        let initial = fixture.observe(&intent, NOW)?;
        assert_eq!(initial.label, "initial");
        assert_eq!(initial.revision, 0);
        assert!(initial.receipt.is_none());

        let ticket = fixture.ticket(&intent, NOW + 2)?;
        assert!(matches!(
            fixture.send(CONTROLLER, arm(EPOCH, &intent, NOW + 2), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(&ticket, apply("different"), NOW)?,
            Reply::Rejected
        ));
        assert_eq!(fixture.observe(&intent, NOW)?, initial);
        assert!(matches!(
            fixture.send(&ticket, apply("ready"), NOW)?,
            Reply::Written
        ));
        let written = fixture.observe(&intent, NOW)?;
        assert_eq!(written.label, "ready");
        assert_eq!(written.revision, 1);
        assert_eq!(
            written.receipt,
            Some(Commit {
                intent_sha256: intent.clone(),
                mutation: mutation("ready"),
                revision: 1,
            })
        );
        assert!(matches!(
            fixture.send(CONTROLLER, disarm(EPOCH, &intent), NOW)?,
            Reply::Disarmed
        ));
        assert!(matches!(
            fixture.send(&ticket, apply("ready"), NOW)?,
            Reply::Rejected
        ));
        assert_eq!(fixture.observe(&intent, NOW)?, written);
        Ok(())
    }

    #[test]
    fn an_ordinary_same_value_write_advances_revision_without_owning_the_receipt() -> Result<()> {
        let mut fixture = Fixture::new();
        let intent = "a".repeat(64);
        let unrelated = "b".repeat(64);
        let ticket = fixture.ticket(&intent, NOW + 2)?;
        assert!(matches!(
            fixture.send(&ticket, apply("ready"), NOW)?,
            Reply::Written
        ));
        let earlier = fixture.observe(&intent, NOW)?;
        assert!(matches!(
            fixture.send(
                WRITER,
                Operation::Write {
                    mutation: mutation("ready")
                },
                NOW
            )?,
            Reply::Written
        ));
        let later = fixture.observe(&intent, NOW)?;
        assert_eq!(later.label, earlier.label);
        assert_eq!(later.revision, 2);
        assert_eq!(later.receipt, earlier.receipt);
        assert_eq!(later.receipt.unwrap().revision, 1);
        assert!(fixture.observe(&unrelated, NOW)?.receipt.is_none());
        Ok(())
    }

    #[test]
    fn expiry_and_disarm_prevent_an_uncommitted_grant_from_writing() -> Result<()> {
        let mut fixture = Fixture::new();
        let first = "a".repeat(64);
        assert!(matches!(
            fixture.send(CONTROLLER, arm(EPOCH, &first, NOW), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(
                CONTROLLER,
                arm(EPOCH, &first, NOW + MAX_GRANT_LIFETIME_SECONDS + 1),
                NOW,
            )?,
            Reply::Rejected
        ));
        let expiring = fixture.ticket(&first, NOW + 1)?;
        assert!(matches!(
            fixture.send(&expiring, apply("ready"), NOW + 1)?,
            Reply::Rejected
        ));
        let second = "b".repeat(64);
        let disarmed = fixture.ticket(&second, NOW + 10)?;
        assert!(matches!(
            fixture.send(READER, disarm(EPOCH, &second), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(CONTROLLER, disarm("stale-epoch", &second), NOW)?,
            Reply::Rejected
        ));
        for _ in 0..2 {
            assert!(matches!(
                fixture.send(CONTROLLER, disarm(EPOCH, &second), NOW)?,
                Reply::Disarmed
            ));
        }
        assert!(matches!(
            fixture.send(&disarmed, apply("ready"), NOW + 1)?,
            Reply::Rejected
        ));
        for intent in [&first, &second] {
            let observation = fixture.observe(intent, NOW + 1)?;
            assert_eq!(observation.revision, 0);
            assert!(observation.receipt.is_none());
        }
        Ok(())
    }

    #[test]
    fn closed_grants_release_live_slots_without_allowing_replay() -> Result<()> {
        let mut fixture = Fixture::new();
        for index in 0..=MAX_ACTIVE_GRANTS {
            let intent = format!("{index:064x}");
            let ticket = fixture.ticket(&intent, NOW + 1)?;
            assert!(matches!(
                fixture.send(&ticket, apply("ready"), NOW)?,
                Reply::Written
            ));
            assert!(matches!(
                fixture.send(CONTROLLER, arm(EPOCH, &intent, NOW + 1), NOW)?,
                Reply::Rejected
            ));
            assert!(matches!(
                fixture.send(&ticket, apply("ready"), NOW)?,
                Reply::Rejected
            ));
        }
        let terminal = format!("{MAX_ACTIVE_GRANTS:064x}");
        assert_eq!(
            fixture
                .observe(&terminal, NOW + 1)?
                .receipt
                .unwrap()
                .revision,
            (MAX_ACTIVE_GRANTS + 1) as u64
        );
        assert!(
            fixture
                .observe(&terminal, NOW + 1 + MEMORY_RECEIPT_GRACE_SECONDS)?
                .receipt
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn expired_live_grants_free_capacity_and_stay_expired_on_clock_rollback() -> Result<()> {
        let mut fixture = Fixture::new();
        let stale_ticket = fixture.ticket(&format!("{:064x}", 0), NOW + 1)?;
        for index in 1..MAX_ACTIVE_GRANTS {
            fixture.ticket(&format!("{index:064x}"), NOW + 1)?;
        }
        let new_intent = format!("{MAX_ACTIVE_GRANTS:064x}");
        assert!(matches!(
            fixture.send(CONTROLLER, arm(EPOCH, &new_intent, NOW + 1), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(&stale_ticket, apply("ready"), NOW + 1)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(&stale_ticket, apply("ready"), NOW)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send(CONTROLLER, arm(EPOCH, &new_intent, NOW + 2), NOW + 1)?,
            Reply::Armed { .. }
        ));
        assert_eq!(fixture.state.grants.len(), 1);
        assert!(matches!(
            fixture.send(CONTROLLER, disarm(EPOCH, &format!("{:064x}", 0)), NOW + 1)?,
            Reply::Disarmed
        ));
        assert_eq!(fixture.observe(&new_intent, NOW)?.revision, 0);
        Ok(())
    }

    #[test]
    fn a_ticket_expires_after_elapsed_time_even_before_wall_clock_catches_up() -> Result<()> {
        let mut fixture = Fixture::new();
        let intent = "b".repeat(64);
        let start = Instant::now();
        let Reply::Armed { ticket } =
            fixture.send_at(CONTROLLER, arm(EPOCH, &intent, NOW + 2), NOW, start)?
        else {
            bail!("fixture did not arm the grant");
        };
        let deadline = start + Duration::from_secs(2);
        assert!(matches!(
            fixture.send_at(&ticket, apply("ready"), NOW - 1, deadline)?,
            Reply::Rejected
        ));
        assert!(matches!(
            fixture.send_at(CONTROLLER, arm(EPOCH, &intent, NOW + 2), NOW, deadline)?,
            Reply::Rejected
        ));
        assert_eq!(fixture.observe(&intent, NOW)?.revision, 0);
        Ok(())
    }
}
