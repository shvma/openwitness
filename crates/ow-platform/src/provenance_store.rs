//! Independently retain the accepted provenance head for each run and artifact.
//!
//! Use a private, already provisioned local directory owned by the relying
//! party. Its backing filesystem must support file locks and durable atomic
//! rename. Keep the directory and its parents outside the producer's control.

use std::path::Path;

use anyhow::Result;

use crate::provenance::{Policy, VerifiedJournal};

/// Check that a receiver can open the same private directory used by store operations.
pub(crate) fn validate_root(root: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        unix::validate_root(root)
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        anyhow::bail!("the checkpoint store requires a local Unix filesystem")
    }
}

/// Accept a checkpoint whose digest was obtained independently and whose
/// journal either starts a new run or extends the previously accepted prefix.
pub fn accept(
    root: &Path,
    journal: &str,
    checkpoint_text: &str,
    expected_checkpoint_sha256: &str,
    policy: &Policy,
) -> Result<VerifiedJournal> {
    #[cfg(unix)]
    {
        unix::accept(
            root,
            journal,
            checkpoint_text,
            expected_checkpoint_sha256,
            policy,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (
            root,
            journal,
            checkpoint_text,
            expected_checkpoint_sha256,
            policy,
        );
        anyhow::bail!("the checkpoint store requires a local Unix filesystem")
    }
}

/// Verify a checkpoint against the latest head retained by the relying party.
pub fn verify_current(
    root: &Path,
    journal: &str,
    checkpoint_text: &str,
    policy: &Policy,
) -> Result<VerifiedJournal> {
    #[cfg(unix)]
    {
        unix::verify_current(root, journal, checkpoint_text, policy)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, journal, checkpoint_text, policy);
        anyhow::bail!("the checkpoint store requires a local Unix filesystem")
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{File, Metadata, OpenOptions, TryLockError};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, ensure};
    use ow_core::interface::sha256_hex;
    use serde::{Deserialize, Serialize};
    use tempfile::NamedTempFile;

    use crate::provenance::{self, Policy, VerifiedJournal};
    use crate::{parse_json, validate_sha256};

    const STATE_SCHEMA: &str = "openwitness.provenance-head/v1";
    const STATE_LIMIT: u64 = 4 * 1024;
    const LOCK_WAIT: Duration = Duration::from_secs(1);

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Head {
        schema: String,
        run_id: String,
        artifact_sha256: String,
        entry_count: u64,
        head_sha256: String,
        checkpoint_sha256: String,
        policy_sha256: String,
    }

    impl Head {
        fn from_verified(verified: &VerifiedJournal) -> Self {
            Self {
                schema: STATE_SCHEMA.to_owned(),
                run_id: verified.run_id.clone(),
                artifact_sha256: verified.artifact_sha256.clone(),
                entry_count: verified.entry_count,
                head_sha256: verified.head_sha256.clone(),
                checkpoint_sha256: verified.checkpoint_sha256.clone(),
                policy_sha256: verified.policy_sha256.clone(),
            }
        }

        fn key(&self) -> Result<String> {
            // A typed tuple provides an unambiguous binding and never uses an
            // input identifier as a filesystem path component.
            let scope = (&self.run_id, &self.artifact_sha256);
            Ok(sha256_hex(&serde_json::to_vec(&scope)?))
        }

        fn validate_scope(&self, candidate: &Self) -> Result<()> {
            ensure!(
                self.schema == STATE_SCHEMA,
                "unsupported checkpoint store schema"
            );
            ensure!(
                self.run_id == candidate.run_id
                    && self.artifact_sha256 == candidate.artifact_sha256,
                "checkpoint store state belongs to another run or artifact"
            );
            ensure!(
                self.entry_count != 0,
                "invalid stored checkpoint entry count"
            );
            validate_sha256(&self.head_sha256)?;
            validate_sha256(&self.checkpoint_sha256)?;
            validate_sha256(&self.policy_sha256)?;
            ensure!(
                self.policy_sha256 == candidate.policy_sha256,
                "checkpoint trust policy differs from the accepted revision"
            );
            Ok(())
        }

        fn ensure_extension(&self, candidate: &Self, journal: &str) -> Result<()> {
            ensure!(
                candidate.entry_count > self.entry_count,
                "checkpoint is stale or conflicts with the accepted head"
            );
            let index = usize::try_from(self.entry_count - 1)?;
            let previous_line = journal
                .lines()
                .nth(index)
                .context("missing accepted journal prefix")?;
            ensure!(
                sha256_hex(previous_line.as_bytes()) == self.head_sha256,
                "checkpoint does not extend the accepted journal prefix"
            );
            Ok(())
        }
    }

    struct Store {
        path: PathBuf,
        directory: File,
        metadata: Metadata,
    }

    impl Store {
        fn open(path: &Path) -> Result<Self> {
            let metadata = path
                .symlink_metadata()
                .context("inspect checkpoint store directory")?;
            ensure!(
                metadata.is_dir() && metadata.mode() & 0o077 == 0,
                "checkpoint store must be a private directory"
            );
            let path = path
                .canonicalize()
                .context("resolve checkpoint store directory")?;
            let directory = File::open(&path).context("open checkpoint store directory")?;
            ensure_same_file(&metadata, &directory.metadata()?)?;
            Ok(Self {
                path,
                directory,
                metadata,
            })
        }

        fn lock(&self, key: &str, create: bool) -> Result<File> {
            let path = self.path.join(format!("{key}.lock"));
            if create {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error).context("create checkpoint store lock"),
                }
            }
            let expected = path
                .symlink_metadata()
                .context("inspect checkpoint store lock")?;
            self.check_private_file(&expected)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .context("open checkpoint store lock")?;
            ensure_same_file(&expected, &lock.metadata()?)?;
            let deadline = Instant::now() + LOCK_WAIT;
            loop {
                match lock.try_lock() {
                    Ok(()) => break,
                    Err(TryLockError::WouldBlock) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(io::Error::from(io::ErrorKind::WouldBlock))
                                .context("checkpoint store lock is busy");
                        }
                        std::thread::sleep(remaining.min(Duration::from_millis(25)));
                    }
                    Err(TryLockError::Error(error)) => {
                        return Err(error).context("acquire checkpoint store lock");
                    }
                }
            }
            ensure_same_file(&expected, &path.symlink_metadata()?)?;
            Ok(lock)
        }

        fn read_head(&self, path: &Path) -> Result<Option<Head>> {
            let metadata = match path.symlink_metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error).context("inspect checkpoint store head"),
            };
            self.check_private_file(&metadata)?;
            let file = File::open(path).context("open checkpoint store head")?;
            ensure_same_file(&metadata, &file.metadata()?)?;
            let mut state = String::new();
            file.take(STATE_LIMIT + 1)
                .read_to_string(&mut state)
                .context("read checkpoint store head")?;
            ensure!(
                state.len() as u64 <= STATE_LIMIT,
                "checkpoint store head exceeds byte limit"
            );
            Ok(Some(
                parse_json(&state).context("invalid checkpoint store head")?,
            ))
        }

        fn check_private_file(&self, metadata: &Metadata) -> Result<()> {
            ensure!(
                metadata.is_file()
                    && metadata.uid() == self.metadata.uid()
                    && metadata.dev() == self.metadata.dev()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o077 == 0,
                "checkpoint store entries must be private regular files owned by the directory owner"
            );
            Ok(())
        }

        fn write_head(&self, path: &Path, head: &Head, replacing: bool) -> Result<()> {
            let mut pending = NamedTempFile::new_in(&self.path)?;
            self.check_private_file(&pending.as_file().metadata()?)?;
            serde_json::to_writer(&mut pending, head)?;
            pending.write_all(b"\n")?;
            pending
                .as_file()
                .sync_all()
                .context("sync checkpoint store head")?;
            if replacing {
                pending
                    .persist(path)
                    .context("replace checkpoint store head")?;
            } else {
                pending
                    .persist_noclobber(path)
                    .context("create checkpoint store head")?;
            }
            self.sync()
        }

        fn sync(&self) -> Result<()> {
            self.directory
                .sync_all()
                .context("sync checkpoint store directory")
        }
    }

    fn ensure_same_file(expected: &Metadata, actual: &Metadata) -> Result<()> {
        ensure!(
            (expected.dev(), expected.ino()) == (actual.dev(), actual.ino()),
            "checkpoint store entry changed while opening"
        );
        Ok(())
    }

    pub(super) fn validate_root(root: &Path) -> Result<()> {
        Store::open(root).map(drop)
    }

    pub(super) fn accept(
        root: &Path,
        journal: &str,
        checkpoint_text: &str,
        expected_checkpoint_sha256: &str,
        policy: &Policy,
    ) -> Result<VerifiedJournal> {
        let verified =
            provenance::verify(journal, checkpoint_text, expected_checkpoint_sha256, policy)?;
        let candidate = Head::from_verified(&verified);
        let store = Store::open(root)?;
        let key = candidate.key()?;
        let _lock = store.lock(&key, true)?;
        let path = store.path.join(format!("{key}.json"));
        let previous = store.read_head(&path)?;
        if let Some(head) = &previous {
            head.validate_scope(&candidate)?;
            if *head == candidate {
                // A retry can find a complete head even if the previous
                // process stopped between rename and directory sync.
                store.sync()?;
                return Ok(verified);
            }
            head.ensure_extension(&candidate, journal)?;
        }
        store.write_head(&path, &candidate, previous.is_some())?;
        Ok(verified)
    }

    pub(super) fn verify_current(
        root: &Path,
        journal: &str,
        checkpoint_text: &str,
        policy: &Policy,
    ) -> Result<VerifiedJournal> {
        // Authenticate before using any candidate fields to select the state
        // partition. Its exact pin is then supplied by independently stored state.
        let checkpoint_sha256 = sha256_hex(checkpoint_text.as_bytes());
        let verified = provenance::verify(journal, checkpoint_text, &checkpoint_sha256, policy)?;
        let candidate = Head::from_verified(&verified);
        let store = Store::open(root)?;
        let key = candidate.key()?;
        let _lock = store.lock(&key, false)?;
        let head = store
            .read_head(&store.path.join(format!("{key}.json")))?
            .context("no checkpoint has been accepted for this run and artifact")?;
        head.validate_scope(&candidate)?;
        ensure!(
            head == candidate,
            "checkpoint is not the current accepted head"
        );
        Ok(verified)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::Duration;

    use anyhow::Result;
    use ow_admission::generate_keypair;
    use ow_core::interface::sha256_hex;
    use tempfile::{TempDir, tempdir};

    use super::{accept, verify_current};
    use crate::provenance::{
        EVENT_SCHEMA, Event, EventKind, Issuer, POLICY_SCHEMA, Policy, Role, seal, sign_event,
    };

    const RUN: &str = "run-001";
    const ARTIFACT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct Fixture {
        policy: Policy,
        private: BTreeMap<&'static str, String>,
    }

    struct Sealed {
        journal: String,
        checkpoint: String,
        pin: String,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let mut private = BTreeMap::new();
            let mut issuers = BTreeMap::new();
            for (name, role) in [
                ("gateway", Role::Gateway),
                ("executor", Role::Executor),
                ("checkpoint", Role::Checkpoint),
            ] {
                let (seed, public_key) = generate_keypair()?;
                private.insert(name, seed);
                issuers.insert(name.to_owned(), Issuer { role, public_key });
            }
            Ok(Self {
                policy: Policy {
                    schema: POLICY_SCHEMA.to_owned(),
                    issuers,
                },
                private,
            })
        }

        fn sealed(&self, calls: &[&str]) -> Result<Sealed> {
            let mut lines: Vec<String> = Vec::new();
            let events = std::iter::once((
                "gateway",
                EventKind::SessionStarted {
                    initiator: "actor".to_owned(),
                },
            ))
            .chain(calls.iter().map(|call_id| {
                (
                    "executor",
                    EventKind::ToolCall {
                        call_id: (*call_id).to_owned(),
                        tool: "read_fixture".to_owned(),
                        arguments_sha256: sha256_hex(b"{}"),
                    },
                )
            }));
            for (index, (issuer, event)) in events.enumerate() {
                let event = Event {
                    schema: EVENT_SCHEMA.to_owned(),
                    issuer: issuer.to_owned(),
                    run_id: RUN.to_owned(),
                    artifact_sha256: ARTIFACT.to_owned(),
                    sequence: u64::try_from(index)? + 1,
                    previous_sha256: lines.last().map(|line| sha256_hex(line.as_bytes())),
                    event,
                };
                lines.push(serde_json::to_string(&sign_event(
                    &event,
                    &self.private[issuer],
                )?)?);
            }
            let journal = format!("{}\n", lines.join("\n"));
            let envelope = seal(
                &journal,
                &self.policy,
                "checkpoint",
                &self.private["checkpoint"],
            )?;
            let checkpoint = format!("{}\n", serde_json::to_string(&envelope)?);
            let pin = sha256_hex(checkpoint.as_bytes());
            Ok(Sealed {
                journal,
                checkpoint,
                pin,
            })
        }

        fn accept(&self, root: &Path, log: &Sealed) -> Result<()> {
            accept(root, &log.journal, &log.checkpoint, &log.pin, &self.policy)?;
            Ok(())
        }

        fn current(&self, root: &Path, log: &Sealed) -> Result<()> {
            verify_current(root, &log.journal, &log.checkpoint, &self.policy)?;
            Ok(())
        }
    }

    fn private_directory() -> Result<TempDir> {
        let directory = tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    #[test]
    fn advances_idempotently_and_rejects_stale_checkpoints_or_forks() -> Result<()> {
        let store = private_directory()?;
        let root = store.path();
        let fixture = Fixture::new()?;
        let first = fixture.sealed(&["call-1"])?;
        let next = fixture.sealed(&["call-1", "call-2"])?;
        let same_size_fork = fixture.sealed(&["call-1", "call-b"])?;
        let longer_fork = fixture.sealed(&["call-x", "call-y", "call-z"])?;
        assert!(fixture.current(root, &first).is_err());
        assert_eq!(fs::read_dir(root)?.count(), 0);

        fixture.accept(root, &first)?;
        fixture.current(root, &first)?;
        fixture.accept(root, &first)?;
        fixture.accept(root, &next)?;
        fixture.current(root, &next)?;
        fixture.accept(root, &next)?;

        assert!(fixture.current(root, &first).is_err());
        assert!(fixture.accept(root, &first).is_err());
        assert!(fixture.accept(root, &same_size_fork).is_err());
        assert!(fixture.accept(root, &longer_fork).is_err());
        fixture.current(root, &next)?;
        assert_eq!(fs::read_dir(root)?.count(), 2);
        Ok(())
    }

    #[test]
    fn refuses_changed_policy_and_malformed_state() -> Result<()> {
        let store = private_directory()?;
        let root = store.path();
        let mut fixture = Fixture::new()?;
        let first = fixture.sealed(&["call-1"])?;
        fixture.accept(root, &first)?;
        let (_, public_key) = generate_keypair()?;
        fixture.policy.issuers.insert(
            "new-observer".to_owned(),
            Issuer {
                role: Role::Observer,
                public_key,
            },
        );
        let updated_policy = fixture.sealed(&["call-1", "call-2"])?;
        assert!(fixture.accept(root, &updated_policy).is_err());
        fixture.policy.issuers.remove("new-observer");
        fixture.current(root, &first)?;

        let head = fs::read_dir(root)?
            .filter_map(|entry| entry.ok().map(|it| it.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("accepted head exists");
        let truncated = b"{";
        fs::write(&head, truncated)?;
        assert!(fixture.current(root, &first).is_err());
        let next = fixture.sealed(&["call-1", "call-2"])?;
        assert!(fixture.accept(root, &next).is_err());
        assert_eq!(fs::read(head)?, truncated);
        Ok(())
    }

    #[test]
    fn does_not_update_the_store_when_the_expected_pin_is_wrong() -> Result<()> {
        let store = private_directory()?;
        let root = store.path();
        let fixture = Fixture::new()?;
        let log = fixture.sealed(&["call-1"])?;
        let other_pin = "0".repeat(64);
        assert!(
            accept(
                root,
                &log.journal,
                &log.checkpoint,
                &other_pin,
                &fixture.policy
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(root)?.count(), 0);
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        assert!(fixture.accept(root, &log).is_err());
        assert_eq!(fs::read_dir(root)?.count(), 0);
        Ok(())
    }

    #[test]
    fn writer_times_out_while_the_head_is_locked_and_can_retry() -> Result<()> {
        let store = private_directory()?;
        let root = store.path();
        let fixture = Fixture::new()?;
        let first = fixture.sealed(&["call-1"])?;
        let next = fixture.sealed(&["call-1", "call-2"])?;
        fixture.accept(root, &first)?;
        let lock_path = fs::read_dir(root)?
            .filter_map(|entry| entry.ok().map(|it| it.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "lock"))
            .expect("accepted head has a lock file");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)?;
        lock.lock()?;

        let attempt = thread::scope(|scope| {
            let (send, receive) = mpsc::channel();
            let fixture = &fixture;
            let next = &next;
            scope.spawn(move || send.send(fixture.accept(root, next)));
            let result = receive.recv_timeout(Duration::from_secs(8));
            // Release before joining the worker even if its own timeout regresses.
            drop(lock);
            result
        })?;
        let error = attempt.expect_err("the competing writer acquired a held lock");
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::WouldBlock)
        );
        fixture.current(root, &first)?;
        fixture.accept(root, &next)?;
        fixture.current(root, &next)?;
        Ok(())
    }

    #[test]
    fn concurrent_conflicting_updates_cannot_both_advance_a_head() -> Result<()> {
        let store = private_directory()?;
        let root = store.path();
        let fixture = Fixture::new()?;
        let first = fixture.sealed(&["call-1"])?;
        fixture.accept(root, &first)?;
        let left = fixture.sealed(&["call-1", "call-left"])?;
        let right = fixture.sealed(&["call-1", "call-right"])?;
        let ready = Barrier::new(2);
        let (left_won, right_won) = thread::scope(|scope| {
            let contenders = [&left, &right].map(|candidate| {
                let fixture = &fixture;
                let ready = &ready;
                scope.spawn(move || {
                    ready.wait();
                    fixture.accept(root, candidate).is_ok()
                })
            });
            let [left, right] =
                contenders.map(|worker| worker.join().expect("store worker panicked"));
            (left, right)
        });
        assert_ne!(left_won, right_won);
        fixture.current(root, if left_won { &left } else { &right })?;
        assert!(
            fixture
                .current(root, if left_won { &right } else { &left })
                .is_err()
        );
        Ok(())
    }
}
