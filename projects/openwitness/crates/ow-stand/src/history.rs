//! PostgreSQL-backed revision storage for the local history fixture.

use std::future::Future;
use std::io::{Write, stdout};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::{Client, Config, NoTls, Row};

use crate::attribution::{
    Commit, IdempotencyDisposition, IdempotencyKey, IdempotencyReceipt, Mutation, RESOURCE_ID,
    RecordSnapshot, random_id, valid_digest,
};

pub const DATABASE_URL: &str = "OW_HISTORY_DATABASE_URL";
const WRITER: &str = "ow_history_writer";
const OBSERVER: &str = "ow_history_observer";
const SQL: &str = include_str!("../sql/history.sql");
const IDEMPOTENCY_SQL: &str = include_str!("../sql/idempotency.sql");
const OBSERVE_LEGACY: &str = "
    SELECT label, revision,
        CASE WHEN written_revision IS NOT NULL THEN $1::text END AS written_intent,
        written_label, written_revision, NULL::text AS disposition
    FROM ow_history.observe($1)";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_TIMEOUT: Duration = Duration::from_millis(1800);

pub(crate) struct Database {
    client: Client,
    runtime: Runtime,
    idempotency_source: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum IdempotentWrite {
    Applied(Commit),
    Reused(Commit),
    Conflict,
    Rejected,
}

impl Database {
    pub(crate) fn recipient_writer() -> Result<Self> {
        let database = Self::writer()?;
        database.require_writable_primary()?;
        ensure!(
            database.idempotency_source.is_some(),
            "recipient requires the upgraded PostgreSQL history schema"
        );
        Ok(database)
    }

    pub(crate) fn require_writable_primary(&self) -> Result<()> {
        let writable: bool = self
            .query(self.client.query_one(
                "SELECT NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('transaction_read_only') = 'off'",
                &[],
            ))?
            .try_get(0)?;
        ensure!(writable, "recipient requires a writable PostgreSQL primary");
        Ok(())
    }

    pub(crate) fn writer() -> Result<Self> {
        let mut database = Self::connect(Some(WRITER))?;
        let supports_idempotency: bool = database
            .query(database.client.query_one(
                "SELECT pg_catalog.to_regprocedure('ow_history.observe_idempotent(text)') IS NOT NULL",
                &[],
            ))?
            .try_get(0)?;
        if supports_idempotency {
            let source: String = database
                .query(database.client.query_one(
                    "SELECT source_id FROM ow_history.observe_idempotent(NULL)",
                    &[],
                ))?
                .try_get(0)?;
            ensure!(
                valid_digest(&source),
                "invalid idempotency source in fixture database"
            );
            database.idempotency_source = Some(source);
        }
        database.observe(&"0".repeat(64))?;
        Ok(database)
    }

    pub(crate) fn supports_idempotency(&self, source_id: &str) -> bool {
        self.idempotency_source.as_deref() == Some(source_id)
    }

    pub(crate) fn source_id(&self) -> Option<&str> {
        self.idempotency_source.as_deref()
    }

    fn connect(role: Option<&str>) -> Result<Self> {
        let connection_string =
            std::env::var(DATABASE_URL).with_context(|| format!("{DATABASE_URL} is required"))?;
        let config = connection_config(&connection_string, role)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let client = runtime.block_on(async {
            let (client, connection) = timeout(CONNECT_TIMEOUT, config.connect(NoTls))
                .await
                .context("PostgreSQL connection timed out")?
                .context("connect to fixture PostgreSQL")?;
            tokio::spawn(connection);
            Ok::<_, anyhow::Error>(client)
        })?;
        Ok(Self {
            client,
            runtime,
            idempotency_source: None,
        })
    }

    fn query<T>(&self, query: impl Future<Output = Result<T, tokio_postgres::Error>>) -> Result<T> {
        self.runtime.block_on(async {
            timeout(QUERY_TIMEOUT, query)
                .await
                .context("fixture PostgreSQL query timed out")?
                .context("fixture PostgreSQL query failed")
        })
    }

    pub(crate) fn mutate(
        &self,
        label: Option<&str>,
        visibility: Option<&str>,
        intent: Option<(&str, u64)>,
    ) -> Result<Option<u64>> {
        let digest = intent.map(|(digest, _)| digest);
        let expiry = intent
            .map(|(_, expiry)| i64::try_from(expiry))
            .transpose()?;
        let row = self.query(self.client.query_one(
            "SELECT ow_history.mutate($1, $2, $3, $4)",
            &[&label, &visibility, &digest, &expiry],
        ))?;
        row.try_get::<_, Option<i64>>(0)?
            .map(|revision| u64::try_from(revision).context("invalid stored revision"))
            .transpose()
    }

    pub(crate) fn mutate_idempotent(
        &self,
        label: &str,
        intent: &str,
        expires_at: u64,
        key: &IdempotencyKey,
    ) -> Result<IdempotentWrite> {
        let expiry = i64::try_from(expires_at)?;
        let row = self.query(self.client.query_one(
            "SELECT * FROM ow_history.mutate_idempotent($1, $2, $3, $4, $5, $6, $7)",
            &[
                &label,
                &intent,
                &expiry,
                &key.source_id,
                &key.tenant,
                &key.id,
                &key.request_sha256,
            ],
        ))?;
        match row.try_get::<_, &str>("disposition")? {
            "rejected" => Ok(IdempotentWrite::Rejected),
            "conflict" => Ok(IdempotentWrite::Conflict),
            "applied" => Ok(IdempotentWrite::Applied(
                read_commit(&row)?.context("missing applied receipt")?,
            )),
            "reused" => Ok(IdempotentWrite::Reused(
                read_commit(&row)?.context("missing original receipt")?,
            )),
            _ => bail!("invalid stored idempotency disposition"),
        }
    }

    pub(crate) fn observe(&self, intent: &str) -> Result<RecordSnapshot> {
        let query = if self.idempotency_source.is_some() {
            "SELECT * FROM ow_history.observe_idempotent($1)"
        } else {
            OBSERVE_LEGACY
        };
        let row = self.query(self.client.query_one(query, &[&intent]))?;
        let receipt = read_commit(&row)?;
        let disposition = match row.try_get::<_, Option<&str>>("disposition")? {
            None => None,
            Some("applied") => Some(IdempotencyDisposition::Applied),
            Some("reused") => Some(IdempotencyDisposition::Reused),
            Some(_) => bail!("invalid stored idempotency disposition"),
        };
        let idempotency = disposition
            .map(|disposition| {
                ensure!(receipt.is_some(), "missing stored idempotency receipt");
                let key = IdempotencyKey {
                    source_id: row.try_get("source_id")?,
                    tenant: row.try_get("tenant")?,
                    id: row.try_get("operation_id")?,
                    request_sha256: row.try_get("request_sha256")?,
                };
                key.validate()?;
                Ok::<_, anyhow::Error>(IdempotencyReceipt { key, disposition })
            })
            .transpose()?;
        Ok(RecordSnapshot {
            label: row.try_get("label")?,
            revision: u64::try_from(row.try_get::<_, i64>("revision")?)?,
            receipt,
            idempotency,
        })
    }

    fn prepare_schema(&mut self, new_source_id: Option<&str>) -> Result<String> {
        self.runtime.block_on(async {
            timeout(QUERY_TIMEOUT, async {
                let transaction = self.client.transaction().await?;
                if let Some(source_id) = new_source_id {
                    transaction.batch_execute(SQL).await?;
                    transaction.execute(
                        "INSERT INTO ow_history.fixture (singleton, source_id, revision, label, visibility) VALUES (true, $1, 0, 'initial', 'private')",
                        &[&source_id],
                    ).await?;
                }
                transaction.batch_execute(IDEMPOTENCY_SQL).await?;
                let source_id = transaction
                    .query_one("SELECT source_id FROM ow_history.fixture WHERE singleton", &[])
                    .await?
                    .try_get(0)?;
                transaction.commit().await?;
                Ok::<_, tokio_postgres::Error>(source_id)
            }).await.context("PostgreSQL schema preparation timed out")?
                .context("prepare PostgreSQL fixture schema")
        })
    }

    fn read_window(&self, window: &str) -> Result<()> {
        let row: Row = self.query(
            self.client
                .query_one("SELECT ow_history.read_window($1)::text", &[&window]),
        )?;
        let document = row
            .try_get::<_, Option<String>>(0)?
            .context("no closed observation window with this ID")?;
        let mut output = stdout().lock();
        writeln!(output, "{document}")?;
        Ok(())
    }
}

fn read_commit(row: &Row) -> Result<Option<Commit>> {
    row.try_get::<_, Option<i64>>("written_revision")?
        .map(|revision| {
            Ok(Commit {
                intent_sha256: row.try_get("written_intent")?,
                mutation: Mutation {
                    id: RESOURCE_ID.to_owned(),
                    label: row.try_get("written_label")?,
                },
                revision: u64::try_from(revision)?,
            })
        })
        .transpose()
}

fn connection_config(value: &str, role: Option<&str>) -> Result<Config> {
    let mut config: Config = value
        .parse()
        .map_err(|_| anyhow!("invalid {DATABASE_URL}"))?;
    ensure!(
        matches!(config.get_hosts(), [Host::Tcp(host)] if host == "127.0.0.1")
            && config.get_hostaddrs().is_empty()
            && matches!(config.get_ports(), [] | [1..=65535]),
        "history PostgreSQL requires one numeric IPv4 loopback endpoint"
    );
    let user = config
        .get_user()
        .context("explicit PostgreSQL user is required")?;
    ensure!(
        config.get_dbname().is_some(),
        "explicit PostgreSQL database is required"
    );
    match role {
        Some(needed) => ensure!(user == needed, "PostgreSQL user must be {needed}"),
        None => ensure!(
            user != WRITER && user != OBSERVER,
            "bootstrap requires a separate database administrator"
        ),
    }
    config
        .ssl_mode(SslMode::Disable)
        .connect_timeout(CONNECT_TIMEOUT)
        .options("-c statement_timeout=1500 -c lock_timeout=1500 -c idle_in_transaction_session_timeout=1500");
    Ok(config)
}

fn window_id(value: &str, allow_slash: bool) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'.')
                || allow_slash && byte == b'/'
        })
}

fn write_json(document: &impl Serialize) -> Result<()> {
    let mut output = stdout().lock();
    serde_json::to_writer(&mut output, document)?;
    writeln!(output)?;
    Ok(())
}

pub fn execute(args: &[String]) -> Result<()> {
    match args {
        [command] if command == "serve-history" => crate::attribution::serve_history(),
        [command] if command == "serve-history-http" => crate::attribution::serve_history_http(),
        [command] if matches!(command.as_str(), "history-init" | "history-upgrade") => {
            let mut db = Database::connect(None)?;
            let new_source_id = (command == "history-init").then(random_id).transpose()?;
            let source_id = db.prepare_schema(new_source_id.as_deref())?;
            write_json(&json!({"source_id":source_id}))
        }
        [
            command,
            window_flag,
            window,
            run_flag,
            run,
            artifact_flag,
            artifact,
        ] if command == "history-open"
            && window_flag == "--window-id"
            && run_flag == "--run-id"
            && artifact_flag == "--artifact-sha256" =>
        {
            ensure!(window_id(window, false), "invalid observation window ID");
            ensure!(window_id(run, true), "invalid history run ID");
            ensure!(valid_digest(artifact), "invalid history artifact digest");
            let db = Database::connect(Some(OBSERVER))?;
            db.query(db.client.query_one(
                "SELECT ow_history.open_window($1,$2,$3)",
                &[window, run, artifact],
            ))?;
            write_json(&json!({"window_id":window}))
        }
        [command, window_flag, window]
            if matches!(command.as_str(), "history-close" | "history-read")
                && window_flag == "--window-id" =>
        {
            ensure!(window_id(window, false), "invalid observation window ID");
            let db = Database::connect(Some(OBSERVER))?;
            if command == "history-close" {
                let row = db.query(
                    db.client
                        .query_one("SELECT ow_history.close_window($1)", &[window]),
                )?;
                ensure!(row.try_get::<_, bool>(0)?, "unknown observation window");
            }
            db.read_window(window)
        }
        _ => bail!(
            "usage: ow-stand serve-history | serve-history-http | history-init | history-upgrade | history-open --window-id ID --run-id ID --artifact-sha256 HASH | history-close --window-id ID | history-read --window-id ID"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricts_the_database_endpoint_and_roles() {
        let local = "host=127.0.0.1 dbname=fixture user=ow_history_observer";
        assert!(connection_config(local, Some(OBSERVER)).is_ok());
        assert!(connection_config(local, Some(WRITER)).is_err());
        assert!(connection_config(local, None).is_err());
        for endpoint in [
            "host=localhost",
            "host=127.0.0.1 port=0",
            "host=127.0.0.1,127.0.0.1",
            "host=192.0.2.1",
            "host=127.0.0.1 hostaddr=192.0.2.1",
        ] {
            let config = format!("{endpoint} dbname=fixture user=ow_history_observer");
            assert!(connection_config(&config, Some(OBSERVER)).is_err());
        }
    }
}
