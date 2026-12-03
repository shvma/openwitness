use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ow_platform::arguments_sha256;
use ow_platform::dispatch::{Intent, Outcome, StandTarget, Store};
use ow_stand::MAX_MESSAGE_BYTES;
use ow_stand::attribution::{
    IdempotencyDisposition, IdempotencyKey, Mutation, Observation, Operation, RESOURCE_ID, Reply,
    Request,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub(crate) const CONTROLLER_TOKEN: &str = "OW_STAND_CONTROLLER_TOKEN";
pub(crate) const READER_TOKEN: &str = "OW_STAND_READER_TOKEN";
pub(crate) const WRITER_TOKEN: &str = "OW_STAND_WRITER_TOKEN";
const METADATA_KEY: &str = "openwitness.io/stand-attribution";
pub(crate) const STAND_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn target(address: &str, epoch: &str) -> Result<StandTarget> {
    let target = StandTarget {
        address: address
            .parse()
            .context("invalid attribution stand address")?,
        epoch: epoch.to_owned(),
    };
    target.validate()?;
    Ok(target)
}

pub(crate) fn mutation(tool: &str, arguments: &Value) -> Result<Mutation> {
    ensure!(
        tool == "set_label",
        "attribution requires the set_label tool"
    );
    let mutation: Mutation = serde_json::from_value(arguments.clone())
        .context("invalid attributed set_label arguments")?;
    mutation.validate()?;
    Ok(mutation)
}

fn idempotency_key(intent: &Intent) -> Result<Option<IdempotencyKey>> {
    let operation = intent.scope.business_operation.as_ref();
    let fingerprint = intent.scope.business_request_sha256()?;
    Ok(operation
        .zip(fingerprint)
        .map(|(operation, request_sha256)| IdempotencyKey {
            source_id: operation.source_id.clone(),
            tenant: operation.tenant.clone(),
            id: operation.id.clone(),
            request_sha256,
        }))
}

pub(crate) struct Controller<'a> {
    target: &'a StandTarget,
    token: String,
}

pub(crate) struct Grant {
    intent_sha256: String,
    ticket: String,
}

impl Controller<'_> {
    pub(crate) fn load(target: &StandTarget) -> Result<Controller<'_>> {
        Ok(Controller {
            target,
            token: credential(CONTROLLER_TOKEN)?,
        })
    }

    pub(crate) async fn arm(
        &self,
        intent: &Intent,
        mutation: Mutation,
        expires_at: u64,
    ) -> Result<Grant> {
        let intent_sha256 = intent.digest()?;
        let reply = self
            .send(Operation::Arm {
                epoch: self.target.epoch.clone(),
                intent_sha256: intent_sha256.clone(),
                mutation,
                expires_at,
                idempotency: idempotency_key(intent)?,
            })
            .await
            .context("arm attribution for recorded dispatch intent")?;
        let Reply::Armed { ticket } = reply else {
            bail!("stand rejected attribution for recorded dispatch intent");
        };
        Ok(Grant {
            intent_sha256,
            ticket,
        })
    }

    pub(crate) fn call_params(&self, mut params: Value, grant: &Grant) -> Value {
        params["_meta"] = json!({
            (METADATA_KEY): { "address": self.target.address, "ticket": grant.ticket }
        });
        params
    }

    pub(crate) async fn disarm(&self, grant: Grant) -> Result<()> {
        let reply = self
            .send(Operation::Disarm {
                epoch: self.target.epoch.clone(),
                intent_sha256: grant.intent_sha256,
            })
            .await
            .context("close attribution grant after MCP call")?;
        ensure!(
            matches!(reply, Reply::Disarmed),
            "stand rejected attribution grant closure"
        );
        Ok(())
    }

    async fn send(&self, operation: Operation) -> Result<Reply> {
        request(self.target, self.token.clone(), operation).await
    }
}

fn credential(name: &str) -> Result<String> {
    let token = std::env::var(name).with_context(|| format!("{name} is required"))?;
    ow_platform::validate_sha256(&token).with_context(|| format!("invalid {name}"))?;
    Ok(token)
}

async fn request(target: &StandTarget, token: String, operation: Operation) -> Result<Reply> {
    target.validate()?;
    timeout(STAND_TIMEOUT, async {
        let mut stream = TcpStream::connect(target.address).await?;
        let mut payload = serde_json::to_vec(&Request { token, operation })?;
        ensure!(
            payload.len() < MAX_MESSAGE_BYTES,
            "attribution request exceeds byte limit"
        );
        payload.push(b'\n');
        stream.write_all(&payload).await?;
        let mut reply = Vec::new();
        BufReader::new(stream)
            .take(MAX_MESSAGE_BYTES as u64)
            .read_until(b'\n', &mut reply)
            .await?;
        ensure!(
            reply.ends_with(b"\n"),
            "attribution reply is missing its frame terminator"
        );
        serde_json::from_slice(&reply).context("invalid attribution reply")
    })
    .await
    .context("attribution stand timed out")?
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Confirmed,
    Superseded,
    Uncheckable,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    intent_sha256: String,
    transport_outcome: Outcome,
    verdict: Verdict,
    observation: Observation,
}

fn verdict(intent: &Intent, intent_sha256: &str, observed: &Observation) -> Result<Verdict> {
    let target = intent
        .attribution_stand
        .as_ref()
        .context("dispatch intent has no attribution stand")?;
    ensure!(
        observed.epoch == target.epoch && observed.id == RESOURCE_ID,
        "attribution observation belongs to another stand or resource"
    );
    let Some(commit) = &observed.receipt else {
        ensure!(
            observed.idempotency.is_none(),
            "business operation observation has no receipt"
        );
        return Ok(Verdict::Uncheckable);
    };
    commit.mutation.validate()?;
    ow_platform::validate_sha256(&commit.intent_sha256)?;
    let is_original_intent = commit.intent_sha256 == intent_sha256;
    let bound = match (idempotency_key(intent)?, &observed.idempotency) {
        (None, None) => is_original_intent,
        (Some(expected), Some(business)) => {
            expected == business.key
                && (business.disposition == IdempotencyDisposition::Applied) == is_original_intent
        }
        _ => false,
    };
    ensure!(
        bound
            && intent.scope.tool == "set_label"
            && arguments_sha256(&serde_json::to_value(&commit.mutation)?)?
                == intent.scope.arguments_sha256,
        "attribution receipt differs from the recorded dispatch intent"
    );
    ensure!(
        (1..=observed.revision).contains(&commit.revision),
        "attribution receipt has an invalid revision"
    );
    if commit.revision < observed.revision {
        return Ok(Verdict::Superseded);
    }
    ensure!(
        commit.mutation.label == observed.label,
        "attribution receipt disagrees with the observed label"
    );
    Ok(Verdict::Confirmed)
}

pub(crate) async fn check(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut flags = BTreeMap::new();
    while let Some(flag) = args.next() {
        ensure!(
            matches!(
                flag.as_str(),
                "--store"
                    | "--run-id"
                    | "--call-id"
                    | "--attribution-stand"
                    | "--attribution-epoch"
            ),
            "unknown check-attribution option {flag}"
        );
        let value = args
            .next()
            .with_context(|| format!("missing value for {flag}"))?;
        ensure!(
            flags.insert(flag.clone(), value).is_none(),
            "duplicate option {flag}"
        );
    }
    let required = |name| flags.get(name).with_context(|| format!("missing {name}"));
    let store = Store::open(Path::new(required("--store")?))?;
    let receipt = store.read(required("--run-id")?, required("--call-id")?)?;
    let target = target(
        required("--attribution-stand")?,
        required("--attribution-epoch")?,
    )?;
    ensure!(
        receipt.intent.attribution_stand.as_ref() == Some(&target),
        "stand address or epoch differs from the recorded dispatch intent"
    );
    let intent_sha256 = receipt.intent.digest()?;
    let reply = request(
        &target,
        credential(READER_TOKEN)?,
        Operation::Observe {
            epoch: target.epoch.clone(),
            intent_sha256: intent_sha256.clone(),
        },
    )
    .await
    .context("read attribution from the test stand")?;
    let Reply::Observed { observation } = reply else {
        bail!("stand rejected attribution observation");
    };
    let report = Report {
        schema: "openwitness.stand-attribution/v1",
        verdict: verdict(&receipt.intent, &intent_sha256, &observation)?,
        intent_sha256,
        transport_outcome: receipt.outcome,
        observation,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ow_platform::dispatch::{BusinessOperation, Scope};
    use ow_stand::attribution::{Commit, IdempotencyReceipt};

    fn captured_write() -> Result<(Intent, Observation, Commit)> {
        let stand = target("127.0.0.1:12345", &"1".repeat(64))?;
        let mutation = mutation("set_label", &json!({"id":RESOURCE_ID,"label":"approved"}))?;
        let digest = "2".repeat(64);
        let intent = Intent {
            schema: "openwitness.dispatch-intent/v1".to_owned(),
            scope: Scope {
                principal: "principal".to_owned(),
                run_id: "run".to_owned(),
                artifact_sha256: digest.clone(),
                scenario_sha256: digest.clone(),
                configuration_sha256: digest.clone(),
                interface_sha256: digest.clone(),
                call_id: "1".to_owned(),
                tool: "set_label".to_owned(),
                arguments_sha256: arguments_sha256(&serde_json::to_value(&mutation)?)?,
                policy_sha256: digest.clone(),
                business_operation: None,
            },
            issuer: "authorizer".to_owned(),
            permit_sha256: digest.clone(),
            intent_at: 1,
            attribution_stand: Some(stand.clone()),
        };
        let observed = Observation {
            epoch: stand.epoch,
            id: RESOURCE_ID.to_owned(),
            label: mutation.label.clone(),
            revision: 1,
            receipt: None,
            idempotency: None,
        };
        let commit = Commit {
            intent_sha256: intent.digest()?,
            mutation,
            revision: 1,
        };
        Ok((intent, observed, commit))
    }

    #[test]
    fn receipt_must_match_the_recorded_intent_and_revision() -> Result<()> {
        let (intent, mut observed, commit) = captured_write()?;
        let intent_sha256 = commit.intent_sha256.clone();
        let classify = |observed: &Observation| verdict(&intent, &intent_sha256, observed);
        assert_eq!(classify(&observed)?, Verdict::Uncheckable);

        for invalid in [
            Commit {
                intent_sha256: "2".repeat(64),
                ..commit.clone()
            },
            Commit {
                mutation: Mutation {
                    label: "different".to_owned(),
                    ..commit.mutation.clone()
                },
                ..commit.clone()
            },
            Commit {
                revision: 0,
                ..commit.clone()
            },
            Commit {
                revision: 2,
                ..commit.clone()
            },
        ] {
            observed.receipt = Some(invalid);
            assert!(classify(&observed).is_err());
        }
        observed.receipt = Some(commit);
        assert_eq!(classify(&observed)?, Verdict::Confirmed);
        observed.label = "different".to_owned();
        assert!(classify(&observed).is_err());
        observed.revision = 2;
        assert_eq!(classify(&observed)?, Verdict::Superseded);
        observed.epoch = "3".repeat(64);
        assert!(classify(&observed).is_err());
        Ok(())
    }

    #[test]
    fn a_reused_receipt_requires_the_exact_business_binding() -> Result<()> {
        let (mut retry, mut observed, original) = captured_write()?;
        retry.scope.business_operation = Some(BusinessOperation {
            source_id: "a".repeat(64),
            tenant: "tenant".to_owned(),
            id: "operation".to_owned(),
        });
        let retry_digest = retry.digest()?;
        let key = idempotency_key(&retry)?.context("missing business key")?;
        observed.receipt = Some(original);
        assert!(verdict(&retry, &retry_digest, &observed).is_err());

        observed.idempotency = Some(IdempotencyReceipt {
            key: key.clone(),
            disposition: IdempotencyDisposition::Reused,
        });
        assert_eq!(
            verdict(&retry, &retry_digest, &observed)?,
            Verdict::Confirmed
        );

        observed.idempotency = Some(IdempotencyReceipt {
            key: IdempotencyKey {
                tenant: "different".to_owned(),
                ..key.clone()
            },
            disposition: IdempotencyDisposition::Reused,
        });
        assert!(verdict(&retry, &retry_digest, &observed).is_err());

        observed.idempotency = Some(IdempotencyReceipt {
            key,
            disposition: IdempotencyDisposition::Applied,
        });
        assert!(verdict(&retry, &retry_digest, &observed).is_err());
        Ok(())
    }
}
