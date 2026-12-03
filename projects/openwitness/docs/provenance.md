# Signed action provenance

OpenWitness verifies a session journal alongside its existing effect evidence. An incident report can show the initiator and exact-call approval asserted by trusted issuers, alongside the effect verdict from an independent observation.

## Try it locally

Run from the OpenWitness project directory. The demo uses a local MCP fixture with synthetic data and separate keys for the five roles.

```bash
cargo build --locked -p ow-platform -p ow-harness -p ow-fixture -p ow-stand
python3 -B scripts/provenance-demo.py --output "$(mktemp -d)/provenance"
```

The demo saves the public trust policy and, for each case, the signed journal, checkpoint, verification report and incident report. It compares a consistent effect and an access-control drift while keeping the distinction between an approved call and a call without confirmed approval. It also checks the HTTP receiver on loopback and reads the accepted checkpoints after the receiver stops.

## Trust roles

| Role | Signed record |
| --- | --- |
| `gateway` | Session start and the initiator known to the gateway |
| `authorizer` | Approval or denial from an approver for one call ID, tool and argument digest |
| `executor` | The ID, tool and argument digest of a recorded call |
| `observer` | SHA-256 of the exact observations file |
| `checkpoint` | Journal entry count, head digest, session, artifact and trust policy revision |

Configure public keys in a trusted `openwitness.provenance-policy/v1` document. Each issuer has one role and a distinct Ed25519 key. The collector can relay envelopes without holding the role private keys. A record authenticates its issuer’s assertion. The issuer is responsible for authenticating the actor in its own system. The local demo uses synthetic actors.

The policy has an `issuers` object keyed by issuer name. Each entry contains `role` from the table and `public_key` as the project's hex Ed25519 public key. The checkpoint signs the fingerprint of the normalized policy. Keep the approved policy with the journal.

## Produce and verify records

An event names its issuer, session, artifact, sequence and predecessor. Here is a session start.

```json
{
  "schema": "openwitness.provenance-event/v1",
  "issuer": "gateway",
  "run_id": "run-001",
  "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "sequence": 1,
  "previous_sha256": null,
  "event": {"type": "session_started", "initiator": "alice"}
}
```

`openwitness provenance sign-event --event event.json --private-key gateway.key` emits one compact DSSE envelope to stdout. Sequence starts at one. The producer must coordinate the next sequence and current head with each signer. For each later record, hash the exact previous envelope line without its LF or CRLF terminator. Keep the line contents unchanged after signing.

| `event.type` | Additional fields |
| --- | --- |
| `session_started` | `initiator` |
| `approval` | `call_id`, `tool`, `arguments_sha256`, `approver`, `decision` (`approved` or `denied`) |
| `tool_call` | `call_id`, `tool`, `arguments_sha256` |
| `observation` | `observations_sha256` |

Use `openwitness provenance arguments-digest --arguments arguments.json` for both approvals and calls. The digest covers OpenWitness's serialized JSON value after parsing, with whitespace and object key ordering normalized. The observer signs the SHA-256 of the raw observations file bytes. Its record is last when present.

```bash
checkpoint_sha256="$(openwitness provenance checkpoint \
  --journal journal.jsonl --policy policy.json \
  --issuer checkpoint --private-key checkpoint.key \
  --output checkpoint.json)"

openwitness provenance verify \
  --journal journal.jsonl --policy policy.json \
  --checkpoint checkpoint.json --checkpoint-sha256 "$checkpoint_sha256"
```

The checkpoint command creates a new file and prints the SHA-256 of its exact bytes. Give the verifier the expected digest through a trusted channel independent of the journal, such as a deployment record or an incident ticket controlled by the relying party. The verification command checks every signature, the exact chain, the expected checkpoint and the trust policy revision.

## Retain the current head

Give the relying party its own private directory on a local Unix filesystem with durable atomic rename and file locking. Keep the directory, its parents and its backups outside the journal producer's control.

```bash
mkdir -m 700 witness-checkpoints
openwitness provenance accept --store witness-checkpoints \
  --journal journal.jsonl --policy policy.json \
  --checkpoint checkpoint.json --checkpoint-sha256 "$checkpoint_sha256"

openwitness provenance verify-current --store witness-checkpoints \
  --journal journal.jsonl --policy policy.json --checkpoint checkpoint.json
```

For each run and artifact, `accept` accepts the identical checkpoint again or a strictly longer journal that preserves the previously accepted prefix and policy revision. `verify-current` requires the exact retained checkpoint. The directory retains head metadata. Archive the journal, checkpoint and approved policy through your evidence retention process. A restored directory reflects the restored point in time. Keep that recovery path under the same independent control.

### Receive sealed records over HTTP

Run the receiver on the relying party's host with a dedicated service identity. Create a private token file containing 32 random bytes encoded as lowercase hex. On Unix the receiver rejects group and other permission bits on the opened file. Keep the token and its directory under the service identity's control.

```bash
(umask 077; set -C; openssl rand -hex 32 > receiver.token)
openwitness provenance serve --store witness-checkpoints --policy policy.json \
  --token-file receiver.token --listen 127.0.0.1:8090
```

Send `POST /v1/checkpoints` with `Content-Type: application/json` and an `Authorization: Bearer` header. The JSON object contains the three string fields below. Preserve the journal and checkpoint text exactly, including their line endings.

| Field | Source |
| --- | --- |
| `journal` | Signed JSONL journal |
| `checkpoint` | Signed checkpoint JSON file |
| `checkpoint_sha256` | Expected digest obtained through the relying party's trusted channel |

A successful request returns HTTP 200 and a receipt with the run, artifact, checkpoint, head, policy and entry count. HTTP 401 identifies failed authentication, 409 a rejected submission and 503 an unavailable or busy receiver. `GET /healthz` provides process liveness. The receiver listens on loopback. For access from a separate service, terminate TLS and enforce caller authentication at a trusted proxy. Treat the bearer token as an ingestion credential and restrict distribution. The receiver accepts sealed evidence after collection. The gateway still authenticates principals and enforces approvals before tool execution.

## Correlate with observed effects

`openwitness trace` accepts the five provenance flags together.

```bash
openwitness trace --contract contract.json \
  --observations observations.json --bindings bindings.json \
  --provenance-journal journal.jsonl --provenance-policy policy.json \
  --provenance-checkpoint checkpoint.json \
  --provenance-checkpoint-sha256 "$checkpoint_sha256" \
  --provenance-artifact-sha256 "$expected_artifact_sha256"
```

The artifact digest comes from a trusted deployment or capture record. To use the retained current head, substitute `--provenance-store witness-checkpoints` for `--provenance-checkpoint-sha256` and its value. Correlation also checks the exact observations bytes, run ID and ordered calls. The report derives the effect verdict from the verifier’s supplied contract and keeps it separate from approval status. An approval from the wrong role, an approval recorded after the matching call, or a mismatch in tool or arguments is rejected. A valid call lacking an approval record is `unconfirmed`. A denial followed by a recorded execution is visible as `denied` for that executed call. `unmatched_approvals` retains signed authorizer decisions for which the journal contains no execution event.

The event format carries identifiers and digests. The effect report can include selected observed values. Control access to both. The audit path verifies ordering within the recorded chain and integrity relative to a checkpoint. Production deployments need independent validation of producer identity, capture completeness and enforcement at the gateway.

## Export a minimized investigation bundle

An independent exporter can verify a sealed journal against its expected checkpoint and sign a small projection. The projection retains source fingerprints, decision counts and the presence of a signed observation record. It omits actor and call IDs, argument and observation contents, and their digests.

```bash
bundle_sha256="$(openwitness incident-bundle export \
  --journal journal.jsonl --policy policy.json \
  --checkpoint checkpoint.json --checkpoint-sha256 "$checkpoint_sha256" \
  --export-private-key exporter.key --require-observation --output incident.bundle.json)"

openwitness incident-bundle verify --bundle incident.bundle.json \
  --bundle-sha256 "$bundle_sha256" --export-public-key exporter.pub \
  --require-observation
```

The verifier obtains the expected file digest and exporter key independently. The export signature authenticates the projection. Verifying the original event signatures, the contents of the observation or the effect verdict still requires the source materials. `--require-observation` checks for a signed observation record.

## Next integrations

1. **Authenticated MCP gateway.** Connect an authenticated caller and the external runtime identity to the local runner's one-use permits. [Guarded calls](dispatch.md)
2. **Independent checkpoint custody.** Add a replicated or write-once store, recovery verification and key rotation with archived policies. Consistency and inclusion proofs can later support verification without fetching the entire journal. [RFC 9162 design reference](https://datatracker.ietf.org/doc/html/rfc9162)
3. **Authenticated runtime evidence.** Bind the provenance of OpenShell, OpenAPPA and OpenTelemetry exports to an authenticated producer. Measure coverage against real deployments and document which calls and effects the adapters can observe. [Runtime correlation](platform.md#отчёт-о-действии-в-рантайме)
4. **Enterprise operations.** Add scoped retention and redaction, tenant separation, audit exports and a benchmark that measures incomplete attribution, verification cost and the time to find the responsible decision.
