# OpenWitness Python SDK

The client asks a trusted OpenWitness gate whether a particular artifact is allowed to run. It supports individual release attestations and qualification suites. The SDK requires Python 3.9 or later and has no runtime dependencies.

Download and verify the `openwitness-sdk` wheel from GitHub Releases. Building a wheel from a source checkout requires Python 3.10 or later. [Release verification](../../docs/install.md#установка-python-sdk-из-выпуска)

```sh
python3 -m pip install --no-deps ./openwitness_sdk-0.2.1-py3-none-any.whl
```

Start the CLI gate with an operator-owned catalog, or use `kubectl port-forward` to reach a cluster deployment through a local port. The artifact digest and approved catalog revision come from deployment configuration controlled by the relying party.

```python
import json
import os
from pathlib import Path

from openwitness_sdk import Client, OpenWitnessError, Subject

subject = Subject("example/draft-mcp", os.environ["RELEASE_SHA256"])
envelope = json.loads(Path("attestation.json").read_text(encoding="utf-8"))
client = Client(
    "http://127.0.0.1:8080",
    expected_catalog_sha256=os.environ["APPROVED_CATALOG_SHA256"],
    timeout=5.0,
)

try:
    decision = client.admit(subject, envelope)
except OpenWitnessError as error:
    raise SystemExit(f"Launch blocked: {error}") from error
if not decision.allowed:
    reasons = ", ".join(item.code for item in decision.reasons)
    raise SystemExit(f"Launch blocked: {decision.status.value} ({reasons})")

# The caller can now launch the exact artifact it pinned in `subject`.
```

For suite evidence, call `client.admit_suite(subject, {scenario_id: envelope, ...})`. The result includes subject, catalog and suite digests, per-scenario decisions and coverage. `client.health()` checks liveness and `client.readiness()` returns the active catalog digest. Use readiness for diagnosis or to confirm a separately approved digest.

Both `deny` and `review` block launch. Decision truthiness follows `.allowed`. Timeouts, connection errors, unexpected statuses, malformed decisions and catalog mismatches raise `OpenWitnessError` subclasses. The SDK checks the response schema, exact subject, catalog fingerprint and consistency between HTTP status and the decision. The gate performs signature, evidence and policy verification. The caller retains responsibility for passing the digest of the artifact it will launch and launching that exact artifact using the approved configuration.

Cleartext HTTP requires a numeric loopback origin such as `http://127.0.0.1:8080`. Remote access requires HTTPS with certificate and hostname verification. Set `ca_file` for an operator-managed CA and `bearer_token` if the TLS gateway uses bearer authentication. The client connects directly and blocks redirects and automatic replays. TCP attempts, TLS and the HTTP exchange share one timeout. Named HTTPS endpoints use the system resolver, which can block until its own deadline. Requests are limited to 24 MiB and decision bodies to 1 MiB.

## Submit a signed checkpoint

Connect to the independently managed `openwitness provenance serve` receiver. Obtain the expected checkpoint digest, run ID and artifact digest from trusted configuration. Reading the exact UTF-8 bytes preserves the line endings covered by the checkpoint pin.

```python
import os
from pathlib import Path

from openwitness_sdk import Client

client = Client("http://127.0.0.1:8090", bearer_token=os.environ["OPENWITNESS_RECEIVER_TOKEN"])
receipt = client.submit_checkpoint(
    Path("journal.jsonl").read_bytes().decode("utf-8"),
    Path("checkpoint.json").read_bytes().decode("utf-8"),
    checkpoint_sha256=os.environ["OPENWITNESS_CHECKPOINT_SHA256"],
    run_id=os.environ["OPENWITNESS_RUN_ID"],
    artifact_sha256=os.environ["OPENWITNESS_ARTIFACT_SHA256"],
)
print(receipt.entry_count, receipt.head_sha256)
```

The SDK pins the exact checkpoint, checks its scope before sending and validates every receipt field against that checkpoint. The receiver verifies the signatures and accepts only a checkpoint consistent with its stored journal head. The encoded submission limit is 20 MiB and the receipt uses the same 1 MiB response limit as admission. An invalid pin or request raises `ValueError`. Transport, receiver and receipt failures raise `OpenWitnessError` subclasses.
