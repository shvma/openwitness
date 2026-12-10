# OpenWitness evidence references for Keel

This optional extension registers the native `keel openwitness-evidence` command and a report validation hook. It has been developed against Keel commit `525d6d6aee2aef106b393caea2a1f1c75f6e7488`. Install it in that checkout's isolated Python environment after its normal dependency sync.

```sh
uv sync --directory "$KEEL_REPO" --frozen
uv pip install --python "$KEEL_REPO/.venv/bin/python" --no-deps \
  "$OW_REPO/integrations/keel/extension"
export OPENWITNESS_BIN=/absolute/path/to/verified/openwitness
export OPENWITNESS_KEEL_ARCHIVE=/absolute/path/to/approved-archive/index.json
```

The archive manifest and the CLI binary are operator-controlled. Give the CLI access only to the OpenWitness archive for the assessments it handles. Place the index and its referenced regular files in an archive directory outside the reach of the process that generated the evidence, the model and assessment writers. One trusted archive can hold up to 64 references.

```json
{
  "schema": "openwitness.keel-archive/v1",
  "references": {
    "release-baseline": {
      "system_id": "draft-agent",
      "date": "2026-12-10",
      "finding_id": null,
      "finding_root_cause": null,
      "subject": "example/draft-mcp",
      "artifact_sha256": "<approved artifact SHA-256>",
      "scenario_sha256": "<approved scenario SHA-256>",
      "historical_policy_sha256": "<approved archive policy SHA-256>",
      "attestation_sha256": "<approved DSSE file SHA-256>",
      "evaluated_at": 1796900000,
      "contract": "contract.json",
      "policy": "policy.json",
      "requirements": "requirements.json",
      "attestation": "evidence.dsse.json",
      "recorded_decision": "decision.json"
    }
  }
}
```

Supply lowercase SHA-256 values and the original evaluation time from the relying party's independently archived records. The time shown is an example. The exact archived policy fingerprint includes the contract, policy and requirements. File paths are relative to the index directory. For an assessment-level attachment, set both finding fields to null. For a finding-specific attachment, supply its exact ID and root cause slug. Use null for the root cause of a finding that has no slug. A missing or ambiguous match is refused.

```sh
cd "$KEEL_REPO"
.venv/bin/keel openwitness-evidence attach \
  --system-id draft-agent --date 2026-12-10 --ref release-baseline
.venv/bin/keel openwitness-evidence show \
  --system-id draft-agent --date 2026-12-10 --ref release-baseline
```

`attach` verifies the pins and recomputes the archived decision with OpenWitness before saving a reference to a draft through Keel's report service. A repeated attachment verifies again and leaves the report unchanged. Final reports can be inspected with `show`. Both commands display a small JSON summary with the recomputed historical status. Successful exit means the recorded result matched the replay. A result of `allow` refers only to the archived policy and time.

A saved assessment contains the reference ID, the optional finding identity, the four digests and the historic evaluation time. It holds no replay status, filenames, DSSE envelope, payload, tokens, observations or raw decision. Keel's standard save validation checks metadata against the operator-approved archive. To verify the evidence behind a reference, run `show`. Keel's native report editor and MCP tools can save metadata that passes this check. Verification and display of the result remain explicit local CLI operations. Make coordinated assessment changes through a single writer, as with Keel's native file-backed editor.
