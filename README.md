# ![OpenWitness](assets/openwitness-banner.jpg)

**Signed evidence and release admission for MCP tools.**

A tool can return success while leaving an unexpected permission change or writing the wrong value. OpenWitness runs a declared scenario, measures changes through a separate observer, and signs evidence tied to the measured build. CI and deployment gates can verify that evidence against their own policy.

[Quickstart](#quickstart) · [Verification](#how-verification-works) · [Integrations](#integrations) · [Changelog](projects/openwitness/CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Quickstart

Run the demo on Linux or macOS with Rust 1.95 or later and Python 3.9 or later. It uses synthetic data and starts its own local MCP fixture.

```bash
git clone https://github.com/shvma/openwitness.git
cd openwitness/projects/openwitness
cargo build --locked -p ow-platform -p ow-harness -p ow-fixture -p ow-stand
demo_dir="$(mktemp -d)/demo"
python3 -B scripts/demo.py --output "$demo_dir"
```

| Scenario | Observed effect | Admission |
| --- | --- | --- |
| `baseline` | Matches the contract | `allow` |
| `acl-drift` | Changes a permission outside the contract | `deny` |
| `uncheckable` | A required observation is unavailable | `review` |

Look for `consumer/baseline.decision.json` in the output directory. To adapt the demo, start with the [effect contract](projects/openwitness/examples/draft/effect-contract.json) and the [qualification guide](projects/openwitness/docs/qualification.md).

## How verification works

1. **Measure.** Run the declared calls and read the selected resource state through a separate observer.
2. **Sign.** Bind the recorded observations to the artifact, scenario, configuration and contract.
3. **Decide.** Recheck the evidence under the consumer's trust policy and return `allow`, `deny` or `review`.

An attestation covers the recorded scenario and its observation window. For observer identity, runtime, and coverage assumptions, see the [security review](projects/openwitness/docs/security-review.md) and [testing guide](projects/openwitness/docs/testing.md).

## Integrations

| Use case | Start here |
| --- | --- |
| Gate a tool release in CI or query a decision from Python | [Admission API](projects/openwitness/docs/platform.md) · [Python SDK](projects/openwitness/docs/sdk.md) |
| Admit a digest-pinned Pod image | [Kubernetes webhook and Helm](projects/openwitness/docs/kubernetes.md) |
| Qualify an isolated image with monitored egress | [Docker OCI pilot](projects/openwitness/docs/oci-pilot.md) |
| Require approval for a particular MCP call | [Guarded calls](projects/openwitness/docs/dispatch.md) |
| Correlate actions, approvals, and observed effects | [Signed action journal](projects/openwitness/docs/provenance.md) |

[OpenShell](https://github.com/ai-openshell/openshell) isolates agent workloads. [OpenAPPA](https://github.com/archestra-ai/OpenAPPA) checks information flow before tool calls. OpenWitness verifies effects for a measured build and can correlate them with supported OpenShell logs and OpenAPPA decision records.

## Project status

The source demo, Docker pilot, and Kubernetes admission path have been exercised in local environments. Integration with an authenticated external MCP gateway still needs a pilot. See [CI runs](https://github.com/shvma/openwitness/actions/workflows/openwitness.yml) for automated checks and the [installation guide](projects/openwitness/docs/install.md) for verified distribution.

## Contributing

Open an [issue](https://github.com/shvma/openwitness/issues/new/choose) for a bug or feature request, or follow the [contribution guide](CONTRIBUTING.md) to submit a pull request. Report suspected vulnerabilities through the [private security process](SECURITY.md).

[Apache 2.0](LICENSE)
