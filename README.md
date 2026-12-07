# ![OpenWitness](assets/openwitness-banner.jpg)

**Signed evidence and release admission for MCP tools.**

A tool can return success while leaving an unexpected permission change or writing the wrong value. OpenWitness runs a declared scenario, measures changes through a separate observer, and signs evidence tied to the measured build. CI and deployment gates can verify that evidence against their own policy.

[Install](#install) · [Quickstart](#quickstart) · [Verification](#how-verification-works) · [Integrations](#integrations) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Technical overview](docs/overview.md)

## Install

The [installation guide](docs/install.md) shows how to verify the version-pinned CLI archives, Python wheel, Helm chart and OCI image reference. The CLI bundle installs `openwitness` and `ow-harness`. Use the [0.2.1 release assets](https://github.com/shvma/openwitness/releases/tag/openwitness-v0.2.1) for a packaged installation.

## Quickstart

Run the demo on Linux or macOS with Rust 1.95 or later and Python 3.9 or later. The source checkout builds `ow-stand` and `ow-fixture` for the local MCP demos, including PostgreSQL history and failover. Source tags through `openwitness-v0.2.1` use `projects/openwitness/` for the Cargo workspace.

```bash
git clone https://github.com/shvma/openwitness.git
cd openwitness
cargo build --locked -p ow-platform -p ow-harness -p ow-fixture -p ow-stand
demo_dir="$(mktemp -d)/demo"
python3 -B scripts/demo.py --output "$demo_dir"
```

| Scenario | Observed effect | Admission |
| --- | --- | --- |
| `baseline` | Matches the contract | `allow` |
| `acl-drift` | Changes a permission outside the contract | `deny` |
| `uncheckable` | A required observation is unavailable | `review` |

Look for `consumer/baseline.decision.json` in the output directory. To adapt the demo, start with the [effect contract](examples/draft/effect-contract.json) and the [qualification guide](docs/qualification.md).

## How verification works

1. **Measure.** Run the declared calls and read the selected resource state through a separate observer.
2. **Sign.** Bind the recorded observations to the artifact, scenario, configuration and contract.
3. **Decide.** Recheck the evidence under the consumer's trust policy and return `allow`, `deny` or `review`.

An attestation covers the recorded scenario and its observation window. For observer identity, runtime, and coverage assumptions, see the [security review](docs/security-review.md) and [testing guide](docs/testing.md).

## Integrations

| Use case | Start here |
| --- | --- |
| Gate a tool release in CI or query a decision from Python | [Admission API](docs/platform.md) · [Python SDK](docs/sdk.md) |
| Preview a candidate policy against archived suite results | [Offline suite replay](docs/qualification.md#пересчитать-историческое-решение-набора) |
| Admit a digest-pinned Pod image | [Kubernetes webhook and Helm](docs/kubernetes.md) |
| Qualify an isolated image with monitored egress | [Docker OCI pilot](docs/oci-pilot.md) |
| Require approval for a particular MCP call | [Guarded calls](docs/dispatch.md) |
| Attribute a write after an overlapping change or a lost MCP reply | [Local attribution fixture](docs/dispatch.md#атрибуция-записи-в-локальном-стенде) |
| Detect ACL changes between snapshots before admitting a build | [PostgreSQL history pilot](docs/history.md) |
| Resume an approved write after synchronous PostgreSQL failover | [HTTP recipient and failover pilot](docs/failover.md) |
| Connect a local MCP endpoint to a separately observed PostgreSQL write | [Local MCP connector pilot](docs/failover.md#локальный-mcp-коннектор) |
| Prove ingress and egress rules from Pods | [Kubernetes NetworkPolicy acceptance](docs/delivery.md#проверка-networkpolicy-с-calico) |
| Correlate actions, approvals, and observed effects | [Signed action journal](docs/provenance.md) |

OpenShell isolates agent workloads and OpenAPPA checks information flow before tool calls. OpenWitness verifies effects for a measured build and can correlate them with supported OpenShell logs and OpenAPPA decision records. [OpenShell](https://docs.nvidia.com/openshell/) · [OpenAPPA](https://github.com/archestra-ai/OpenAPPA)

## Project status

The local pilot joins an authenticated MCP connector, a separate HTTP recipient, and a PostgreSQL observer with its own role. The Kubernetes acceptance check runs real traffic through NetworkPolicy with Calico. Adoption in another environment calls for validating its identity provider, data source, runtime and CNI configuration. [CI runs](https://github.com/shvma/openwitness/actions/workflows/openwitness.yml) · [Security review](docs/security-review.md)

## Contributing

Open an [issue](https://github.com/shvma/openwitness/issues/new/choose) for a bug or feature request, or follow the [contribution guide](CONTRIBUTING.md) to submit a pull request. Report suspected vulnerabilities through the [private security process](SECURITY.md).

[Apache 2.0](LICENSE)
