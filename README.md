# ![OpenWitness](assets/openwitness-banner.jpg)

**Signed evidence and release admission for MCP tools.**

OpenWitness runs a declared Model Context Protocol (MCP) scenario and uses a separate observer to check selected resource state. The signed evidence binds those observations to the artifact and scenario. The verifier applies the deployer’s contract and trust policy when deciding whether to admit the release.

[Quickstart](#quickstart) · [Platform](projects/openwitness/docs/platform.md) · [Python SDK](projects/openwitness/docs/sdk.md) · [Kubernetes](projects/openwitness/docs/kubernetes.md) · [Changelog](projects/openwitness/CHANGELOG.md)

## Why OpenWitness

A tool can return a successful response while changing permissions, writing the wrong value, or leaving an effect that nobody measured. OpenWitness gives CI and deployment systems a decision based on what a separate observer saw.

| Step | What OpenWitness does |
| --- | --- |
| Measure | Run a declared MCP scenario and check the target state against an effect contract |
| Sign | Bind the observed results to the scenario, configuration, contract and artifact |
| Decide | Verify the evidence under a consumer policy and return `allow`, `deny` or `review` |

## Quickstart

Run the demo on Linux or macOS with Rust 1.95 or later and Python 3.9 or later. The demo uses a local MCP fixture and synthetic data.

```bash
git clone https://github.com/shvma/openwitness.git
cd openwitness/projects/openwitness
cargo build --locked -p ow-platform -p ow-harness -p ow-fixture -p ow-stand
python3 scripts/demo.py --output "$(mktemp -d)/demo"
```

The baseline is allowed, an unexpected access-list change is denied, and missing observations require review. Try the [effect contract](projects/openwitness/examples/draft/effect-contract.json) and the [scenario suite](projects/openwitness/docs/qualification.md) to see how those decisions are produced.

## Integrations

- **CI and release gates** verify signed DSSE evidence through the CLI or HTTP API. The Python SDK calls the API. Policies can require evidence for multiple scenarios.
- **Kubernetes** can require signed OCI evidence for platform-pinned Pod images through a validating admission webhook in configured namespaces.
- **Docker** can qualify an isolated image, enforce stateful egress rules in the local pilot and stop a workload after a monitored violation.
- **Runtime investigations** correlate observed effects with imported OpenShell, OpenAPPA and OpenTelemetry records. The signed journal records the session initiator asserted by the trusted gateway and ties call approvals to exact tool arguments. An independently operated checkpoint receiver retains the accepted head and rejects stale or conflicting journals. [Supported log formats](projects/openwitness/docs/platform.md) · [Signed action journal](projects/openwitness/docs/provenance.md)

[OpenShell](https://github.com/ai-openshell/openshell) provides an isolated agent runtime. [OpenAPPA](https://github.com/archestra-ai/openappa) applies information-flow policy before tool calls. OpenWitness supplies measured evidence for admitting a particular MCP release.

## Project status

The source demo, Docker pilot and Kubernetes admission path have been exercised in local environments. An attestation covers the recorded scenario and its observation window. For deployment and trust assumptions, see the [testing guide](projects/openwitness/docs/testing.md) and [security review](projects/openwitness/docs/security-review.md).

[Build and release](projects/openwitness/docs/install.md) · [Report a vulnerability](SECURITY.md) · [Apache 2.0](LICENSE)
