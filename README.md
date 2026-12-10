# ![OpenWitness](assets/openwitness-banner.jpg)

**Verify what MCP tools change. Use signed evidence to decide what can run.**

A tool can return success while changing the wrong permission. It can also commit a write just before its response is lost. OpenWitness runs declared scenarios, reads the affected system through a separate observer, and signs evidence tied to the measured build. CI and deployment gates use that evidence to decide whether to admit the build. A guarded executor can also require signed approval for an exact MCP call and record what the observer saw.

[Install](#install) · [Quickstart](#quickstart) · [Capabilities](#capabilities) · [Pilot status](#pilot-status) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Install

The [0.4.0 release](https://github.com/shvma/openwitness/releases/tag/openwitness-v0.4.0) provides the `openwitness` and `ow-harness` CLI bundle for Linux and macOS, a Python SDK wheel, a Helm chart, and a Gate image reference pinned by OCI digest. The [release installation guide](https://github.com/shvma/openwitness/blob/openwitness-v0.4.0/docs/install.md) covers verification and installation. Build the `ow-stand` and `ow-fixture` test services from source for the local pilots.

## Quickstart

Run a local MCP fixture on Linux or macOS with Rust 1.95 or later and Python 3.9 or later. The commands use the Cargo workspace at the root of the tagged release.

```bash
git clone --branch openwitness-v0.4.0 https://github.com/shvma/openwitness.git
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

Open `consumer/baseline.decision.json` under `$demo_dir` for the first decision. Start with the [example effect contract](examples/draft/effect-contract.json) and the [qualification guide](docs/qualification.md) to define what your own tool may change.

## How verification works

1. **Measure.** Run the declared calls and read the selected resource state through a separate observer.
2. **Sign.** Bind the recorded observations to the artifact, scenario, configuration and contract.
3. **Decide.** Recheck the evidence under the consumer's trust policy and return `allow`, `deny` or `review`.

Each attestation covers one recorded scenario and observation window. The [technical overview](docs/overview.md) and [security review](docs/security-review.md#проверяемые-гарантии) describe how the verifier treats observer identity, coverage, and runtime evidence.

## Capabilities

| What you can do | Start here |
| --- | --- |
| Gate a tool release in CI, or evaluate a new policy against archived signed scenario results without rerunning the tool. | [Admission API](docs/platform.md#допуск-через-http) · [Python SDK](docs/sdk.md) · [Offline suite replay](docs/qualification.md#пересчитать-историческое-решение-набора) |
| Observe changes to a GitHub issue with a scoped read credential, or collect network and process events in the Linux eBPF test profile. | [GitHub issue observer](adapters/github-issue/README.md) · [Linux eBPF tests](docs/testing.md#повторить-проверку-ebpf) |
| Limit fields in managed MCP tool responses, redact or withhold supported sensitive values, and send policy decisions to a local SIEM collector. | [Response policy](docs/dispatch.md#ограничить-данные-в-ответах-mcp) · [Native stdio](docs/dispatch.md#защита-нативного-mcp-stdio) · [SIEM export](docs/dispatch.md#передать-решения-политики-в-siem) |
| Require a single-use permit for a specific call and exact arguments. Use a checkpointed action journal to link a recorded initiator, the approval, and observed effects. | [Guarded calls](docs/dispatch.md) · [Signed action journal](docs/provenance.md) |
| Attribute a write among concurrent changes, detect temporary ACL changes from PostgreSQL history, and recover the original receipt on retry after a lost response and synchronous failover in the local pilot. | [Write attribution](docs/dispatch.md#атрибуция-записи-в-локальном-стенде) · [PostgreSQL history](docs/history.md) · [Failover test](docs/failover.md) |
| Admit a Pod by its platform image digest. In the separate Docker pilot, enforce stateful egress to trusted services, stop a watched container on detected rule changes or trusted-service restarts, and reconcile cleanup after a crash. | [Kubernetes webhook and Helm](docs/kubernetes.md) · [Docker OCI pilot](docs/oci-pilot.md) · [Watch](docs/oci-watch.md) · [Recovery](docs/oci-recovery.md) |
| Correlate runtime records with a call and its measured effects, then export a minimized, signed investigation bundle. | [Runtime records](docs/platform.md#отчёт-о-действии-в-рантайме) · [Investigation bundle](docs/provenance.md#export-a-minimized-investigation-bundle) |
| Model agent threats in Keel, validate an assessment and attach a replay-verified reference to signed OpenWitness evidence. | [OpenWitness Assess](docs/keel.md) · [Hardening coverage map](integrations/keel/catalog/awesome-agent-hardening.yaml) |

OpenShell isolates agent workloads and OpenAPPA checks information flow before tool calls. OpenWitness verifies effects for a measured build and can correlate them with supported OpenShell logs and OpenAPPA decision records. [OpenShell](https://docs.nvidia.com/openshell/) · [OpenAPPA](https://github.com/archestra-ai/OpenAPPA)

### New in 0.4.0

- Apply one SHA-256-pinned response policy to managed stdio calls and the local Streamable HTTP adapter. The policy projects approved fields and can redact or withhold common credential, email, phone and payment card patterns. [Configure a response policy](docs/dispatch.md#ограничить-данные-в-ответах-mcp)
- Send versioned policy events to a local HTTP collector without tool arguments or raw results. With export enabled, collector acknowledgement is required before returning the processed result. [Connect a SIEM collector](docs/dispatch.md#передать-решения-политики-в-siem)

## Pilot status

The local demos exercise signed admission, guarded execution, independent PostgreSQL observation, and receipt recovery after a controlled database failover. Kubernetes acceptance includes ingress and egress probes on a real Calico CNI in a test cluster. Qualify the identity provider, secure transport, source of observed effects, CNI, and workload limits in your own environment before relying on the gate. [Calico acceptance](docs/delivery.md#проверка-networkpolicy-с-calico) · [Testing guide](docs/testing.md) · [CI runs](https://github.com/shvma/openwitness/actions/workflows/openwitness.yml)

## Contributing

Open an [issue](https://github.com/shvma/openwitness/issues/new/choose) for a bug or feature request, or follow the [contribution guide](CONTRIBUTING.md) to submit a pull request. Report suspected vulnerabilities through the [private security process](SECURITY.md).

[Apache 2.0](LICENSE)
