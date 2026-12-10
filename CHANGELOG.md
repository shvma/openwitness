# Changelog

This file records changes that affect OpenWitness users and operators. Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.0] - 2026-12-10

OpenWitness Assess brings Keel threat modeling and signed OpenWitness evidence into one local assessment workflow.

### Added

- Install the pinned Keel engine with its native MCP server, threat catalog, report editor, validation, and export.
- Attach an approved OpenWitness evidence reference to an assessment or finding. Replay the signed historical admission decision against the archived policy and evaluation time.
- Start from a draft assessment of OpenWitness 0.4.0 and a catalog cross-reference covering 14 Awesome Agent Hardening topics.
- Download the attested source archive with the OpenWitness Assess launcher and integration files.
- Filter captured output from an exactly approved command on a workstation or server agent. Verify and stage an operator-approved skill tree by manifest digest.
- Test access to a single local model with a Keycloak OIDC gateway. Document authenticated SIEM forwarding with verified TLS, bounded queues and ingest delay monitoring.

## [0.4.0] - 2026-12-09

Apply a shared response policy to managed MCP calls and send policy decisions to a local SIEM collector.

### Added

- Select the scalar fields that a tool may return through native stdio or the local Streamable HTTP adapter. Pin the policy by SHA-256. The HTTP adapter applies it to JSON and SSE responses.
- Redact or withhold responses containing supported credential, email, phone and payment card patterns in the selected fields.
- Export versioned events with the policy digest, decision, reason, transport and redaction count to a local HTTP collector. Events exclude tool names, arguments, raw results and detected values.

### Upgrade notes

- The policy and SIEM exporter are opt-in. Issue fresh permits when the measured server or adapter changes, or when enabling or changing the policy or exporter settings.
- With SIEM export enabled, collector acknowledgement is required before returning the processed result. A withheld or lost response after a write can leave the outcome unknown. Check independent evidence before deciding whether to retry.
- The collector forwards events to its configured SIEM destination. OpenWitness checks acknowledgement from the local collector.

## [0.3.0] - 2026-12-07

This pilot release extends Kubernetes admission to Pod specs and suites of signed scenarios, adds a local Rust MCP connector, and makes the Gate easier to observe under load. The source workspace now lives at the repository root.

### Fixed

- Reclaim expired attribution tickets and free active capacity after completion. Apply one deadline to the full exchange with the attribution stand.
- Reserve separate Gate request and byte budgets for direct admission and Kubernetes reviews.
- Include third-party license files in the Gate image build context.
- Keep metrics disabled when Helm reuses values from a chart without a metrics section.

### Dependencies

- Replace the yanked `pin-project-lite` 0.2.17 with 0.2.19.

### Added

- Optional Prometheus metrics for Gate decisions, overload, latency and readiness. Required CI exercises both admission routes under bounded load.
- Run-scoped `pre_start` observations for `unchanged` checks, collected before an MCP process or trusted OCI measurement container starts. Missing phase evidence makes the check uncheckable and prevents admission.
- Offline dispatch planning from an approved tool catalog. Guarded execution verifies the live catalog against each signed permit.
- Optional GitHub repository and owner ID pins for issue observations.
- Optional Kubernetes Pod spec pins and admission across several signed scenarios for one platform image.
- Independent verification of original incident journals and optional re-evaluation of their observed effects.
- Optional rechecks of admission policy for watched OCI invocations.
- Local Rust MCP Streamable HTTP connector with guarded writes and independent PostgreSQL observation.
- Gate ingress and egress acceptance checks for a Kubernetes cluster running Calico.

### Improved

- Shared source limits for Gate catalogs, nested policies, and Kubernetes evidence.
- The standalone repository and public source archive now place the Cargo workspace at the root.

### Upgrade notes

- Switch to the repository root when building this tag.
- Install the 0.3.0 verifier before publishing contracts that require `pre_start` evidence. Follow the [catalog rollout and rollback guide](https://github.com/shvma/openwitness/blob/openwitness-v0.3.0/docs/delivery.md#выкатить-новый-формат-свидетельств).
- The Streamable HTTP connector and Calico checks cover local test deployments. Qualify external identity, transport and the observation source in your own environment.

## [0.2.1] - 2026-12-07

### Security

- Updated `serde_json` to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- Made Rust dependency advisory checks part of pull request and branch qualification, with a daily scheduled check.

## [0.2.0] - 2026-12-03

This pilot adds write attribution and history-based admission for guarded MCP calls. It also checks that a fresh dispatch can recover the original receipt after losing the MCP response and promoting a synchronous PostgreSQL standby.

### Added

- A contributor guide and issue forms for bug reports and feature requests.
- Offline replay of signed scenario suites, with per-scenario decisions under a candidate policy and an optional CI gate for changes.
- Write attribution for guarded MCP calls. The Rust fixture ties the committed revision to the exact dispatch intent and can reconcile a lost reply.
- A PostgreSQL history pilot that uses signed observation windows to detect temporary ACL changes and report gaps in coverage.
- Idempotency across guarded runs and stand replicas. PostgreSQL returns the committed receipt for a matching business key and rejects conflicts.
- A separate loopback HTTP recipient and a physical PostgreSQL failover test. After the old primary is stopped and a synchronous standby is promoted, a retry with a new run ID returns the original receipt without another revision.

### Pilot scope

The CLI bundle contains `openwitness` and `ow-harness`. Build `ow-stand` and `ow-fixture` from the 0.2.0 source checkout for the local demos.

The failover fixture covers `set_label`, one active writer, and a standby that already applied the original write and its key. An authenticated external MCP gateway, remote recipient transport and automated failover remain separate integration work.

## [0.1.0] - 2026-12-03

This pilot release gives deployers a way to decide whether to admit an MCP tool build using signed evidence of its observed effects.

### Added

- Guarded MCP calls with signed, single-use permits bound to the exact tool, arguments and scenario. A call without a recorded reply remains `unknown` and is never retried automatically by the guard.
- A signed action journal with independently pinned checkpoints, a checkpoint receiver and Python SDK support.
- Offline policy replay for single-scenario evidence and a minimized, signed incident bundle for sharing investigation results.
- An explicit MCP 2026-07-28 profile for stdio and local Streamable HTTP. Earlier stdio negotiation remains available.

### Improved

- OCI qualification ties admission to the executed platform manifest. The Docker pilot audits stateful egress rules, stops workloads on relevant runtime changes and journals cleanup for recovery.
- Kubernetes admission checks digest-pinned images against the active policy and exposes specific denial reasons. CLI archives, the SDK wheel, the Helm chart and OCI image metadata use the same release version.
- File reads in the MCP harness validate the opened descriptor. The Python SDK accepts the same checkpoint Base64 encodings as the Rust receiver.

### Pilot scope

The local qualification suite covers Rust on macOS and Linux, eBPF, Docker, the Python SDK and a TLS admission webhook in kind. The Streamable HTTP adapter supports a numeric loopback endpoint. External gateway identity, multi-host recovery and a public artifact installation require separate qualification.
