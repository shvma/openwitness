# Changelog

This file records changes that affect OpenWitness users and operators. Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- A contributor guide and issue forms for bug reports and feature requests.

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
