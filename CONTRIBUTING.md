# Contributing to OpenWitness

Use [GitHub Issues](https://github.com/shvma/openwitness/issues/new/choose) for bugs and feature requests. Send suspected vulnerabilities through the [private reporting process](SECURITY.md).

## Run the local checks

Use Rust 1.95 or later and Python 3.9 or later. From the repository root:

```sh
cd projects/openwitness
cargo fmt --all -- --check
cargo clippy --locked --workspace --exclude ow-sensor --all-targets -- -D warnings
cargo test --locked --workspace --exclude ow-sensor
cargo build --locked -p ow-harness -p ow-platform -p ow-fixture -p ow-stand
python3 -B scripts/demo.py --output "$(mktemp -d)/demo"
```

The demo uses a local MCP fixture. Docker, Kubernetes and Linux eBPF checks have separate setup instructions in the [testing guide](projects/openwitness/docs/testing.md).

## Open a pull request

Fork the repository and create a branch for your change. In the pull request, explain the behavior you want to change and list the checks you ran. Include the OpenWitness version or commit and relevant environment details for a bug fix. Use synthetic data for examples and remove secrets and customer records from shared output.
