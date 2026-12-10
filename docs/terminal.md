# Protect output from an explicitly launched command

`openwitness terminal` captures the standard output and standard error of one command, then applies the local sensitive data detectors before printing either stream. Use it around an individual noninteractive command on a workstation or in a managed agent's job.

Save a policy such as `terminal-policy.json`.

```json
{
  "schema": "openwitness.terminal-policy/v1",
  "sensitive_data": {
    "mode": "redact",
    "detectors": ["secrets", "email", "phone", "payment_card"]
  },
  "command": ["/usr/bin/printf", "%s\\n", "Contact: person@example.test"],
  "environment": [],
  "timeout_ms": 10000,
  "max_output_bytes": 65536
}
```

Give the launcher the approved SHA-256 of those exact bytes. In this example the operator approves a policy they just created and supplies its digest from the same directory.

```bash
digest="$(shasum -a 256 terminal-policy.json | cut -d ' ' -f 1)"
openwitness terminal --policy terminal-policy.json --policy-sha256 "$digest" -- \
  /usr/bin/printf '%s\n' 'Contact: person@example.test'
```

The program path must be absolute. The launcher checks the executable path and every argument against `command` before starting the process. Arguments after `--` go directly to the executable. Keep secrets out of the policy and command line. The launcher closes standard input and clears the inherited environment. The optional `environment` array names the variables to forward and defaults to an empty list. A missing selected variable stops the launch. Supply the values from the operator-controlled environment. The policy digest binds the names, while the operator controls their values, the executable bytes and the working directory.

`redact` replaces each entire matching stream with `[REDACTED]`. It leaves a clean stream unchanged. `block` holds both streams if either matches. The same [detector patterns](dispatch.md#фильтрация-чувствительных-значений) apply to the captured text. The launcher checks complete streams independently. Matches that require combining stdout with stderr or decoding transformed content are outside the profile.

The timeout covers reading both pipes and waiting for the child to exit. The byte limit applies to the combined captured stdout and stderr. Accepted settings are 1–120,000 ms and 1–65,536 bytes. The launcher holds both streams on timeout, output overflow, invalid UTF-8, or terminal control characters other than tabs and line endings. On Unix it attempts to stop the private process group on capture failure or interruption. Clean and redacted executions preserve the child's exit code. Because the streams are buffered, order across stdout and stderr may change.

For a server agent, make `openwitness terminal` the job entry point. Copy the CLI and policy into the approved image, then put the policy digest and exact command vector in the job arguments. Pin the platform image digest and the final Pod spec when using Kubernetes admission to protect the entry point against drift. For Docker use the approved image and operator-owned launch configuration. [Kubernetes admission](kubernetes.md#проверять-oci-образы-до-создания-pod) · [Docker launch controller](oci-pilot.md)

The child runs with the operator's privileges in the working directory. File writes, network requests and other side effects may occur before output is withheld. The launcher mediates standard output and standard error for this invocation. Interactive terminal mode, commands launched outside the entry point, other descriptors and operating-system access policies are outside its scope.
