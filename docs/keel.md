# OpenWitness Assess

OpenWitness Assess uses Keel for the threat catalog, assessment workflow, report editor and validation. OpenWitness supplies independently observed effects and signed admission evidence for a specific artifact and scenario. Use the assessment to decide what to measure. Use the consumer's OpenWitness trust policy to decide what to admit.

## Set up the assessment workspace

Run these commands from the OpenWitness source tree on Linux or macOS with Git, uv and Python 3.11 or newer.

```sh
python3 scripts/openwitness-assess.py setup --demo
python3 scripts/openwitness-assess.py check
python3 scripts/openwitness-assess.py ui
```

Open [the Keel editor](http://127.0.0.1:8420/) and select the OpenWitness assessment. Setup installs the [full upstream engine at commit 525d6d6](https://github.com/roselis-lab/keel/tree/525d6d6aee2aef106b393caea2a1f1c75f6e7488) with its lockfile in a private workspace. The `engine/` checkout includes the native assessment skills, UI, MCP server and CLI. `catalog/` and `reports/` hold the editable data. Use `--workspace /absolute/path` on each command for a named workspace. Start and stop the editor through the foreground `ui` command and Ctrl-C. The wrapper reserves native `up` and `down` to avoid stopping an unrelated Keel instance by port.

Omit `--demo` for a new assessment. The demo seeds a draft assessment of OpenWitness 0.4.0 and three catalog implementation records for that pilot. Keel treats a populated implementation list as deployed. Record separate implementation evidence for your own environment. The model documents observed boundaries, unresolved questions and controls that require deployment-specific verification. [Draft assessment](../integrations/keel/model/openwitness/2026-12-10.yaml)

For an offline install, use `setup --source /absolute/path/to/keel --offline` with the pinned Git object and dependencies already present in the uv cache. Setup requires a new workspace path. Keep reports and catalog edits under your own access controls. Any local process can reach the loopback editor and MCP HTTP transport while they run, so use HTTP on a trusted single-user workstation. Use MCP stdio for a client that starts its own Keel process.

## Assess and validate

1. Connect your assessment client using the generated `.openwitness/keel/mcp.json`. Its command starts the native Keel MCP server over stdio. Follow the `engine/.agents/skills/assess-genai-with-library` workflow to inventory assets and entry points, evaluate threat reachability and propose verifiable controls.
2. Select the scenarios and trusted observers needed to check those controls. Run qualification in OpenWitness and retain the evidence under the relying party's archive policy. [Define and qualify a scenario](qualification.md)
3. Use `python3 scripts/openwitness-assess.py check` to validate the catalog and saved reports. Keel reports gaps in catalog cards as warnings. Report validation checks schema, references and structure. Keel tracks unresolved items for human sign-off separately.

If you already set up a local preview workspace, update the launcher path in your MCP client configuration to `scripts/openwitness-assess.py`. Keep your existing workspace path so the client opens the same catalog and reports.

```sh
python3 scripts/openwitness-assess.py run -- schema --check
python3 scripts/openwitness-assess.py run -- site
```

The sample's source excerpts refer to OpenWitness 0.4.0. Clone that tag into a separate checkout to recheck the sample.

```sh
reference_repo="$(mktemp -d)/openwitness-0.4.0"
git clone --branch openwitness-v0.4.0 --single-branch https://github.com/shvma/openwitness.git "$reference_repo"
python3 scripts/openwitness-assess.py run -- recheck \
  "$PWD/.openwitness/keel/reports/openwitness/2026-12-10.yaml" --repo "$reference_repo"
```

The default `site` writes the catalog under the workspace's `public/` directory. Add `--reports /absolute/path/to/reports` for signed-off reports. Add `--include-drafts` only for a private preview. Native export and Jira or Confluence publication remain explicit operator actions. [Keel interfaces](https://github.com/roselis-lab/keel/blob/525d6d6aee2aef106b393caea2a1f1c75f6e7488/docs/interfaces.md)

## Link a verified OpenWitness run

Configure `OPENWITNESS_BIN` with the absolute path to the verified OpenWitness CLI and `OPENWITNESS_KEEL_ARCHIVE` with the absolute path to the operator-approved archive index. Keep this index and the signed artifacts outside the assessment writer's control. The index binds a reference to the assessment or a finding, and to the artifact, scenario, historical policy, attestation and evaluation time. [Archive format and prerequisites](../integrations/keel/extension/README.md)

```sh
python3 scripts/openwitness-assess.py run -- openwitness-evidence attach \
  --system-id openwitness --date 2026-12-10 --ref release-baseline
python3 scripts/openwitness-assess.py run -- openwitness-evidence show \
  --system-id openwitness --date 2026-12-10 --ref release-baseline
```

The example assumes the archive contains a `release-baseline` entry for this assessment. `attach` replays the historical decision with the verified CLI before writing. `show` replays it again against the approved archive and compares it with the recorded result. The report holds the reference and pins. The signed envelope, captured values and decision stay in the archive. A successful replay confirms the recorded result under the archived policy and time.

## Use the hardening coverage map

Keel's coverage catalog indexes all 14 substantive sections of Awesome Agent Hardening. Thirteen link to relevant catalog cards. Frameworks lists separate projects that can be chosen for a deployment. Deployment status belongs to the system-specific report. For example, the managed terminal policy has a concrete command and output boundary. Browser-origin controls and RAG source authorization need separate enforcement and evidence in the environment where those surfaces exist. [Native coverage map](../integrations/keel/catalog/awesome-agent-hardening.yaml) · [Awesome Agent Hardening](https://github.com/roselis-lab/awesome-agent-hardening/tree/d0372789fe1a5bc0f73c0c8adad9cce088f73b00)

## Reproduce the integration tests

The smoke test creates a disposable workspace and checks the real MCP server, local REST editor and static export. The replay test uses the signed scenarios from OpenWitness's local demo.

```sh
python3 tests/keel/smoke.py
python3 scripts/demo.py --bin-dir /absolute/path/to/openwitness/bin --output /tmp/ow-keel-demo
python3 tests/keel/replay.py --demo-output /tmp/ow-keel-demo \
  --openwitness /absolute/path/to/openwitness/bin/openwitness
```

Based on Keel by Aleksandr Goncharov, distributed under Apache-2.0. The installed checkout retains the upstream license and notice. [Keel](https://github.com/roselis-lab/keel)
