#!/usr/bin/env python3
"""Check locked public Rust dependencies against the official OSV API."""

import argparse
import json
from pathlib import Path
import tomllib
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
OSV_QUERY = "https://api.osv.dev/v1/querybatch"


def scan(lockfile):
    with lockfile.open("rb") as file:
        packages = tomllib.load(file)["package"]
    dependencies = sorted({(p["name"], p["version"]) for p in packages if p.get("source") == CRATES_IO})
    if not dependencies or any(p.get("source") not in (None, CRATES_IO) for p in packages):
        raise ValueError("unsupported or empty dependency inventory")
    queries = [{"package": {"name": name, "ecosystem": "crates.io"}, "version": version}
               for name, version in dependencies]
    request = Request(OSV_QUERY, data=json.dumps({"queries": queries}).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        results = json.loads(response.read(4 * 1024 * 1024))["results"]
    if len(results) != len(queries) or any(entry.get("next_page_token") for entry in results):
        raise ValueError("incomplete OSV batch response")
    findings = [{"package": name, "version": version, "advisories": sorted(item["id"] for item in entry["vulns"])}
                for (name, version), entry in zip(dependencies, results) if entry.get("vulns")]
    return {"locked_crates_io_versions": len(dependencies), "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lockfile", type=Path, default=ROOT / "Cargo.lock")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = scan(args.lockfile)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as file:
            file.write(rendered)
    print(rendered, end="")
    return int(bool(report["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
