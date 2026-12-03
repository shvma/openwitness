#!/usr/bin/env python3
"""Build a deterministic, allowlisted source archive for a separate repository."""

import argparse
import gzip
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile
from io import BytesIO


PROJECT = "projects/openwitness"
ROOT_FILES = (
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/workflows/openwitness.yml",
    ".github/workflows/openwitness-release.yml",
)
MANIFEST = "scripts/public-source-files.txt"
README_MARKER = b"\n<!-- workspace-only -->\n"
PUBLIC_PATH = re.compile(r"[A-Za-z0-9_./-]+\Z")
ROOT_README = b"""# OpenWitness

Verify the external effects of MCP tools and use signed evidence to qualify an
exact release.

- [Project overview](projects/openwitness/README.md)
- [Command-line installation](projects/openwitness/docs/install.md)
- [Signed action journal](projects/openwitness/docs/provenance.md)
- [Python SDK](projects/openwitness/docs/sdk.md)
- [Kubernetes deployment](projects/openwitness/docs/kubernetes.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
"""


def path_entry(root, name):
    components = PurePosixPath(name).parts
    if (
        not PUBLIC_PATH.fullmatch(name)
        or not components
        or "/".join(components) != name
        or set(components) & {"/", ".."}
    ):
        raise ValueError(f"invalid source path {name!r}")
    path = root
    for component in components:
        path /= component
        if path.is_symlink():
            raise ValueError(f"symbolic link in source path {name}")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"source entry is not a regular file {name}")
    return path.read_bytes(), 0o755 if metadata.st_mode & 0o111 else 0o644


def entries(project_root):
    source, _ = path_entry(project_root, MANIFEST)
    manifest = source.decode("utf-8").splitlines()
    if not manifest or manifest != sorted(set(manifest)):
        raise ValueError("source manifest must be sorted and contain unique paths")
    if not {"LICENSE", "README.md", MANIFEST}.issubset(manifest):
        raise ValueError("source manifest must contain README, LICENSE and itself")
    if "BACKLOG.md" in manifest:
        raise ValueError("the internal backlog cannot be exported")
    output = {"README.md": (ROOT_README, 0o644)}
    for name in manifest:
        data, mode = path_entry(project_root, name)
        if name == "README.md":
            if data.count(README_MARKER) != 1:
                raise ValueError("README must mark the workspace-only section")
            data = data.split(README_MARKER, 1)[0]
            data = data.rstrip() + b"\n" + README_MARKER
            output["LICENSE"] = path_entry(project_root, "LICENSE")
        output[f"{PROJECT}/{name}"] = (data, mode)
    for name in ROOT_FILES:
        output[name] = path_entry(project_root.parent.parent, name)
    return output


def export(output):
    project_root = Path(__file__).resolve().parents[1]
    files = entries(project_root)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        temporary = Path(scratch) / "openwitness-source.tar.gz"
        with temporary.open("wb") as raw:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                    for name, (data, mode) in sorted(files.items()):
                        member = tarfile.TarInfo(name)
                        member.size = len(data)
                        member.mode = mode
                        archive.addfile(member, BytesIO(data))
        # Publish the local artifact only after a complete write. Never replace an existing path.
        os.link(temporary, output)
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        count = export(args.output)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"source export failed: {exc}\n")
    print(f"{count} files exported to {args.output}")


if __name__ == "__main__":
    main()
