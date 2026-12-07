#!/usr/bin/env python3
"""Package the native OpenWitness CLI and dependency notices for a release."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import tempfile
from typing import NamedTuple, Optional

from install import BUNDLE_FILES, TAG_PREFIX, TARGETS, VERSION_PATTERN, bundle_name, sha256


ROOT = Path(__file__).resolve().parents[1]
RELEASE_PACKAGES = {"ow-platform", "ow-harness"}
RELEASE_COMMANDS = ("openwitness", "ow-harness")
BINARY_MACHINES = {
    "aarch64-apple-darwin": 0x0100000C,
    "x86_64-apple-darwin": 0x01000007,
    "aarch64-unknown-linux-gnu": 183,
    "x86_64-unknown-linux-gnu": 62,
}
SUPPORTED_LICENSES = {
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0",
    "Apache-2.0 OR BSL-1.0",
    "Apache-2.0 OR BSL-1.0 OR MIT",
    "Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    "Apache-2.0/MIT",
    "BSD-2-Clause OR Apache-2.0 OR MIT",
    "BSD-3-Clause",
    "MIT",
    "MIT AND BSD-3-Clause",
    "MIT OR Apache-2.0",
    "MIT-0",
    "MIT/Apache-2.0",
    "Unlicense OR MIT",
    "Zlib",
    "Zlib OR Apache-2.0 OR MIT",
}
SUPPLEMENTAL_LICENSE_DIR = Path(__file__).resolve().with_name("licenses")


class SupplementalLicense(NamedTuple):
    repository: str
    commit: str
    filename: str
    sha256: str
    expression: str = "MIT"
    crate_directory: str = "crates/{name}"
    upstream_file: str = "LICENSE"
    selected_license: Optional[str] = None


JSONSCHEMA_LICENSE = SupplementalLicense(
    "https://github.com/Stranger6667/jsonschema",
    "55ac1664384793c5d3b20745d3f9c169dfe2c06f",
    "jsonschema.LICENSE",
    "117829c3ca21efb132d81a44b55363d395ab8eea18526873bc828da4c0e5f038",
)
SIMD_LICENSE = SupplementalLicense(
    "https://github.com/Nugine/simd",
    "d74c030d9dc4f3cae02146d1f497ff62726ef09a",
    "nugine-simd.LICENSE",
    "71674605ec4c087fe9eb534e3e4f9e26eb2e4aabcd76a29fd156c6a844d44b3d",
)
OBJC2_LICENSE = SupplementalLicense(
    "https://github.com/madsmtm/objc2",
    "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b",
    "objc2.LICENSE.md",
    "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54",
    expression="Zlib OR Apache-2.0 OR MIT",
    crate_directory="framework-crates/{name}",
    upstream_file="LICENSE.md",
    selected_license="Apache-2.0",
)
SUPPLEMENTAL_LICENSES = {
    ("jsonschema-regex", "0.58.6"): JSONSCHEMA_LICENSE,
    ("jsonschema-value", "0.58.6"): JSONSCHEMA_LICENSE,
    ("uuid-simd", "0.8.0"): SIMD_LICENSE,
    ("vsimd", "0.8.0"): SIMD_LICENSE,
    ("objc2-core-foundation", "0.3.2"): OBJC2_LICENSE,
    ("objc2-system-configuration", "0.3.2"): OBJC2_LICENSE,
}


def cargo_metadata(*arguments):
    result = subprocess.run([
        os.environ.get("CARGO", "cargo"), "metadata", "--format-version", "1",
        "--locked", *arguments,
    ], cwd=ROOT, check=True, capture_output=True)
    return json.loads(result.stdout)


def workspace_version():
    packages = cargo_metadata("--no-deps")["packages"]
    version, = {package["version"] for package in packages}
    if not re.fullmatch(VERSION_PATTERN, version) or any(
        package["license"] != "Apache-2.0" for package in packages
    ):
        raise ValueError("expected a stable workspace version and the declared Apache-2.0 license")
    if not (ROOT / "LICENSE").is_file():
        raise ValueError("the project license text is required for release packages")
    return version


def dependency_packages(target, release_packages):
    metadata = cargo_metadata("--filter-platform", target)
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending = [
        package for package in metadata["workspace_members"]
        if packages[package]["name"] in release_packages
    ]
    visited = set()
    while pending:
        package = pending.pop()
        if package in visited:
            continue
        visited.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] != "dev" for kind in dependency["dep_kinds"]):
                pending.append(dependency["pkg"])
    return sorted(
        (packages[package] for package in visited if packages[package]["source"]),
        key=lambda package: (package["name"], package["version"]),
    )


def supplemental_license(package, directory):
    name, version = package["name"], package["version"]
    source = SUPPLEMENTAL_LICENSES.get((name, version))
    if source is None or package["license"] != source.expression:
        raise ValueError(f"no bundled license text for {name} {version}")
    metadata = json.loads((directory / ".cargo_vcs_info.json").read_text(encoding="utf-8"))
    if (
        package["repository"] != source.repository
        or metadata.get("git") != {"sha1": source.commit}
        or metadata.get("path_in_vcs") != source.crate_directory.format(name=name)
    ):
        raise ValueError(f"supplemental license source differs for {name} {version}")
    contents = (SUPPLEMENTAL_LICENSE_DIR / source.filename).read_bytes()
    if hashlib.sha256(contents).hexdigest() != source.sha256:
        raise ValueError(f"supplemental license checksum differs for {name} {version}")
    notice = [
        f"--- {source.filename} ---",
        f"Upstream license {source.repository}/blob/{source.commit}/{source.upstream_file}",
        f"SHA-256 {source.sha256}",
    ]
    if source.selected_license:
        notice.append(f"Distributed under {source.selected_license}. See the included LICENSE.")
    return (*notice, contents.decode("utf-8").rstrip())


def notices(target, release_packages=RELEASE_PACKAGES):
    lines = [
        "OpenWitness Rust dependency notices",
        f"Target: {target}",
        "",
        f"Includes build dependencies for {', '.join(sorted(release_packages))}.",
    ]
    for package in dependency_packages(target, release_packages):
        name, version, license_id = package["name"], package["version"], package["license"]
        if license_id not in SUPPORTED_LICENSES:
            raise ValueError(f"review the license of {name} {version}: {license_id}")
        directory = Path(package["manifest_path"]).parent.resolve()
        paths = {
            path for path in directory.iterdir() if path.is_file() and path.name.lower().startswith(
                ("license", "copying", "notice", "unlicense", "copyright")
            )
        }
        if package["license_file"]:
            paths.add(directory / package["license_file"])
        lines.extend(("", "=" * 72, f"{name} {version} ({license_id})"))
        if not paths:
            lines.extend(supplemental_license(package, directory))
            continue
        for path in sorted(paths):
            if not path.resolve().is_relative_to(directory):
                raise ValueError(f"dependency license escapes package directory: {name}/{path.name}")
            lines.extend(("", f"--- {path.name} ---", path.read_text(encoding="utf-8").rstrip()))
    return ("\n".join(lines) + "\n").encode()


def verify_binary_platform(content, target, name):
    if target.endswith("-apple-darwin"):
        valid_format = content.startswith(b"\xcf\xfa\xed\xfe") and content[12:16] == b"\x02\0\0\0"
        machine = int.from_bytes(content[4:8], "little")
    else:
        valid_format = (
            content.startswith(b"\x7fELF\x02\x01\x01")
            and content[16:18] in (b"\x02\0", b"\x03\0")
        )
        machine = int.from_bytes(content[18:20], "little")
    if not valid_format or machine != BINARY_MACHINES[target]:
        raise ValueError(f"{name} is not a native executable for {target}")


def pack(target, binary_dir, output_dir):
    native = TARGETS.get((platform.system(), platform.machine()))
    if target != native:
        raise ValueError("release packaging must run on the requested target")
    version = workspace_version()
    data = {}
    for command in RELEASE_COMMANDS:
        name = f"bin/{command}"
        _, limit = BUNDLE_FILES[name]
        with (binary_dir / command).open("rb") as binary:
            content = binary.read(limit + 1)
        if not 0 < len(content) <= limit:
            raise ValueError(f"invalid release file size for {name}")
        verify_binary_platform(content, target, name)
        data[name] = content
    data["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    data["THIRD_PARTY_NOTICES.txt"] = notices(target)
    for name, (_, limit) in BUNDLE_FILES.items():
        if not 0 < len(data[name]) <= limit:
            raise ValueError(f"invalid release file size for {name}")

    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / bundle_name(version, target)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        staged = Path(temporary)
        for command in RELEASE_COMMANDS:
            executable = staged / command
            executable.write_bytes(data[f"bin/{command}"])
            executable.chmod(0o700)
            reported = subprocess.run(
                [str(executable.resolve()), "--version"],
                check=True, capture_output=True, text=True, timeout=10,
            ).stdout.strip()
            if reported != f"{command} {version}":
                raise ValueError(f"binary reports {reported!r}, expected {command} {version}")
        candidate = staged / archive.name
        write_bundle(candidate, data)
        os.link(candidate, archive)
    print(archive)


def write_bundle(path, data):
    with path.open("xb") as sink, gzip.GzipFile(
        filename="", mode="wb", fileobj=sink, mtime=0,
    ) as compressed, tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
        for name, (mode, _) in BUNDLE_FILES.items():
            content = data[name]
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = mode
            tar.addfile(info, io.BytesIO(content))


def checksum_manifest(directory):
    paths = sorted(path for path in directory.iterdir() if path.is_file())
    if any(not re.fullmatch(r"[A-Za-z0-9._-]+", path.name) for path in paths) or not paths:
        raise ValueError("invalid or empty release directory")
    manifest = directory / "SHA256SUMS"
    with manifest.open("x") as writer:
        for path in paths:
            writer.write(f"{sha256(path)}  {path.name}\n")


def release_notes(changelog, version):
    heading = re.compile(rf"\[{re.escape(version)}\](?: - \d{{4}}-\d{{2}}-\d{{2}})?")
    matches = []
    for section in re.split(r"^## ", changelog, flags=re.MULTILINE)[1:]:
        title, _, body = section.partition("\n")
        if heading.fullmatch(title):
            matches.append(body.strip())
    if len(matches) != 1 or not matches[0]:
        raise ValueError(f"expected one nonempty changelog entry for {version}")
    return matches[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest="command", required=True)
    version = operations.add_parser("version")
    version.add_argument("--tag")
    notes = operations.add_parser("notes")
    notes.add_argument("--tag")
    package = operations.add_parser("pack")
    package.add_argument("--target", required=True, choices=sorted(TARGETS.values()))
    package.add_argument("--bin-dir", required=True, type=Path)
    package.add_argument("--output-dir", required=True, type=Path)
    licenses = operations.add_parser("notices")
    licenses.add_argument("--target", required=True, choices=sorted(TARGETS.values()))
    licenses.add_argument("--package", choices=sorted(RELEASE_PACKAGES), action="append")
    licenses.add_argument("--output", required=True, type=Path)
    sums = operations.add_parser("checksums")
    sums.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command in {"version", "notes"}:
        expected = workspace_version()
        if args.tag is not None and args.tag != TAG_PREFIX + expected:
            parser.error(f"tag must match the Cargo workspace version: {TAG_PREFIX}{expected}")
        if args.command == "notes":
            print(release_notes((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), expected))
        else:
            print(expected)
    elif args.command == "pack":
        pack(args.target, args.bin_dir, args.output_dir)
    elif args.command == "notices":
        args.output.write_bytes(notices(args.target, args.package or RELEASE_PACKAGES))
    else:
        checksum_manifest(args.directory)


if __name__ == "__main__":
    main()
