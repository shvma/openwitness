#!/usr/bin/env python3
"""Install an attested OpenWitness CLI release or a digest-pinned local archive."""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


TAG_PREFIX = "openwitness-v"
VERSION_PATTERN = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
REPO_PATTERN = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
TARGETS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
}
BUNDLE_FILES = {
    "bin/openwitness": (0o755, 128 * 1024 * 1024),
    "bin/ow-harness": (0o755, 128 * 1024 * 1024),
    "LICENSE": (0o644, 128 * 1024),
    "THIRD_PARTY_NOTICES.txt": (0o644, 8 * 1024 * 1024),
}


def bundle_name(version, target):
    return f"{TAG_PREFIX}{version}-{target}.tar.gz"


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        for chunk in iter(lambda: reader.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_release(repository, tag, filename, directory):
    path = directory / filename
    subprocess.run([
        "gh", "release", "download", tag, "--repo", f"github.com/{repository}",
        "--pattern", filename, "--dir", str(directory),
    ], check=True, timeout=180)
    subprocess.run([
        "gh", "release", "verify-asset", tag, str(path), "--repo", f"github.com/{repository}",
    ], check=True, timeout=180)
    subprocess.run([
        "gh", "attestation", "verify", str(path), "--repo", repository,
        "--hostname", "github.com", "--signer-workflow",
        f"{repository}/.github/workflows/openwitness-release.yml",
        "--predicate-type", "https://slsa.dev/provenance/v1",
        "--source-ref", f"refs/tags/{tag}", "--deny-self-hosted-runners",
    ], check=True, timeout=180)
    return path


def stage_bundle(archive, staged, version):
    seen = set()
    (staged / "bin").mkdir()
    with tarfile.open(archive, "r|gz") as source:
        for member in source:
            if member.name not in BUNDLE_FILES or member.name in seen or not member.isreg():
                raise ValueError(f"unexpected archive member {member.name!r}")
            mode, limit = BUNDLE_FILES[member.name]
            if not 0 < member.size <= limit:
                raise ValueError(f"invalid archive member size for {member.name}")
            output = staged / member.name
            with source.extractfile(member) as reader, output.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
            output.chmod(mode)
            seen.add(member.name)
    if seen != BUNDLE_FILES.keys():
        raise ValueError("release archive is incomplete")
    result = subprocess.run(
        [str(staged / "bin/openwitness"), "--version"],
        check=True, capture_output=True, text=True, timeout=10,
    )
    if result.stdout.strip() != f"openwitness {version}":
        raise ValueError("archive binary version does not match the requested release")


def check_link(path, expected):
    if path.is_symlink():
        if os.readlink(path) == expected:
            return
    elif not path.exists():
        return
    raise ValueError(f"refusing to replace an unmanaged path: {path}")


def install_bundle(archive, prefix, version, target):
    base = prefix / "libexec/openwitness"
    commands = prefix / "bin"
    base.mkdir(parents=True, exist_ok=True)
    commands.mkdir(parents=True, exist_ok=True)

    digest = sha256(archive)
    bundle = f"{version}-{target}-{digest}"
    destination = base / bundle
    command_links = {
        commands / Path(name).name: f"../libexec/openwitness/current/{name}"
        for name in BUNDLE_FILES if name.startswith("bin/")
    }
    with (base / ".install.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        for path, expected in command_links.items():
            check_link(path, expected)
        current = base / "current"
        if not current.is_symlink() and current.exists():
            raise ValueError(f"refusing to replace an unmanaged path: {current}")
        with tempfile.TemporaryDirectory(prefix=".stage-", dir=base) as temporary:
            staged = Path(temporary) / "bundle"
            staged.mkdir()
            stage_bundle(archive, staged, version)
            if destination.exists() or destination.is_symlink():
                if destination.is_symlink() or not destination.is_dir():
                    raise ValueError(f"refusing to reuse an unmanaged path: {destination}")
                if (destination / "bin").is_symlink():
                    raise ValueError(f"refusing to reuse a redirected bundle: {destination}")
                for name, (mode, _) in BUNDLE_FILES.items():
                    installed = destination / name
                    if (
                        installed.is_symlink() or not installed.is_file()
                        or stat.S_IMODE(installed.stat().st_mode) != mode
                        or sha256(installed) != sha256(staged / name)
                    ):
                        raise ValueError(f"installed bundle does not match verified artifact: {installed}")
            else:
                staged.rename(destination)

            for path, expected in command_links.items():
                if not path.is_symlink():
                    path.symlink_to(expected)
            next_link = Path(temporary) / "current"
            next_link.symlink_to(bundle)
            next_link.replace(current)

    print(f"Installed OpenWitness {version} in {commands}", file=sys.stderr)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="exact version, for example 0.0.1")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--repository", help="trusted public GitHub repository in owner/name form")
    source.add_argument("--archive", type=Path, help="local release tar.gz")
    parser.add_argument("--sha256", help="independently trusted digest for --archive")
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local")
    args = parser.parse_args()
    if not re.fullmatch(VERSION_PATTERN, args.version):
        parser.error("--version must be MAJOR.MINOR.PATCH")
    if args.repository and (
        not re.fullmatch(REPO_PATTERN, args.repository)
        or args.repository.endswith(("/.", "/.."))
    ):
        parser.error("--repository must be a GitHub owner/name")
    if args.archive and (not args.sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256)):
        parser.error("--archive requires --sha256 with exactly 64 hexadecimal characters")
    if args.repository and args.sha256:
        parser.error("--sha256 is available only with --archive")
    return args


def main():
    args = parse_args()
    target = TARGETS.get((platform.system(), platform.machine()))
    if target is None:
        raise ValueError("supported platforms are macOS and glibc Linux on x86_64 or arm64")
    filename = bundle_name(args.version, target)
    prefix = args.prefix.expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="openwitness-download-") as temporary:
        directory = Path(temporary)
        if args.archive:
            # Verify and unpack the same private copy, regardless of changes at the source path.
            archive = directory / filename
            shutil.copyfile(args.archive, archive)
            if sha256(archive) != args.sha256.lower():
                raise ValueError("archive SHA-256 does not match the trusted digest")
        else:
            archive = fetch_release(
                args.repository, TAG_PREFIX + args.version, filename, directory,
            )
        install_bundle(archive, prefix, args.version, target)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"OpenWitness installation failed: {error}")
