import hashlib
import io
import json
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts/install.py"
sys.path.insert(0, str(ROOT / "scripts"))
from install import fetch_release
from release import notices, pack, release_notes, verify_binary_platform
BUNDLE = {
    "bin/openwitness": b"#!/bin/sh\nprintf '%s\\n' 'openwitness 0.0.1'\n",
    "bin/ow-harness": b"#!/bin/sh\nprintf '%s\\n' 'harness help'\n",
    "LICENSE": b"example license\n",
    "THIRD_PARTY_NOTICES.txt": b"example notice\n",
}


class ChangelogTests(unittest.TestCase):
    def test_selects_the_exact_release_without_neighboring_entries(self):
        changelog = ("# Changelog\n\n## [Unreleased]\nFuture\n"
                     "## [0.1.0] - 2026-12-03\n### Added\n\n- Signed evidence.\n"
                     "## [0.0.1]\nPrevious\n")
        self.assertEqual(release_notes(changelog, "0.1.0"), "### Added\n\n- Signed evidence.")
        for invalid in ("## [0.1.1]\nOther", "## [0.1.0]\n", changelog + "## [0.1.0]\nDuplicate"):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "nonempty changelog entry"):
                    release_notes(invalid, "0.1.0")


@unittest.skipUnless(
    (platform.system(), platform.machine()) in {
        ("Darwin", "arm64"), ("Darwin", "x86_64"),
        ("Linux", "aarch64"), ("Linux", "x86_64"),
    },
    "requires a supported release target",
)
class InstallerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.prefix = self.root / "local install"
        self.archive = self.root / "archive.tar.gz"

    def write_archive(self, entries, symbolic=False):
        with tarfile.open(self.archive, "w:gz") as archive:
            for name, source in entries.items():
                info = tarfile.TarInfo(name)
                if symbolic and name == "bin/openwitness":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/bin/sh"
                    archive.addfile(info)
                else:
                    info.size = len(source)
                    archive.addfile(info, io.BytesIO(source))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def install(self, digest):
        return subprocess.run([
            sys.executable, "-B", str(INSTALLER), "--version", "0.0.1",
            "--archive", str(self.archive), "--sha256", digest, "--prefix", str(self.prefix),
        ], text=True, capture_output=True, timeout=15)

    def test_install_idempotent_and_both_commands_work(self):
        digest = self.write_archive(BUNDLE)
        for _ in range(2):
            result = self.install(digest)
            self.assertEqual(result.returncode, 0, result.stderr)
        for name, expected in [("openwitness", "openwitness 0.0.1"), ("ow-harness", "harness help")]:
            command = self.prefix / "bin" / name
            self.assertTrue(command.is_symlink())
            result = subprocess.check_output([str(command), "--help"], text=True, timeout=5)
            self.assertEqual(result.strip(), expected)
        self.assertEqual(
            (self.prefix / "libexec/openwitness/current/LICENSE").read_bytes(),
            BUNDLE["LICENSE"],
        )

    def test_wrong_checksum_never_installs(self):
        self.write_archive(BUNDLE)
        result = self.install("0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the trusted digest", result.stderr)
        self.assertFalse(self.prefix.exists())

    def test_unsupported_member_and_symbolic_member_are_rejected(self):
        for entries, symbolic in [(BUNDLE | {"../outside": b"unexpected"}, False), (BUNDLE, True)]:
            with self.subTest(symbolic=symbolic):
                result = self.install(self.write_archive(entries, symbolic=symbolic))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected archive member", result.stderr)
                self.assertFalse((self.root / "outside").exists())
                self.assertFalse((self.prefix / "bin/openwitness").exists())

    def test_failed_update_keeps_previously_installed_release(self):
        digest = self.write_archive(BUNDLE)
        result = self.install(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        current = self.prefix / "libexec/openwitness/current"
        before = current.readlink()
        wrong = BUNDLE | {"bin/openwitness": b"#!/bin/sh\nprintf '%s\\n' 'openwitness 1.0.0'\n"}
        result = self.install(self.write_archive(wrong))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("version does not match", result.stderr)
        self.assertEqual(current.readlink(), before)

    def test_unmanaged_commands_are_preserved(self):
        existing = self.prefix / "bin/ow-harness"
        existing.parent.mkdir(parents=True)
        existing.write_bytes(b"owner managed")
        result = self.install(self.write_archive(BUNDLE))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to replace an unmanaged path", result.stderr)
        self.assertEqual(existing.read_bytes(), b"owner managed")
        self.assertFalse((self.prefix / "bin/openwitness").exists())


class ProvenanceTests(unittest.TestCase):
    repository = "example/openwitness"
    tag = "openwitness-v0.0.1"
    archive = "openwitness-v0.0.1-aarch64-apple-darwin.tar.gz"

    @patch("install.subprocess.run")
    def test_remote_asset_requires_immutable_release_and_exact_workflow_attestation(self, run):
        directory = Path("/release")
        result = fetch_release(self.repository, self.tag, self.archive, directory)
        download, immutable, attest = (call.args[0] for call in run.call_args_list)
        self.assertEqual(result, directory / self.archive)
        self.assertEqual(download[:4], ["gh", "release", "download", self.tag])
        self.assertEqual(immutable[:4], ["gh", "release", "verify-asset", self.tag])
        self.assertEqual(attest[:4], ["gh", "attestation", "verify", str(result)])
        self.assertEqual(attest[attest.index("--source-ref") + 1], f"refs/tags/{self.tag}")
        self.assertEqual(
            attest[attest.index("--signer-workflow") + 1],
            f"{self.repository}/.github/workflows/openwitness-release.yml",
        )
        self.assertIn("--deny-self-hosted-runners", attest)
        self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))

    @patch("install.subprocess.run")
    def test_mutable_release_stops_before_provenance_lookup(self, run):
        run.side_effect = [None, subprocess.CalledProcessError(1, ["gh", "release", "verify-asset"])]
        with self.assertRaises(subprocess.CalledProcessError):
            fetch_release(self.repository, self.tag, self.archive, Path("/release"))
        self.assertEqual(run.call_count, 2)


class LicenseNoticeTests(unittest.TestCase):
    target = "aarch64-apple-darwin"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.package = {
            "name": "jsonschema-regex", "version": "0.58.6", "license": "MIT", "license_file": None,
            "repository": "https://github.com/Stranger6667/jsonschema",
            "manifest_path": str(self.root / "Cargo.toml"),
        }
        self.commit = "55ac1664384793c5d3b20745d3f9c169dfe2c06f"
        self.write_vcs_metadata(self.commit)

    def write_vcs_metadata(self, commit):
        (self.root / ".cargo_vcs_info.json").write_text(json.dumps({
            "git": {"sha1": commit}, "path_in_vcs": "crates/jsonschema-regex",
        }), encoding="utf-8")

    def generate(self):
        with patch("release.dependency_packages", return_value=[self.package]):
            return notices(self.target).decode("utf-8")

    def test_supplemental_text_includes_the_source_commit_and_checksum(self):
        output = self.generate()
        self.assertIn(f"{self.package['repository']}/blob/{self.commit}/LICENSE", output)
        self.assertIn("SHA-256 117829c3ca21efb132d81a44b55363d395ab8eea18526873bc828da4c0e5f038", output)
        self.assertIn("MIT License", output)

    def test_unrelated_or_updated_package_without_license_text_fails(self):
        self.package["version"] = "0.58.7"
        with self.assertRaisesRegex(ValueError, "no bundled license text for jsonschema-regex 0.58.7"):
            self.generate()
        self.package.update(name="unrelated", version="0.58.6")
        with self.assertRaisesRegex(ValueError, "no bundled license text for unrelated"):
            self.generate()

    def test_supplemental_text_requires_exact_source_and_bytes(self):
        self.write_vcs_metadata("0" * 40)
        with self.assertRaisesRegex(ValueError, "supplemental license source differs"):
            self.generate()
        self.write_vcs_metadata(self.commit)
        (self.root / "jsonschema.LICENSE").write_text("invalid supplementary text", encoding="utf-8")
        with patch("release.SUPPLEMENTAL_LICENSE_DIR", self.root):
            with self.assertRaisesRegex(ValueError, "supplemental license checksum differs"):
                self.generate()


class PackagingTests(unittest.TestCase):
    target = "aarch64-apple-darwin"
    # The native header check is tested independently from execution.
    arm64 = b"\xcf\xfa\xed\xfe\x0c\0\0\x01" + b"\0" * 4 + b"\x02\0\0\0"
    elf_x86_64 = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x03\0\x3e\0"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        for binary in ("openwitness", "ow-harness"):
            (self.inputs / binary).write_bytes(self.arm64)
        for key, value in (
            ("platform.system", "Darwin"), ("platform.machine", "arm64"),
            ("workspace_version", "0.0.1"), ("notices", b"notices"),
        ):
            mock = patch(f"release.{key}", return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_elf_and_mach_o_require_the_expected_architecture_and_executable_type(self):
        verify_binary_platform(self.arm64, self.target, "openwitness")
        verify_binary_platform(self.elf_x86_64, "x86_64-unknown-linux-gnu", "openwitness")
        with self.assertRaisesRegex(ValueError, "not a native executable"):
            verify_binary_platform(self.elf_x86_64, "aarch64-unknown-linux-gnu", "openwitness")
        with self.assertRaisesRegex(ValueError, "not a native executable"):
            verify_binary_platform(self.arm64[:12] + b"\x06\0\0\0", self.target, "openwitness")

    @patch("release.subprocess.run")
    def test_each_binary_must_match_target_before_execution(self, run):
        (self.inputs / "ow-harness").write_bytes(self.elf_x86_64)
        with self.assertRaisesRegex(ValueError, "bin/ow-harness is not a native executable"):
            pack(self.target, self.inputs, self.root / "out")
        with self.assertRaisesRegex(ValueError, "must run on the requested target"):
            pack("x86_64-apple-darwin", self.inputs, self.root / "out")
        run.assert_not_called()
        self.assertFalse((self.root / "out").exists())

    @patch("release.subprocess.run")
    def test_a_mixed_binary_version_cannot_publish_a_bundle(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, "openwitness 0.0.1\n"),
            subprocess.CompletedProcess([], 0, "ow-harness 0.0.2\n"),
        ]
        output = self.root / "out"
        with self.assertRaisesRegex(ValueError, "expected ow-harness 0.0.1"):
            pack(self.target, self.inputs, output)
        self.assertEqual(list(output.iterdir()), [])

    @patch("release.subprocess.run")
    def test_atomic_publish_preserves_existing_archives_and_allows_retry(self, run):
        run.side_effect = lambda command, **_: subprocess.CompletedProcess(
            command, 0, f"{Path(command[0]).name} 0.0.1\n",
        )
        output = self.root / "out"
        with patch("release.write_bundle", side_effect=OSError("archive write failed")):
            with self.assertRaisesRegex(OSError, "archive write failed"):
                pack(self.target, self.inputs, output)
        self.assertEqual(list(output.iterdir()), [])
        pack(self.target, self.inputs, output)
        archive, = output.iterdir()
        before = archive.read_bytes()
        with self.assertRaises(FileExistsError):
            pack(self.target, self.inputs, output)
        self.assertEqual(archive.read_bytes(), before)
        with tarfile.open(archive, "r:gz") as files:
            self.assertEqual(files.extractfile("bin/ow-harness").read(), self.arm64)


if __name__ == "__main__":
    unittest.main()
