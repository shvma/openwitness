use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Record the full file and directory set for an operator to review.
    Snapshot {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Check a skill tree against an independently approved manifest digest.
    Verify {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Publish an isolated copy of exactly the verified files.
    Stage {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        destination: PathBuf,
    },
}

pub(crate) fn run(operation: Operation) -> Result<u8> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return backend::run(operation);

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = operation;
        anyhow::bail!("skill trust requires Linux or macOS");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod backend {
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::{CStr, CString},
        fs::{File, Metadata, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, RawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        },
        path::{Component, Path, PathBuf},
        ptr::NonNull,
    };

    use anyhow::{Context, Result, ensure};
    use ow_core::interface::sha256_hex;
    use ow_platform::{create_new, parse_json, read_file_limited, validate_sha256, write_json};
    use serde::{Deserialize, Serialize};

    use super::Operation;

    const SCHEMA: &str = "openwitness.skill-manifest/v1";
    const MAX_ENTRIES: usize = 512;
    const MAX_DEPTH: usize = 8;
    const MAX_PATH_BYTES: usize = 512;
    const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
    const MAX_TREE_BYTES: usize = 16 * 1024 * 1024;
    const MAX_MANIFEST_BYTES: usize = 512 * 1024;

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    enum Entry {
        Directory,
        File { bytes: usize, sha256: String },
    }

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        schema: String,
        entries: BTreeMap<String, Entry>,
    }

    #[derive(Serialize)]
    struct Report<'a> {
        schema: &'static str,
        status: &'static str,
        manifest_sha256: &'a str,
        files: usize,
        bytes: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        destination: Option<&'a Path>,
    }

    struct Tree {
        manifest: Manifest,
        files: BTreeMap<String, Vec<u8>>,
        bytes: usize,
        normalized_paths: BTreeSet<String>,
    }

    pub(super) fn run(operation: Operation) -> Result<u8> {
        match operation {
            Operation::Snapshot { root, output } => {
                let output = output_path(&root, &output)?;
                let tree = Tree::read(&root)?;
                let text = serde_json::to_string_pretty(&tree.manifest)?;
                let digest = sha256_hex(format!("{text}\n").as_bytes());
                create_new(&output, &text)?;
                tree.report("snapshotted", &digest, None)?;
            }
            Operation::Verify {
                root,
                manifest,
                manifest_sha256,
            } => {
                let tree = verified_tree(&root, &manifest, &manifest_sha256)?;
                tree.report("verified", &manifest_sha256, None)?;
            }
            Operation::Stage {
                root,
                manifest,
                manifest_sha256,
                destination,
            } => {
                let destination = output_path(&root, &destination)?;
                let tree = verified_tree(&root, &manifest, &manifest_sha256)?;
                tree.stage(&destination)?;
                tree.report("staged", &manifest_sha256, Some(&destination))?;
            }
        }
        Ok(0)
    }

    fn verified_tree(root: &Path, path: &Path, digest: &str) -> Result<Tree> {
        validate_sha256(digest)?;
        let bytes =
            read_file_limited(path, MAX_MANIFEST_BYTES).context("read bounded skill manifest")?;
        ensure!(
            sha256_hex(&bytes) == digest,
            "skill manifest digest mismatch"
        );
        let expected: Manifest = parse_json(std::str::from_utf8(&bytes)?)
            .map_err(|_| anyhow::anyhow!("invalid skill manifest"))?;
        ensure!(
            expected.schema == SCHEMA,
            "unsupported skill manifest schema"
        );
        ensure!(
            expected.entries.len() <= MAX_ENTRIES,
            "skill manifest entry limit exceeded"
        );
        ensure!(
            expected.entries.keys().all(|path| {
                path.len() <= MAX_PATH_BYTES
                    && path.split('/').count() <= MAX_DEPTH
                    && path.split('/').all(|part| valid_name(part.as_bytes()))
            }),
            "invalid path in skill manifest"
        );
        let tree = Tree::read_with_expected(root, Some(&expected))?;
        for (path, entry) in &expected.entries {
            ensure!(
                tree.manifest.entries.get(path) == Some(entry),
                "missing or changed skill entry {path:?}"
            );
        }
        Ok(tree)
    }

    fn output_path(root: &Path, output: &Path) -> Result<PathBuf> {
        let name = output.file_name().context("output must name a new path")?;
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        let path = parent.join(name);
        ensure!(
            !path.starts_with(root.canonicalize()?),
            "output must be outside the skill tree"
        );
        match path.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(path),
            Err(error) => Err(error.into()),
            Ok(_) => anyhow::bail!("skill output already exists"),
        }
    }

    impl Tree {
        fn read(root: &Path) -> Result<Self> {
            Self::read_with_expected(root, None)
        }

        fn read_with_expected(root: &Path, expected: Option<&Manifest>) -> Result<Self> {
            // A trailing slash can turn a link into an intermediate component
            // during open. Drop it before applying O_NOFOLLOW to the root.
            let root: PathBuf = root.components().collect();
            let root = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(root)
                .context("open skill root without following a symlink")?;
            let mut tree = Self {
                manifest: Manifest {
                    schema: SCHEMA.into(),
                    entries: BTreeMap::new(),
                },
                files: BTreeMap::new(),
                bytes: 0,
                normalized_paths: BTreeSet::new(),
            };
            tree.walk(&root, "", 0, expected)?;
            ensure!(
                tree.files
                    .get("SKILL.md")
                    .is_some_and(|bytes| !bytes.is_empty() && std::str::from_utf8(bytes).is_ok()),
                "skill root requires a nonempty UTF-8 SKILL.md"
            );
            Ok(tree)
        }

        fn walk(
            &mut self,
            directory: &File,
            prefix: &str,
            depth: usize,
            expected: Option<&Manifest>,
        ) -> Result<()> {
            let before = directory.metadata()?;
            let mut stream = DirectoryStream::new(directory)?;
            while let Some(name) = stream.next()? {
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                ensure!(
                    depth < MAX_DEPTH && path.len() <= MAX_PATH_BYTES,
                    "skill tree path limit exceeded"
                );
                ensure!(
                    self.manifest.entries.len() < MAX_ENTRIES,
                    "skill tree entry limit exceeded"
                );
                ensure!(
                    self.normalized_paths.insert(path.to_ascii_lowercase()),
                    "skill tree contains a case-alias or duplicate entry"
                );
                let name = CString::new(name)?;
                let kind = entry_kind(directory, &name)?;
                if let Some(expected) = expected {
                    let entry = expected
                        .entries
                        .get(&path)
                        .with_context(|| format!("unexpected skill entry {path:?}"))?;
                    ensure!(
                        matches!(
                            (kind, entry),
                            (libc::S_IFDIR, Entry::Directory) | (libc::S_IFREG, Entry::File { .. })
                        ),
                        "missing or changed skill entry {path:?}"
                    );
                }
                match kind {
                    libc::S_IFDIR => {
                        let child = open_at(directory, &name, libc::O_DIRECTORY)
                            .context("open skill subdirectory")?;
                        self.manifest.entries.insert(path.clone(), Entry::Directory);
                        self.walk(&child, &path, depth + 1, expected)?;
                    }
                    libc::S_IFREG => {
                        let file = open_at(directory, &name, libc::O_NONBLOCK)
                            .context("open skill file")?;
                        self.add_file(path, file)?;
                    }
                    _ => anyhow::bail!("skill tree contains a symlink or special file"),
                }
            }
            ensure!(
                unchanged(&before, &directory.metadata()?),
                "skill directory changed while it was inspected"
            );
            Ok(())
        }

        fn add_file(&mut self, path: String, mut file: File) -> Result<()> {
            let before = file.metadata()?;
            ensure!(
                before.is_file() && before.nlink() == 1,
                "skill file must be regular with one link"
            );
            let limit = MAX_FILE_BYTES.min(MAX_TREE_BYTES - self.bytes);
            ensure!(
                before.len() <= limit as u64,
                "skill file or tree byte limit exceeded"
            );
            let mut bytes = Vec::new();
            (&mut file)
                .take((limit + 1) as u64)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() <= limit,
                "skill file or tree byte limit exceeded"
            );
            ensure!(
                bytes.len() as u64 == before.len() && unchanged(&before, &file.metadata()?),
                "skill file changed while it was read"
            );
            self.bytes += bytes.len();
            self.manifest.entries.insert(
                path.clone(),
                Entry::File {
                    bytes: bytes.len(),
                    sha256: sha256_hex(&bytes),
                },
            );
            self.files.insert(path, bytes);
            Ok(())
        }

        fn stage(&self, destination: &Path) -> Result<()> {
            let parent =
                trusted_stage_parent(destination.parent().context("staging parent unavailable")?)?;
            let name = CString::new(
                destination
                    .file_name()
                    .context("invalid stage destination")?
                    .as_bytes(),
            )?;
            let mut stage = Stage::new(&parent)?;
            for (relative, entry) in &self.manifest.entries {
                let bytes = match entry {
                    Entry::Directory => None,
                    Entry::File { .. } => Some(self.files[relative].as_slice()),
                };
                stage.add(relative, bytes)?;
            }
            stage.publish(&name).context("publish staged skill tree")
        }

        fn report(
            &self,
            status: &'static str,
            digest: &str,
            destination: Option<&Path>,
        ) -> Result<()> {
            write_json(
                None,
                &Report {
                    schema: "openwitness.skill-trust-report/v1",
                    status,
                    manifest_sha256: digest,
                    files: self.files.len(),
                    bytes: self.bytes,
                    destination,
                },
            )
        }
    }

    fn unchanged(before: &Metadata, after: &Metadata) -> bool {
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.nlink() == after.nlink()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }

    fn valid_name(name: &[u8]) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name != b"."
            && name != b".."
            && name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
    }

    fn entry_kind(directory: &File, name: &CStr) -> io::Result<libc::mode_t> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // The name is relative to an open directory and fstatat initializes stat on success.
        let result = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { stat.assume_init() }.st_mode & libc::S_IFMT)
    }

    fn open_at(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        // openat returns an owned descriptor on success. Never follow the final entry.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY | flags,
            )
        };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    struct DirectoryStream(NonNull<libc::DIR>);

    impl DirectoryStream {
        fn new(directory: &File) -> io::Result<Self> {
            let fd = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if fd == -1 {
                return Err(io::Error::last_os_error());
            }
            // fdopendir owns the duplicate only when it succeeds.
            if let Some(stream) = NonNull::new(unsafe { libc::fdopendir(fd) }) {
                return Ok(Self(stream));
            }
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            Err(error)
        }

        fn next(&mut self) -> Result<Option<String>> {
            loop {
                // errno is thread-local. A null result with errno unchanged indicates EOF.
                let entry = unsafe {
                    *errno() = 0;
                    libc::readdir(self.0.as_ptr())
                };
                if entry.is_null() {
                    let code = unsafe { *errno() };
                    if code == 0 {
                        return Ok(None);
                    }
                    return Err(io::Error::from_raw_os_error(code).into());
                }
                // Copy the entry before readdir may reuse its storage.
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                ensure!(valid_name(name), "unsupported skill entry name");
                return Ok(Some(std::str::from_utf8(name)?.to_owned()));
            }
        }
    }

    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0.as_ptr()) };
        }
    }

    unsafe fn errno() -> *mut libc::c_int {
        #[cfg(target_os = "linux")]
        return unsafe { libc::__errno_location() };
        #[cfg(target_os = "macos")]
        return unsafe { libc::__error() };
    }

    fn trusted_stage_parent(path: &Path) -> Result<File> {
        let path = path.canonicalize()?;
        let uid = unsafe { libc::geteuid() };
        let mut directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open("/")?;
        let components = path.strip_prefix("/")?.components();
        for component in components {
            let Component::Normal(name) = component else {
                anyhow::bail!("invalid canonical staging parent");
            };
            let current = directory.metadata()?;
            // A trusted owner plus the sticky bit protects trusted children
            // in system temporary directories such as /tmp.
            ensure!(
                (current.uid() == uid || current.uid() == 0)
                    && (current.mode() & 0o022 == 0 || current.mode() & 0o1000 != 0),
                "staging parent has an untrusted ancestor"
            );
            directory = open_at(
                &directory,
                &CString::new(name.as_bytes())?,
                libc::O_DIRECTORY,
            )
            .context("open canonical staging directory")?;
        }
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == uid && metadata.mode() & 0o022 == 0,
            "staging parent must be owned by the operator and deny group and other write access"
        );
        Ok(directory)
    }

    struct Stage<'a> {
        parent: &'a File,
        name: CString,
        root: File,
        created: Vec<Created>,
        published: bool,
    }

    struct Created {
        directory: String,
        name: CString,
        is_directory: bool,
    }

    impl<'a> Stage<'a> {
        fn new(parent: &'a File) -> Result<Self> {
            let mut random = [0; 16];
            getrandom::fill(&mut random)
                .map_err(|_| anyhow::anyhow!("could not generate a staging directory name"))?;
            let suffix = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let name = CString::new(format!(".openwitness-skill-{suffix}"))?;
            mkdir_at(parent, &name)?;
            let root = match open_at(parent, &name, libc::O_DIRECTORY) {
                Ok(root) => root,
                Err(error) => {
                    unsafe {
                        libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    return Err(error.into());
                }
            };
            Ok(Self {
                parent,
                name,
                root,
                created: Vec::new(),
                published: false,
            })
        }

        fn add(&mut self, relative: &str, bytes: Option<&[u8]>) -> Result<()> {
            let (directory, name) = relative.rsplit_once('/').unwrap_or(("", relative));
            let name = CString::new(name)?;
            let parent = self.directory(directory)?;
            if let Some(bytes) = bytes {
                let mut file = create_file_at(&parent, &name)?;
                self.created.push(Created {
                    directory: directory.into(),
                    name,
                    is_directory: false,
                });
                file.write_all(bytes)?;
                file.sync_all()?;
            } else {
                mkdir_at(&parent, &name)?;
                self.created.push(Created {
                    directory: directory.into(),
                    name,
                    is_directory: true,
                });
            }
            Ok(())
        }

        fn directory(&self, path: &str) -> io::Result<File> {
            let mut directory = self.root.try_clone()?;
            if !path.is_empty() {
                for component in path.split('/') {
                    directory = open_at(&directory, &CString::new(component)?, libc::O_DIRECTORY)?;
                }
            }
            Ok(directory)
        }

        fn publish(mut self, destination: &CStr) -> io::Result<()> {
            // Same-directory rename publishes exactly the staged tree.
            let result =
                unsafe { rename_noreplace(self.parent.as_raw_fd(), &self.name, destination) };
            if result == -1 {
                return Err(io::Error::last_os_error());
            }
            self.published = true;
            Ok(())
        }
    }

    impl Drop for Stage<'_> {
        fn drop(&mut self) {
            if self.published {
                return;
            }
            for entry in self.created.iter().rev() {
                if let Ok(directory) = self.directory(&entry.directory) {
                    let flags = if entry.is_directory {
                        libc::AT_REMOVEDIR
                    } else {
                        0
                    };
                    unsafe { libc::unlinkat(directory.as_raw_fd(), entry.name.as_ptr(), flags) };
                }
            }
            unsafe {
                libc::unlinkat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::AT_REMOVEDIR,
                )
            };
        }
    }

    fn mkdir_at(parent: &File, name: &CStr) -> io::Result<()> {
        let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn create_file_at(parent: &File, name: &CStr) -> io::Result<File> {
        // The variadic mode argument uses C integer promotion on macOS.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    #[cfg(target_os = "linux")]
    unsafe fn rename_noreplace(parent: RawFd, from: &CStr, to: &CStr) -> libc::c_long {
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parent,
                from.as_ptr(),
                parent,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
    }

    #[cfg(target_os = "macos")]
    unsafe fn rename_noreplace(parent: RawFd, from: &CStr, to: &CStr) -> libc::c_int {
        unsafe {
            libc::renameatx_np(
                parent,
                from.as_ptr(),
                parent,
                to.as_ptr(),
                libc::RENAME_EXCL,
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };

        fn fixture() -> Result<(tempfile::TempDir, PathBuf, PathBuf, String)> {
            let workspace = tempfile::tempdir()?;
            let root = workspace.path().join("candidate");
            fs::create_dir(&root)?;
            fs::create_dir(root.join("references"))?;
            fs::create_dir(root.join("empty"))?;
            fs::write(root.join("SKILL.md"), "# Test skill\n")?;
            fs::write(root.join("references/usage.md"), "example")?;
            let manifest = workspace.path().join("manifest.json");
            let bytes = serde_json::to_vec_pretty(&Tree::read(&root)?.manifest)?;
            fs::write(&manifest, &bytes)?;
            Ok((workspace, root, manifest, sha256_hex(&bytes)))
        }

        #[test]
        fn rejects_changed_missing_and_extra_entries_and_wrong_pin() -> Result<()> {
            let (_workspace, root, manifest, digest) = fixture()?;
            assert!(verified_tree(&root, &manifest, &"1".repeat(64)).is_err());
            assert!(verified_tree(&root, &manifest, &digest).is_ok());
            fs::write(root.join("references/usage.md"), "changed")?;
            assert!(verified_tree(&root, &manifest, &digest).is_err());
            fs::write(root.join("references/usage.md"), "example")?;
            fs::remove_dir(root.join("empty"))?;
            assert!(verified_tree(&root, &manifest, &digest).is_err());
            fs::create_dir(root.join("empty"))?;
            fs::create_dir(root.join("extra"))?;
            assert!(verified_tree(&root, &manifest, &digest).is_err());
            Ok(())
        }

        #[test]
        fn rejects_symlinks_hardlinks_and_oversized_files() -> Result<()> {
            let (workspace, root, _, _) = fixture()?;
            let link = workspace.path().join("root-link");
            symlink(&root, &link)?;
            assert!(Tree::read(&link).is_err());
            assert!(Tree::read(Path::new(&format!("{}/", link.display()))).is_err());
            let link = root.join("references/link");
            symlink(root.join("SKILL.md"), &link)?;
            assert!(Tree::read(&root).is_err());
            fs::remove_file(&link)?;
            fs::hard_link(root.join("SKILL.md"), &link)?;
            assert!(Tree::read(&root).is_err());
            fs::remove_file(link)?;
            let fifo = root.join("fifo");
            let name = CString::new(fifo.as_os_str().as_bytes())?;
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            assert!(Tree::read(&root).is_err());
            fs::remove_file(fifo)?;
            File::create(root.join("large"))?.set_len((MAX_FILE_BYTES + 1) as u64)?;
            assert!(Tree::read(&root).is_err());
            Ok(())
        }

        #[test]
        fn stage_uses_verified_bytes_and_cannot_replace_an_existing_directory() -> Result<()> {
            let (workspace, root, manifest, digest) = fixture()?;
            let tree = verified_tree(&root, &manifest, &digest)?;
            fs::write(root.join("SKILL.md"), "changed after verification")?;
            let destination = workspace.path().join("staged");
            tree.stage(&destination)?;
            assert_eq!(fs::read(destination.join("SKILL.md"))?, b"# Test skill\n");
            assert_eq!(Tree::read(&destination)?.manifest, tree.manifest);
            let existing = workspace.path().join("existing");
            fs::create_dir(&existing)?;
            assert!(tree.stage(&existing).is_err());
            assert_eq!(fs::read_dir(existing)?.count(), 0);
            assert!(fs::read_dir(workspace.path())?.all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".openwitness-skill-")
            }));
            assert!(output_path(&root, &root.join("manifest.json")).is_err());
            Ok(())
        }

        #[test]
        fn stage_rejects_shared_parents_and_accepts_a_canonical_trusted_alias() -> Result<()> {
            let (workspace, root, manifest, digest) = fixture()?;
            let tree = verified_tree(&root, &manifest, &digest)?;
            let shared = workspace.path().join("shared");
            fs::create_dir(&shared)?;
            for mode in [0o770, 0o707] {
                fs::set_permissions(&shared, fs::Permissions::from_mode(mode))?;
                let error = tree.stage(&shared.join("forbidden")).unwrap_err();
                assert!(error.to_string().contains("deny group and other write"));
                assert_eq!(fs::read_dir(&shared)?.count(), 0);
            }
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o770))?;
            let inner = shared.join("private-child");
            fs::create_dir(&inner)?;
            fs::set_permissions(&inner, fs::Permissions::from_mode(0o700))?;
            let error = tree.stage(&inner.join("forbidden")).unwrap_err();
            assert!(error.to_string().contains("untrusted ancestor"));
            assert_eq!(fs::read_dir(&inner)?.count(), 0);

            let alias = workspace.path().join("alias");
            symlink(workspace.path(), &alias)?;
            tree.stage(&alias.join("allowed"))?;
            assert_eq!(
                Tree::read(&workspace.path().join("allowed"))?.manifest,
                tree.manifest
            );
            Ok(())
        }
    }
}
