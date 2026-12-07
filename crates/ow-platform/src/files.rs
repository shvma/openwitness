use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const MAX_JSON_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn open_regular_file(path: &Path, expected_type: &str) -> Result<File> {
    ensure!(
        fs::metadata(path)?.is_file(),
        "{} is not {expected_type}",
        path.display()
    );
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // A named pipe substituted after the first check must not block open.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not {expected_type}",
        path.display()
    );
    Ok(file)
}

/// Read a regular file up to the caller's byte limit.
pub fn read_file_limited(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = open_regular_file(path, "a regular file")?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max_bytes,
        "{} exceeds input size limit",
        path.display()
    );
    Ok(bytes)
}

pub fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read_file_limited(path, MAX_JSON_BYTES)?)
        .with_context(|| format!("{} is not UTF-8", path.display()))
}

pub(crate) struct ReadBudget {
    remaining_bytes: usize,
    remaining_references: usize,
}

impl ReadBudget {
    pub(crate) fn new(bytes: usize, references: usize) -> Self {
        Self {
            remaining_bytes: bytes,
            remaining_references: references,
        }
    }

    pub(crate) fn charge_reference(&mut self, bytes: usize) -> Result<()> {
        ensure!(
            self.remaining_references > 0,
            "source file reference limit exceeded"
        );
        ensure!(bytes <= self.remaining_bytes, "source byte budget exceeded");
        self.remaining_references -= 1;
        self.remaining_bytes -= bytes;
        Ok(())
    }

    pub(crate) fn read_text(&mut self, path: &Path) -> Result<String> {
        ensure!(
            self.remaining_references > 0,
            "source file reference limit exceeded"
        );
        let bytes = read_file_limited(path, self.remaining_bytes.min(MAX_JSON_BYTES))
            .with_context(|| format!("read {} within the source byte budget", path.display()))?;
        self.charge_reference(bytes.len())?;
        String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
    }
}

pub fn digest_file(path: &Path) -> Result<String> {
    let mut file = open_regular_file(path, "an artifact file")?;
    let mut sha256 = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sha256.update(&buffer[..count]);
    }
    Ok(sha256
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub fn write_json(path: Option<&Path>, document: &impl Serialize) -> Result<()> {
    match path {
        Some(path) => {
            let mut file = NamedTempFile::new_in(parent(path))?;
            serde_json::to_writer_pretty(&mut file, document)?;
            file.write_all(b"\n")?;
            file.as_file().sync_all()?;
            file.persist(path)
                .with_context(|| format!("write {}", path.display()))?;
        }
        None => {
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, document)?;
            stdout.write_all(b"\n")?;
        }
    }
    Ok(())
}

pub fn create_new(path: &Path, content: &str) -> Result<()> {
    let mut file = NamedTempFile::new_in(parent(path))?;
    writeln!(file, "{content}")?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("create {}", path.display()))?;
    Ok(())
}

pub fn registry_entry(root: &Path, digest: &str) -> Result<PathBuf> {
    super::validate_sha256(digest)?;
    Ok(root.join("sha256").join(format!("{digest}.json")))
}

pub fn publish(root: &Path, source: &str) -> Result<String> {
    let digest = ow_core::interface::sha256_hex(source.as_bytes());
    let path = registry_entry(root, &digest)?;
    fs::create_dir_all(parent(&path))?;
    let mut file = NamedTempFile::new_in(parent(&path))?;
    file.write_all(source.as_bytes())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(&path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                read_text(&path)? == source,
                "registry entry has mismatched content"
            );
        }
        Err(error) => return Err(error).context("publish immutable registry entry"),
    }
    // The store can be created by this invocation or another publisher.
    // Sync the object directory and its parents before confirming durability.
    #[cfg(unix)]
    for directory in parent(&path).canonicalize()?.ancestors() {
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("sync registry directory {}", directory.display()))?;
    }
    Ok(digest)
}

fn inside_object_directory(path: &Path, store: &Path) -> Result<bool> {
    if path.starts_with(store) {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let store = fs::metadata(store)?;
        for ancestor in path.ancestors() {
            let entry = fs::metadata(ancestor)?;
            if (entry.dev(), entry.ino()) == (store.dev(), store.ino()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Resolve an output path while keeping it outside independently managed state.
pub fn output_outside(output: &Path, protected: &Path) -> Result<PathBuf> {
    let protected = protected
        .canonicalize()
        .context("resolve protected directory")?;
    let directory = parent(output)
        .canonicalize()
        .with_context(|| format!("resolve output directory for {}", output.display()))?;
    let name = output.file_name().context("output must name a file")?;
    let destination = directory.join(name);
    ensure!(
        !inside_object_directory(&directory, &protected)?,
        "output must be outside the protected directory"
    );
    match destination.canonicalize() {
        Ok(existing) => ensure!(
            !inside_object_directory(&existing, &protected)?,
            "output must be outside the protected directory"
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("resolve existing output"),
    }
    Ok(destination)
}

pub fn fetch(root: &Path, digest: &str, output: Option<&Path>) -> Result<()> {
    let entry = registry_entry(root, digest)?;
    let source = read_text(&entry)?;
    ensure!(
        ow_core::interface::sha256_hex(source.as_bytes()) == digest,
        "registry entry has mismatched content"
    );
    match output {
        Some(path) => {
            let destination =
                output_outside(path, parent(&entry)).context("validate registry fetch output")?;
            let mut file = NamedTempFile::new_in(parent(&destination))?;
            file.write_all(source.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(&destination)
                .with_context(|| format!("write {}", path.display()))?;
        }
        None => io::stdout().lock().write_all(source.as_bytes())?,
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{ffi::CString, os::unix::fs::symlink};

    #[test]
    fn reads_and_hashes_regular_file_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input");
        let link = directory.path().join("link");
        fs::write(&path, "input").unwrap();
        symlink(&path, &link).unwrap();

        assert_eq!(read_text(&link).unwrap(), "input");
        assert_eq!(read_file_limited(&link, 5).unwrap(), b"input");
        assert!(read_file_limited(&link, 4).is_err());
        assert_eq!(digest_file(&link).unwrap(), digest_file(&path).unwrap());
    }

    #[test]
    fn rejects_named_pipes_as_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pipe");
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        // The name remains a valid NUL-terminated path for the duration of mkfifo.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        assert!(
            read_text(&path)
                .unwrap_err()
                .to_string()
                .contains("is not a regular file")
        );
        assert!(
            digest_file(&path)
                .unwrap_err()
                .to_string()
                .contains("is not an artifact file")
        );
    }
}
