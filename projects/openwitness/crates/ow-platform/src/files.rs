use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;

pub fn read_text(path: &Path) -> Result<String> {
    ensure!(
        fs::metadata(path)?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_JSON_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_JSON_BYTES,
        "{} exceeds input size limit",
        path.display()
    );
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

pub fn digest_file(path: &Path) -> Result<String> {
    ensure!(
        fs::metadata(path)?.is_file(),
        "{} is not an artifact file",
        path.display()
    );
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not an artifact file",
        path.display()
    );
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

pub fn fetch(root: &Path, digest: &str, output: Option<&Path>) -> Result<()> {
    let entry = registry_entry(root, digest)?;
    let source = read_text(&entry)?;
    ensure!(
        ow_core::interface::sha256_hex(source.as_bytes()) == digest,
        "registry entry has mismatched content"
    );
    match output {
        Some(path) => {
            let store = parent(&entry)
                .canonicalize()
                .context("resolve registry object directory")?;
            let directory = parent(path)
                .canonicalize()
                .with_context(|| format!("resolve output directory for {}", path.display()))?;
            let name = path.file_name().context("output must name a file")?;
            let destination = directory.join(name);
            ensure!(
                !inside_object_directory(&directory, &store)?,
                "registry fetch output must be outside the object directory"
            );
            match destination.canonicalize() {
                Ok(existing) => ensure!(
                    !inside_object_directory(&existing, &store)?,
                    "registry fetch output must be outside the object directory"
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("resolve existing fetch output"),
            }
            let mut file = NamedTempFile::new_in(directory)?;
            file.write_all(source.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(&destination)
                .with_context(|| format!("write {}", path.display()))?;
        }
        None => io::stdout().lock().write_all(source.as_bytes())?,
    }
    Ok(())
}
