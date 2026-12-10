#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{fs, path::Path, process::Command};

use anyhow::{Result, ensure};
use serde_json::Value;

#[test]
fn snapshots_verifies_and_stages_only_the_approved_skill() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let root = workspace.path().join("candidate");
    let manifest = workspace.path().join("manifest.json");
    let staged = workspace.path().join("staged");
    fs::create_dir(&root)?;
    fs::create_dir(root.join("references"))?;
    fs::write(root.join("SKILL.md"), b"# Approved fixture\n")?;
    fs::write(root.join("references/one.md"), b"example")?;

    let snapshot = run("snapshot", &root, &[("--output", &manifest)], None)?;
    let digest = snapshot["manifest_sha256"]
        .as_str()
        .expect("snapshot SHA-256");
    assert_eq!(snapshot["status"], "snapshotted");
    assert_eq!(snapshot["files"], 2);
    let updated_manifest = workspace.path().join("updated-manifest.json");
    let mut changed_bytes = fs::read(&manifest)?;
    changed_bytes.push(b' ');
    fs::write(&updated_manifest, changed_bytes)?;
    assert!(
        run(
            "verify",
            &root,
            &[("--manifest", &updated_manifest)],
            Some(digest),
        )
        .unwrap_err()
        .to_string()
        .contains("skill manifest digest mismatch")
    );
    assert_eq!(
        run("verify", &root, &[("--manifest", &manifest)], Some(digest))?["status"],
        "verified"
    );
    assert_eq!(
        run(
            "stage",
            &root,
            &[("--manifest", &manifest), ("--destination", &staged)],
            Some(digest)
        )?["status"],
        "staged"
    );

    fs::write(root.join("SKILL.md"), b"Changed fixture")?;
    assert!(run("verify", &root, &[("--manifest", &manifest)], Some(digest)).is_err());
    assert_eq!(
        run(
            "verify",
            &staged,
            &[("--manifest", &manifest)],
            Some(digest)
        )?["status"],
        "verified"
    );
    assert_eq!(fs::read(staged.join("SKILL.md"))?, b"# Approved fixture\n");
    assert!(
        run(
            "stage",
            &root,
            &[("--manifest", &manifest), ("--destination", &staged)],
            Some(digest),
        )
        .is_err()
    );
    assert_eq!(fs::read(staged.join("SKILL.md"))?, b"# Approved fixture\n");
    Ok(())
}

fn run(operation: &str, root: &Path, paths: &[(&str, &Path)], pin: Option<&str>) -> Result<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openwitness"));
    command.args(["skill-trust", operation, "--root"]).arg(root);
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    if let Some(pin) = pin {
        command.args(["--manifest-sha256", pin]);
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "skill-trust {operation} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}
