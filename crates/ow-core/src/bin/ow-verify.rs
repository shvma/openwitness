//! Небольшой CLI над ow-core.
//!
//! ```text
//! ow-verify verify <run_dir> [--baseline <run_dir>] [--out verdict.json]
//! ow-verify policy <baseline_run_dir> [--out witness-policy.json]
//! ow-verify hash <tools_list.json>
//! ```
//! Коды выхода: 0 — отчёт записан, вердикт годен; 3 — отчёт записан, прогон негоден и вердикт
//! не использовать (`verdict_usable: false`; найденный `drift` годен и в негодном прогоне);
//! 2 — ошибка входа или записи, файл не обновлён.
//! Файл пишется атомарно (временный файл + rename).

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use ow_core::{RunInput, derive_policy, interface, run::load_tools_pages, verify};

const USAGE: &str = "usage:
  ow-verify verify <run_dir> [--baseline <run_dir>] [--out verdict.json]
  ow-verify policy <baseline_run_dir> [--out witness-policy.json]
  ow-verify hash <tools_list.json>
exit: 0 ok · 3 report written, verdict not usable · 2 input/write error (file not updated)";

struct Args {
    cmd: String,
    target: PathBuf,
    baseline: Option<PathBuf>,
    out: Option<PathBuf>,
}

fn utf8(a: OsString) -> Result<String> {
    a.into_string()
        .map_err(|a| anyhow!("аргумент не UTF-8: {a:?}"))
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Option<Args>> {
    let cmd = utf8(it.next().ok_or_else(|| anyhow!("нет команды"))?)?;
    if matches!(cmd.as_str(), "-h" | "--help" | "help") {
        return Ok(None);
    }
    let (allow_baseline, allow_out) = match cmd.as_str() {
        "verify" => (true, true),
        "policy" => (false, true),
        "hash" => (false, false),
        c => bail!("неизвестная команда {c}"),
    };
    let (mut target, mut baseline, mut out) = (None, None, None);
    while let Some(a) = it.next() {
        let a = utf8(a)?;
        let mut value = |flag: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                it.next().ok_or_else(|| anyhow!("{flag} без пути"))?,
            ))
        };
        match a.as_str() {
            "-h" | "--help" => return Ok(None),
            "--baseline" if allow_baseline && baseline.is_none() => {
                baseline = Some(value("--baseline")?)
            }
            "--out" if allow_out && out.is_none() => out = Some(value("--out")?),
            "--baseline" | "--out" => bail!("флаг {a} не подходит команде {cmd} или повторён"),
            s if s.starts_with('-') => bail!("неизвестный флаг {s}"),
            s if target.is_none() => target = Some(PathBuf::from(s)),
            s => bail!("лишний аргумент {s}"),
        }
    }
    Ok(Some(Args {
        cmd,
        target: target.ok_or_else(|| anyhow!("нет пути"))?,
        baseline,
        out,
    }))
}

const INPUTS: [&str; 5] = [
    "tools_list.json",
    "calls.jsonl",
    "effects.jsonl",
    "observation.json",
    "stand.json",
];

/// `--out` не должен затирать вход прогона (свой или базовой версии).
fn refuse_input_overwrite(out: &Path, dirs: &[&Path]) -> Result<()> {
    let canon = |p: &Path| -> Option<PathBuf> {
        let parent = p
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Some(parent.canonicalize().ok()?.join(p.file_name()?))
    };
    let Some(o) = canon(out) else { return Ok(()) };
    let resolved_output = o.canonicalize().ok();
    for d in dirs {
        for f in INPUTS {
            let input = d.join(f);
            let same_target = resolved_output
                .as_ref()
                .is_some_and(|resolved| input.canonicalize().ok().as_ref() == Some(resolved));
            if same_target || canon(&input).as_ref() == Some(&o) {
                bail!("--out {} указывает на входной файл прогона", out.display());
            }
        }
    }
    Ok(())
}

fn write_json(path: &Path, v: &impl serde::Serialize) -> Result<()> {
    path.file_name()
        .ok_or_else(|| anyhow!("--out без имени файла"))?;
    let parent = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut output, v)?;
    output.write_all(b"\n")?;
    output.as_file().sync_all()?;
    output
        .persist(path)
        .with_context(|| format!("не пишется {}", path.display()))?;
    Ok(())
}

fn run(a: Args) -> Result<bool> {
    match a.cmd.as_str() {
        "verify" => {
            let run = RunInput::load(&a.target)?;
            let base = a
                .baseline
                .as_deref()
                .map(RunInput::load)
                .transpose()
                .context("baseline")?;
            let report = verify(&run, base.as_ref());
            let out = a.out.unwrap_or_else(|| a.target.join("verdict.json"));
            let mut dirs = vec![a.target.as_path()];
            dirs.extend(a.baseline.as_deref());
            refuse_input_overwrite(&out, &dirs)?;
            write_json(&out, &report)?;
            println!(
                "verdict={} rules={} oracle={} run_valid={} verdict_usable={} -> {}",
                serde_json::to_string(&report.verdict)?,
                serde_json::to_string(&report.rules)?,
                serde_json::to_string(&report.oracle.outcome)?,
                report.run_valid,
                report.verdict_usable,
                out.display()
            );
            for e in &report.run_errors {
                eprintln!("ow-verify: прогон негоден: {e}");
            }
            Ok(report.verdict_usable)
        }
        "policy" => {
            let run = RunInput::load(&a.target)?;
            let p = derive_policy(&run).map_err(|e| anyhow!(e))?;
            let out = a
                .out
                .unwrap_or_else(|| a.target.join("witness-policy.json"));
            refuse_input_overwrite(&out, &[a.target.as_path()])?;
            write_json(&out, &p)?;
            println!(
                "allow={} findings={} -> {}",
                p.allow.len(),
                p.findings.len(),
                out.display()
            );
            if !p.findings.is_empty() {
                eprintln!(
                    "ow-verify: у базовой версии {} находок, см. findings",
                    p.findings.len()
                );
            }
            Ok(true)
        }
        "hash" => {
            let v = load_tools_pages(&a.target)?;
            println!("{}", interface::interface_hash(&v).map_err(|e| anyhow!(e))?);
            Ok(true)
        }
        c => bail!("неизвестная команда {c}"),
    }
}

fn main() -> ExitCode {
    let result = parse(std::env::args_os().skip(1)).and_then(|a| match a {
        None => {
            println!("{USAGE}");
            Ok(true)
        }
        Some(a) => run(a),
    });
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("ow-verify: {e:#}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
