//! ow-sensor: загружает программы eBPF, прицепляет их к cgroup контейнера сервера и пишет
//! события в JSONL для `ow-core` (`vantage = ebpf`), плюс `observation.json` с покрытием.
//!
//! ```text
//! ow-sensor --cgroup /sys/fs/cgroup/docker/<id> --out <dir> [--stop-file <path>]
//! ```
//! Пишет `<out>/effects.jsonl`, `<out>/observation.json`, `<out>/sensor-report.json` и файл
//! `<out>/ready`, когда все программы прицеплены. Останавливается, когда появляется `--stop-file`
//! (по умолчанию `<out>/stop`) или при достижении лимита захвата. Новый захват требует
//! отдельного каталога. Только Linux; на других ОС — заглушка.

#[cfg(any(target_os = "linux", test))]
mod event;
#[cfg(target_os = "linux")]
mod sensor;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match sensor::run(std::env::args_os().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ow-sensor: {e:#}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("ow-sensor: только Linux (eBPF); собирайте в docker/Dockerfile.bpf");
    std::process::ExitCode::from(2)
}
