//! Загрузка, прицепление и чтение ring buffer (libbpf-rs 0.27.2).

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use libbpf_rs::{Link, MapCore, MapFlags, ObjectBuilder, RingBufferBuilder};
use serde_json::json;

use crate::event;

static OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor.bpf.o"));

/// Программы, прицепляемые к cgroup сервера, и класс, который каждая даёт.
const CGROUP_PROGS: [&str; 5] = [
    "ow_connect4",
    "ow_connect6",
    "ow_sendmsg4",
    "ow_sendmsg6",
    "ow_egress",
];
const SENSOR_CLASSES: [&str; 4] = ["connect", "udp_send", "egress_bytes", "exec"];
const GUARD_NS: u64 = 200_000_000;
const DEFAULT_MAX_SECONDS: u64 = 300;
const MAX_CAPTURE_SECONDS: u64 = 3_600;
const MAX_CAPTURE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CAPTURE_EVENTS: u64 = 100_000;

struct Args {
    cgroup: PathBuf,
    out: PathBuf,
    stop: PathBuf,
    max_seconds: u64,
    max_bytes: u64,
    max_events: u64,
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Args> {
    let (mut cgroup, mut out, mut stop) = (None, None, None);
    let mut max_seconds = DEFAULT_MAX_SECONDS;
    let mut max_bytes = MAX_CAPTURE_BYTES;
    let mut max_events = MAX_CAPTURE_EVENTS;
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .map(PathBuf::from)
                .ok_or_else(|| anyhow!("{a:?} без значения"))
        };
        match a.to_str() {
            Some("--cgroup") => cgroup = Some(val()?),
            Some("--out") => out = Some(val()?),
            Some("--stop-file") => stop = Some(val()?),
            Some("--max-seconds") => max_seconds = limit(&val()?, MAX_CAPTURE_SECONDS)?,
            Some("--max-bytes") => max_bytes = limit(&val()?, MAX_CAPTURE_BYTES)?,
            Some("--max-events") => max_events = limit(&val()?, MAX_CAPTURE_EVENTS)?,
            _ => bail!(
                "неизвестный аргумент {a:?}; usage: ow-sensor --cgroup <dir> --out <dir> [--stop-file <path>] [--max-seconds N] [--max-bytes N] [--max-events N]"
            ),
        }
    }
    let out = out.ok_or_else(|| anyhow!("нет --out"))?;
    Ok(Args {
        cgroup: cgroup.ok_or_else(|| anyhow!("нет --cgroup"))?,
        stop: stop.unwrap_or_else(|| out.join("stop")),
        out,
        max_seconds,
        max_bytes,
        max_events,
    })
}

fn limit(value: &Path, maximum: u64) -> Result<u64> {
    let parsed = value.to_str().and_then(|value| value.parse::<u64>().ok());
    match parsed {
        Some(value) if (1..=maximum).contains(&value) => Ok(value),
        _ => bail!("лимит {value:?} должен быть целым числом от 1 до {maximum}"),
    }
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: валидный указатель на timespec, CLOCK_MONOTONIC поддерживается Linux.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC)");
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn write_json(p: &Path, v: &serde_json::Value) -> Result<()> {
    let mut file = File::create_new(p)?;
    writeln!(file, "{}", serde_json::to_string_pretty(v)?)
        .with_context(|| format!("не пишется {}", p.display()))
}

fn mount_id(file: &File) -> Result<u64> {
    // SAFETY: нулевая инициализация допустима для выходной структуры statx.
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: файловый дескриптор открыт, путь NUL-terminated, stat доступен для записи.
    let rc = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stat,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("проверка ID монтирования cgroup");
    }
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        bail!("ядро не вернуло ID монтирования cgroup");
    }
    Ok(stat.stx_mnt_id)
}

fn open_cgroup(path: &Path) -> Result<(File, u64, u64)> {
    let root = Path::new("/sys/fs/cgroup").canonicalize()?;
    let path = path.canonicalize()?;
    let relative = path
        .strip_prefix(&root)
        .context("cgroup должна находиться под /sys/fs/cgroup")?;
    // cgroup.type создаётся только для cgroup, отличных от корня. Корень полного
    // дерева нужен, чтобы уровень из пути совпадал с уровнем в BPF helper.
    if !root.join("cgroup.controllers").try_exists()? || root.join("cgroup.type").try_exists()? {
        bail!("нужен корень хостового cgroup v2 в /sys/fs/cgroup");
    }
    let root_dir = File::open(&root)?;
    let directory = File::open(&path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || mount_id(&directory)? != mount_id(&root_dir)?
        || relative.as_os_str().is_empty()
    {
        bail!("нужна cgroup v2 рабочей нагрузки в хостовом дереве");
    }
    Ok((
        directory,
        metadata.ino(),
        relative.components().count() as u64,
    ))
}

struct Capture<W: Write> {
    writer: W,
    written: u64,
    bytes: u64,
    before_start: u64,
    after_stop: u64,
    coverage_stop_ns: Option<u64>,
    unparsed: u64,
    end: Option<&'static str>,
    write_error: Option<std::io::Error>,
}

impl<W: Write> Capture<W> {
    fn record(
        &mut self,
        data: &[u8],
        start: u64,
        deadline: u64,
        args: &Args,
        cgroup_id: u64,
    ) -> i32 {
        if monotonic_ns() >= deadline {
            self.end = Some("time_limit");
            return -libc::ECANCELED;
        }
        let Some(r) = event::parse(data).ok().filter(|r| r.cgroup_id != 0) else {
            self.unparsed += 1;
            return 0;
        };
        if r.ts_ns < start {
            self.before_start += 1;
            return 0;
        }
        if self.coverage_stop_ns.is_some_and(|stop| r.ts_ns > stop) {
            self.after_stop += 1;
            return 0;
        }
        let Some(mut item) = event::to_effect(&r) else {
            self.unparsed += 1;
            return 0;
        };
        item["scope_cgroup_id"] = cgroup_id.into();
        let line = item.to_string();
        let line_bytes = line.len() as u64 + 1;
        self.end = if self.written == args.max_events {
            Some("event_limit")
        } else if line_bytes > args.max_bytes - self.bytes {
            Some("byte_limit")
        } else {
            None
        };
        if self.end.is_some() {
            return -libc::ECANCELED;
        }
        if let Err(error) = writeln!(self.writer, "{line}") {
            self.write_error = Some(error);
            return -libc::EIO;
        }
        self.written += 1;
        self.bytes += line_bytes;
        0
    }
}

pub fn run(args: impl Iterator<Item = OsString>) -> Result<()> {
    let a = Rc::new(parse(args)?);
    std::fs::create_dir_all(&a.out)?;
    for name in [
        "effects.jsonl",
        "observation.json",
        "sensor-report.json",
        "ready",
    ] {
        let path = a.out.join(name);
        match path.symlink_metadata() {
            Ok(_) => bail!("выход уже существует: {}", path.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("проверка {}", path.display()));
            }
        }
    }
    // cgroup id в cgroup v2 = inode каталога (спайк S5a, C1).
    let (cg_dir, cgroup_id, level) = open_cgroup(&a.cgroup)
        .with_context(|| format!("открытие cgroup {}", a.cgroup.display()))?;

    let obj = ObjectBuilder::default()
        .open_memory(OBJ)?
        .load()
        .context("загрузка объекта eBPF")?;
    let map = |name: &str| {
        obj.maps()
            .find(|m| m.name() == name)
            .ok_or_else(|| anyhow!("нет карты {name}"))
    };
    let mut scope = [0; 16];
    scope[..8].copy_from_slice(&cgroup_id.to_ne_bytes());
    scope[8..].copy_from_slice(&level.to_ne_bytes());
    map("ow_cfg")?.update(&0u32.to_ne_bytes(), &scope, MapFlags::ANY)?;

    let mut links: Vec<Link> = Vec::new();
    for name in CGROUP_PROGS {
        let p = obj
            .progs_mut()
            .find(|p| p.name() == name)
            .ok_or_else(|| anyhow!("нет программы {name}"))?;
        links.push(
            p.attach_cgroup(cg_dir.as_raw_fd())
                .with_context(|| format!("прицепление {name}"))?,
        );
    }
    let exec = obj
        .progs_mut()
        .find(|p| p.name() == "ow_exec")
        .ok_or_else(|| anyhow!("нет программы ow_exec"))?;
    links.push(exec.attach().context("прицепление ow_exec")?);

    // Покрытие начинается, когда прицеплено всё. Событие раньше — отбрасывается и считается.
    let start = monotonic_ns();
    let deadline = start + a.max_seconds * 1_000_000_000;
    let capture = Rc::new(RefCell::new(Capture {
        writer: BufWriter::new(File::create_new(a.out.join("effects.jsonl"))?),
        written: 0,
        bytes: 0,
        before_start: 0,
        after_stop: 0,
        coverage_stop_ns: None,
        unparsed: 0,
        end: None,
        write_error: None,
    }));
    let events = map("ow_events")?;
    let mut rb = RingBufferBuilder::new();
    {
        let (capture, args) = (capture.clone(), a.clone());
        rb.add(&events, move |data| {
            capture
                .borrow_mut()
                .record(data, start, deadline, &args, cgroup_id)
        })?;
    }
    let rb = rb.build()?;
    let mut ready = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(a.out.join("ready"))?;
    writeln!(ready, "{start}")?;
    eprintln!(
        "ow-sensor: cgroup {cgroup_id} ({}), программы прицеплены, жду {}",
        a.cgroup.display(),
        a.stop.display()
    );

    let mut poll_result = Ok(());
    while monotonic_ns() < deadline && !a.stop.try_exists()? {
        poll_result = rb.poll(Duration::from_millis(100));
        if poll_result.is_err() {
            break;
        }
    }
    // Непрерывное покрытие всех классов заканчивается до первого открепления.
    let stop = monotonic_ns();
    capture.borrow_mut().coverage_stop_ns = Some(stop);
    drop(links);
    if capture.borrow().end.is_none() && stop >= deadline {
        capture.borrow_mut().end = Some("time_limit");
    }
    if capture.borrow().end.is_none() {
        poll_result = poll_result.and_then(|()| rb.consume());
    }
    let mut captured = capture.borrow_mut();
    if let Some(error) = captured.write_error.take() {
        return Err(error).context("запись журнала eBPF");
    }
    if captured.end.is_none() {
        poll_result?;
    }
    captured.writer.flush()?;

    // Снимок после открепления сохраняет все потери, в том числе возможные потери в хвосте.
    let lost = map("ow_lost")?
        .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
        .map(|v| u64::from_ne_bytes(v[..8].try_into().unwrap()))
        .unwrap_or(0);
    let Capture {
        written,
        bytes,
        before_start,
        after_stop,
        unparsed,
        ..
    } = *captured;
    let capture_end = captured.end.unwrap_or("stop_requested");
    write_json(
        &a.out.join("sensor-report.json"),
        &json!({
            "cgroup": a.cgroup, "cgroup_id": cgroup_id, "programs": CGROUP_PROGS, "exec": "tracepoint/sched/sched_process_exec",
            "events_written": written, "events_before_coverage_dropped": before_start,
            "events_after_coverage_dropped": after_stop,
            "events_unparsed": unparsed, "ringbuf_lost": lost, "event_size": event::EVENT_SIZE,
            "capture_end": capture_end, "bytes_written": bytes,
            "max_bytes": a.max_bytes, "max_events": a.max_events, "max_seconds": a.max_seconds,
        }),
    )?;
    write_json(
        &a.out.join("observation.json"),
        &json!({
            "clock": "CLOCK_MONOTONIC",
            "server_cgroup_id": cgroup_id,
            "cgroup_scope": "subtree",
            "guard_ns": GUARD_NS,
            "sensor_classes": SENSOR_CLASSES,
            "sensor_start_ns": start,
            "sensor_stop_ns": stop,
            "lost_events": lost + unparsed,
            "capture_end": capture_end,
        }),
    )?;
    eprintln!(
        "ow-sensor: записано {written}, потеряно {lost}, неразобрано {unparsed}, до покрытия {before_start}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Args {
        parse(
            ["--cgroup", "/sys/fs/cgroup/example", "--out", "unused"]
                .map(OsString::from)
                .into_iter(),
        )
        .unwrap()
    }

    fn capture() -> Capture<Vec<u8>> {
        Capture {
            writer: Vec::new(),
            written: 0,
            bytes: 0,
            before_start: 0,
            after_stop: 0,
            coverage_stop_ns: None,
            unparsed: 0,
            end: None,
            write_error: None,
        }
    }

    fn exec_event() -> [u8; event::EVENT_SIZE] {
        let mut sample = [0; event::EVENT_SIZE];
        sample[..8].copy_from_slice(&12_u64.to_le_bytes());
        sample[8..16].copy_from_slice(&101_u64.to_le_bytes());
        sample[24..28].copy_from_slice(&4_u32.to_le_bytes());
        sample
    }

    #[test]
    fn draining_keeps_events_through_the_shared_coverage_boundary() {
        let args = limits();
        let mut sample = exec_event();
        let mut recording = capture();
        recording.coverage_stop_ns = Some(12);

        assert_eq!(recording.record(&sample, 12, u64::MAX, &args, 100), 0);
        sample[..8].copy_from_slice(&13_u64.to_le_bytes());
        assert_eq!(recording.record(&sample, 12, u64::MAX, &args, 100), 0);

        assert_eq!(recording.written, 1);
        assert_eq!(recording.after_stop, 1);
        assert_eq!(recording.unparsed, 0);
        let item: serde_json::Value = serde_json::from_slice(&recording.writer).unwrap();
        assert_eq!(item["ts_ns"], 12);
    }

    #[test]
    fn byte_limit_does_not_write_a_partial_record() {
        let mut args = limits();
        let sample = exec_event();
        let mut reference = capture();
        assert_eq!(reference.record(&sample, 0, u64::MAX, &args, 100), 0);
        args.max_bytes = reference.bytes;
        let mut recording = capture();
        assert_eq!(recording.record(&sample, 0, u64::MAX, &args, 100), 0);
        assert_eq!(
            recording.record(&sample, 0, u64::MAX, &args, 100),
            -libc::ECANCELED
        );
        assert_eq!(recording.end, Some("byte_limit"));
        let item: serde_json::Value = serde_json::from_slice(&recording.writer).unwrap();
        assert_eq!(item["cgroup_id"], 101);
        assert_eq!(item["scope_cgroup_id"], 100);
    }

    #[test]
    fn event_and_time_limits_stop_capture() {
        let mut args = limits();
        args.max_events = 1;
        let sample = exec_event();
        let mut recording = capture();
        assert_eq!(recording.record(&sample, 0, u64::MAX, &args, 100), 0);
        assert_eq!(
            recording.record(&sample, 0, u64::MAX, &args, 100),
            -libc::ECANCELED
        );
        assert_eq!(recording.end, Some("event_limit"));

        let mut recording = capture();
        assert_eq!(
            recording.record(&sample, 0, 0, &args, 100),
            -libc::ECANCELED
        );
        assert_eq!(recording.end, Some("time_limit"));
        assert!(recording.writer.is_empty());
    }
}
