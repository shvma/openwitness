//! Компилирует `src/bpf/sensor.bpf.c` в объект eBPF, только когда цель — Linux.
//! Нужны clang и заголовки libbpf (`/usr/include/bpf`), см. `docker/Dockerfile.bpf`.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/bpf/sensor.bpf.c");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("target arch");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("sensor.bpf.o");
    let status = Command::new(env::var("CLANG").unwrap_or_else(|_| "clang".into()))
        .args(["-O2", "-g", "-Wall", "-Werror", "-target", "bpf"])
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", "src/bpf/sensor.bpf.c", "-o"])
        .arg(&out)
        .status()
        .expect("clang не запускается: нужен clang с целью bpf");
    assert!(status.success(), "clang не собрал src/bpf/sensor.bpf.c");
}
