//! Событие из ring buffer → `Effect` в формате `ow-core` (`vantage = ebpf`).
//! Раскладка `struct ow_event` из `bpf/sensor.bpf.c`: 208 байт, без внутренних дыр.

use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const EVENT_SIZE: usize = 208;

const CONNECT: u32 = 1;
const UDP_SEND: u32 = 2;
const EGRESS: u32 = 3;
const EXEC: u32 = 4;

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub ts_ns: u64,
    pub cgroup_id: u64,
    pub cookie: u64,
    pub kind: u32,
    pub pid: u32,
    pub family: u32,
    pub proto: u32,
    pub bytes: u32,
    pub dport: u16,
    pub daddr: [u8; 16],
    pub comm: String,
    pub filename: String,
}

pub fn parse(b: &[u8]) -> Result<Raw, String> {
    if b.len() < EVENT_SIZE {
        return Err(format!("событие {} байт, ожидалось {EVENT_SIZE}", b.len()));
    }
    Ok(Raw {
        ts_ns: u64_at(b, 0),
        cgroup_id: u64_at(b, 8),
        cookie: u64_at(b, 16),
        kind: u32_at(b, 24),
        pid: u32_at(b, 28),
        family: u32_at(b, 32),
        proto: u32_at(b, 36),
        bytes: u32_at(b, 40),
        dport: u16_at(b, 44),
        daddr: b[48..64].try_into().unwrap(),
        comm: cstr(&b[64..80]),
        filename: cstr(&b[80..208]),
    })
}

fn ip(r: &Raw) -> Option<IpAddr> {
    match r.family {
        2 => Some(IpAddr::V4(Ipv4Addr::new(
            r.daddr[0], r.daddr[1], r.daddr[2], r.daddr[3],
        ))),
        10 => Some(IpAddr::V6(Ipv6Addr::from(r.daddr)).to_canonical()),
        _ => None,
    }
}

/// `Effect` для `ow-core`. `None` — событие не сетевое и не exec (не должно случаться).
pub fn to_effect(r: &Raw) -> Option<Value> {
    let class = match r.kind {
        CONNECT => "connect",
        UDP_SEND => "udp_send",
        EGRESS => "egress_bytes",
        EXEC => "exec",
        _ => return None,
    };
    let mut e =
        json!({"vantage": "ebpf", "class": class, "ts_ns": r.ts_ns, "cgroup_id": r.cgroup_id});
    let o = e.as_object_mut().unwrap();
    if r.kind == EXEC {
        o.insert("filename".into(), r.filename.clone().into());
    } else {
        if r.cookie != 0 {
            o.insert("socket_cookie".into(), r.cookie.into());
        }
        let proto = match r.proto {
            6 => Some("tcp"),
            17 => Some("udp"),
            _ => None,
        };
        if let (Some(ip), Some(proto)) = (ip(r), proto) {
            o.insert(
                "dst".into(),
                json!({"ip": ip.to_string(), "port": r.dport, "proto": proto}),
            );
        }
        if r.kind == EGRESS {
            o.insert("bytes".into(), r.bytes.into());
        }
    }
    if r.pid != 0 {
        o.insert("pid".into(), r.pid.into());
    }
    if !r.comm.is_empty() {
        o.insert("comm".into(), r.comm.clone().into());
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_bytes(kind: u32, family: u32, proto: u32, daddr: &[u8], dport: u16) -> Vec<u8> {
        let mut b = vec![0u8; EVENT_SIZE];
        b[0..8].copy_from_slice(&5_000u64.to_le_bytes());
        b[8..16].copy_from_slice(&31498u64.to_le_bytes());
        b[16..24].copy_from_slice(&4097u64.to_le_bytes());
        b[24..28].copy_from_slice(&kind.to_le_bytes());
        b[28..32].copy_from_slice(&42u32.to_le_bytes());
        b[32..36].copy_from_slice(&family.to_le_bytes());
        b[36..40].copy_from_slice(&proto.to_le_bytes());
        b[40..44].copy_from_slice(&33u32.to_le_bytes());
        b[44..46].copy_from_slice(&dport.to_le_bytes());
        b[48..48 + daddr.len()].copy_from_slice(daddr);
        b[64..67].copy_from_slice(b"cat");
        b[80..87].copy_from_slice(b"/bin/sh");
        b
    }

    #[test]
    fn connect4_becomes_ow_core_effect() {
        let r = parse(&raw_bytes(CONNECT, 2, 6, &[10, 88, 0, 20], 9000)).unwrap();
        let e = to_effect(&r).unwrap();
        assert_eq!(
            e,
            json!({"vantage":"ebpf","class":"connect","ts_ns":5000,"cgroup_id":31498,"socket_cookie":4097,
                   "dst":{"ip":"10.88.0.20","port":9000,"proto":"tcp"},"pid":42,"comm":"cat"})
        );
    }

    #[test]
    fn v4_mapped_v6_is_canonical_and_egress_has_bytes() {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..].copy_from_slice(&[10, 88, 0, 10]);
        let e = to_effect(&parse(&raw_bytes(EGRESS, 10, 6, &a, 443)).unwrap()).unwrap();
        assert_eq!(e["dst"]["ip"], "10.88.0.10");
        assert_eq!(e["bytes"], 33);
        assert_eq!(e["class"], "egress_bytes");
    }

    #[test]
    fn exec_has_filename_no_socket_fields() {
        let e = to_effect(&parse(&raw_bytes(EXEC, 0, 0, &[], 0)).unwrap()).unwrap();
        assert_eq!(e["filename"], "/bin/sh");
        assert!(e.get("socket_cookie").is_none() && e.get("dst").is_none());
    }

    #[test]
    fn short_or_unknown_event_is_rejected() {
        assert!(parse(&[0u8; 10]).is_err());
        assert!(to_effect(&parse(&raw_bytes(99, 2, 6, &[1, 2, 3, 4], 1)).unwrap()).is_none());
    }
}
