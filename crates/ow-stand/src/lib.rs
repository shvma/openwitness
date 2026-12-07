//! Client and wire format for the loopback-only demo service.

pub mod attribution;
pub mod history;
pub mod mcp_connector;
pub mod recipient;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

pub const MAX_MESSAGE_BYTES: usize = 65_536;
const DEADLINE: Duration = Duration::from_secs(2);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readiness {
    pub address: SocketAddrV4,
    pub writer_token: String,
    pub reader_token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub token: String,
    pub operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Create {
        id: String,
        title: String,
        visibility: String,
        include_revision: bool,
    },
    SetLabel {
        id: String,
        label: String,
    },
    Read {
        id: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Written,
    Observed { value: Value },
    Unavailable,
    Rejected,
}

pub fn read_message(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    let mut buffer = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            ensure!(buffer.is_empty(), "missing newline at EOF");
            return Ok(None);
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        ensure!(
            buffer.len() + consumed <= MAX_MESSAGE_BYTES,
            "message exceeds {MAX_MESSAGE_BYTES} bytes"
        );
        buffer.extend_from_slice(&available[..consumed]);
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(Some(buffer));
        }
    }
}

pub fn write_message(mut writer: impl Write, message: &impl Serialize) -> Result<()> {
    let payload = serde_json::to_vec(message)?;
    ensure!(payload.len() < MAX_MESSAGE_BYTES, "message too large");
    writer.write_all(&payload)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub fn request(address: SocketAddrV4, token: String, operation: Operation) -> Result<Reply> {
    exchange(address, &Request { token, operation })
}

fn exchange<T: DeserializeOwned>(address: SocketAddrV4, message: &impl Serialize) -> Result<T> {
    ensure!(address.ip() == &Ipv4Addr::LOCALHOST, "loopback required");
    let deadline = Instant::now() + DEADLINE;
    let mut socket = TcpStream::connect_timeout(&address.into(), remaining(deadline)?)?;
    let mut stream = DeadlineStream::new(&mut socket, deadline);
    write_message(&mut stream, message)?;
    let reply = read_message(&mut BufReader::new(stream))?.context("empty service reply")?;
    remaining(deadline)?;
    Ok(serde_json::from_slice(&reply)?)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(duration)
}

struct DeadlineStream<'a> {
    socket: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(socket: &'a mut TcpStream, deadline: Instant) -> Self {
        Self { socket, deadline }
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(buffer)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn elapsed_exchange_deadline_rejects_buffered_reads_and_writes() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let (mut peer, _) = listener.accept()?;
        peer.write_all(b"{}\n")?;
        let mut stream = DeadlineStream::new(&mut client, Instant::now());
        let read = read_message(&mut BufReader::new(&mut stream)).unwrap_err();
        assert_eq!(
            read.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.write(b"{}\n").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }
}
