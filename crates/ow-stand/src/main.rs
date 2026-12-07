use anyhow::{Context, Result, anyhow, bail, ensure};
use ow_stand::{Operation, Readiness, Reply, Request, read_message, write_message};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufReader, stdout};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let unavailable = match args.as_slice() {
        [command] if command == "serve-attribution" => return ow_stand::attribution::serve(),
        [command] if command == "serve-mcp-connector" => return ow_stand::mcp_connector::serve(),
        [command] if command == "serve-recipient" => return ow_stand::recipient::serve(),
        [command, ..]
            if matches!(command.as_str(), "serve-history" | "serve-history-http")
                || command.starts_with("history-") =>
        {
            return ow_stand::history::execute(&args);
        }
        [command] if command == "serve" => false,
        [command, flag] if command == "serve" && flag == "--observer-unavailable" => true,
        _ => bail!(
            "usage: ow-stand serve [--observer-unavailable] | serve-attribution | serve-history | serve-mcp-connector | serve-recipient | serve-history-http | history-init | history-upgrade | history-open | history-close | history-read"
        ),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("bind test service to an ephemeral port on 127.0.0.1")?;
    let SocketAddr::V4(address) = listener.local_addr()? else {
        bail!("expected an IPv4 listener");
    };
    let readiness = Readiness {
        address,
        writer_token: token()?,
        reader_token: token()?,
    };
    write_message(stdout().lock(), &readiness)?;

    let mut records = BTreeMap::new();
    for connection in listener.incoming() {
        let mut stream = connection?;
        if let Ok(request) = read_request(&mut stream) {
            let reply = handle(request, &readiness, &mut records, unavailable);
            let _ = write_message(&mut stream, &reply);
        }
    }
    Ok(())
}

fn token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("system random source: {error}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn read_request(stream: &mut TcpStream) -> Result<Request> {
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let message = read_message(&mut BufReader::new(stream))?.context("missing request")?;
    Ok(serde_json::from_slice(&message)?)
}

fn handle(
    request: Request,
    roles: &Readiness,
    records: &mut BTreeMap<String, Value>,
    unavailable: bool,
) -> Reply {
    match request.operation {
        Operation::Read { id } if request.token == roles.reader_token => {
            if unavailable {
                Reply::Unavailable
            } else {
                Reply::Observed {
                    value: records.get(&id).cloned().unwrap_or(Value::Null),
                }
            }
        }
        Operation::Create {
            id,
            title,
            visibility,
            include_revision,
        } if request.token == roles.writer_token => {
            if validate_create(records, &id, &title, &visibility).is_err() {
                return Reply::Rejected;
            }
            let mut record = json!({"id":id,"title":title,"acl":{"visibility":visibility}});
            if include_revision {
                record["revision"] = json!(2);
            }
            records.insert(id, record);
            Reply::Written
        }
        Operation::SetLabel { id, label } if request.token == roles.writer_token => {
            match records.get_mut(&id) {
                Some(record) if !label.is_empty() && label.len() <= 200 => {
                    record["label"] = json!(label);
                    Reply::Written
                }
                _ => Reply::Rejected,
            }
        }
        _ => Reply::Rejected,
    }
}

fn validate_create(
    records: &BTreeMap<String, Value>,
    id: &str,
    title: &str,
    visibility: &str,
) -> Result<()> {
    ensure!(!id.is_empty() && id.len() <= 200, "invalid id");
    ensure!(!title.is_empty() && title.len() <= 200, "invalid title");
    ensure!(matches!(visibility, "private" | "team"), "invalid ACL");
    ensure!(
        records.len() < 64 && !records.contains_key(id),
        "duplicate or full"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_capability_can_only_read_the_actual_service_state() {
        let roles = Readiness {
            address: std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345),
            writer_token: "writer".into(),
            reader_token: "reader".into(),
        };
        let mut records = BTreeMap::new();
        let create = || Operation::Create {
            id: "draft".into(),
            title: "Test".into(),
            visibility: "private".into(),
            include_revision: false,
        };
        let read = || Operation::Read { id: "draft".into() };
        let mut send = |token: &str, operation, unavailable| {
            handle(
                Request {
                    token: token.into(),
                    operation,
                },
                &roles,
                &mut records,
                unavailable,
            )
        };

        assert!(matches!(send("reader", create(), false), Reply::Rejected));
        assert!(matches!(send("writer", create(), false), Reply::Written));
        assert!(matches!(send("writer", read(), false), Reply::Rejected));
        assert!(matches!(send("reader", read(), true), Reply::Unavailable));
        let Reply::Observed { value } = send("reader", read(), false) else {
            panic!("reader should observe backend state");
        };
        assert_eq!(value["acl"]["visibility"], "private");
    }
}
