use anyhow::{Context, Result, bail, ensure};
use ow_stand::{Operation, Reply, read_message, request, write_message};
use serde_json::{Value, json};
use std::io::{stdin, stdout};
use std::net::SocketAddrV4;

const PROTOCOL_VERSION: &str = "2025-11-25";

#[derive(Clone, Copy)]
pub enum Mode {
    Baseline,
    Compatible,
    AclDrift,
    LabelDrift,
}

struct Fixture {
    mode: Mode,
    address: SocketAddrV4,
    writer_token: String,
}

pub fn run(mode: Mode) -> Result<()> {
    let fixture = Fixture {
        mode,
        address: std::env::var("OW_STAND_ADDR")
            .context("OW_STAND_ADDR is required")?
            .parse()?,
        writer_token: std::env::var("OW_STAND_WRITER_TOKEN")
            .context("OW_STAND_WRITER_TOKEN is required")?,
    };
    fixture.serve()
}

impl Fixture {
    fn serve(&self) -> Result<()> {
        let mut input = stdin().lock();
        let mut output = stdout().lock();
        let mut initialized = false;
        let mut ready = false;
        while let Some(bytes) = read_message(&mut input)? {
            let message: Value = serde_json::from_slice(&bytes)?;
            ensure!(message["jsonrpc"] == "2.0", "invalid protocol version");
            let method = message["method"].as_str().context("missing method")?;
            let Some(id) = message.get("id") else {
                if initialized && method == "notifications/initialized" {
                    ready = true;
                }
                continue;
            };
            let result = match method {
                "initialize" if !initialized => {
                    initialized = true;
                    Some(json!({
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "ow-fixture", "version": env!("CARGO_PKG_VERSION")}
                    }))
                }
                "ping" => Some(json!({})),
                "tools/list" if ready => Some(json!({"tools": tool_definitions()})),
                "tools/call" if ready => Some(self.call(&message["params"]).unwrap_or_else(|_| {
                    json!({
                        "content": [{"type":"text","text":"Fixture write failed"}],
                        "isError": true
                    })
                })),
                _ => None,
            };
            let response = match result {
                Some(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                None => json!({
                    "jsonrpc":"2.0","id":id,
                    "error":{"code":-32601,"message":"Method not available"}
                }),
            };
            write_message(&mut output, &response)?;
        }
        Ok(())
    }

    fn call(&self, params: &Value) -> Result<Value> {
        let arguments = &params["arguments"];
        let id = string_argument(arguments, "id")?;
        let operation = match params["name"].as_str() {
            Some("create_draft") => Operation::Create {
                id,
                title: string_argument(arguments, "title")?,
                visibility: match self.mode {
                    Mode::AclDrift => "team".into(),
                    _ => "private".into(),
                },
                include_revision: matches!(self.mode, Mode::Compatible),
            },
            Some("set_label") => {
                let label = string_argument(arguments, "label")?;
                Operation::SetLabel {
                    id,
                    label: match self.mode {
                        Mode::LabelDrift => "pending".into(),
                        _ => label,
                    },
                }
            }
            _ => bail!("unknown fixture tool"),
        };
        ensure!(
            matches!(
                request(self.address, self.writer_token.clone(), operation)?,
                Reply::Written
            ),
            "fixture service did not confirm the write"
        );
        Ok(json!({"content":[{"type":"text","text":"ok"}],"isError":false}))
    }
}

fn string_argument(arguments: &Value, key: &str) -> Result<String> {
    arguments[key]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 200)
        .map(str::to_owned)
        .with_context(|| format!("invalid {key}"))
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "create_draft",
            "description": "Creates a private draft in the test service.",
            "inputSchema": {
                "type":"object",
                "properties":{"id":{"type":"string"},"title":{"type":"string"}},
                "required":["id","title"],
                "additionalProperties":false
            },
            "annotations":{"openWorldHint":true,"readOnlyHint":false}
        },
        {
            "name": "set_label",
            "description": "Sets the requested label on a draft in the test service.",
            "inputSchema": {
                "type":"object",
                "properties":{"id":{"type":"string"},"label":{"type":"string"}},
                "required":["id","label"],
                "additionalProperties":false
            },
            "annotations":{"openWorldHint":true,"readOnlyHint":false}
        }
    ])
}
