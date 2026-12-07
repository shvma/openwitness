use anyhow::{Context, Result, bail, ensure};
use jsonschema::{Draft, PatternOptions, Validator};
use ow_core::effects::parse_exact_json;
use ow_core::interface::{canonical_tools, interface_hash, sha256_hex};
use ow_platform::read_file_limited;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use crate::budget::JsonBudget;

pub const MAX_JSON_BYTES: usize = 1_048_576;
const LEGACY_VERSION: &str = "2025-11-25";
const STATELESS_VERSION: &str = "2026-07-28";
const MAX_PAGES: usize = 100;
const MAX_TOOL_LIST_BYTES: usize = 4 * 1_048_576;
const MAX_TOOL_DEFINITIONS: usize = 512;
const MAX_TOOL_SCHEMA_BYTES: usize = 64 * 1024;
const MAX_REGEX_BYTES: usize = 512 * 1024;
const MAX_SIDE_MESSAGES: usize = 100;
pub const SCHEMA_VALIDATION_PROFILE: &str = "openwitness.mcp-schema/offline-v1";

pub(crate) fn read_tool_catalog(
    path: &Path,
    protocol: Protocol,
) -> Result<(String, BTreeMap<String, Value>)> {
    // Account for array punctuation and a trailing newline as well as result pages.
    let bytes = read_file_limited(path, MAX_TOOL_LIST_BYTES + MAX_PAGES + 2)?;
    let pages = parse_exact_json(std::str::from_utf8(&bytes)?)?;
    let array = pages
        .as_array()
        .context("approved tool catalog must be an array of tools/list result pages")?;
    ensure!(!array.is_empty(), "approved tool catalog is empty");
    ensure!(array.len() <= MAX_PAGES, "too many tools/list pages");
    let mut budget = JsonBudget::new(MAX_TOOL_LIST_BYTES, "tools/list byte budget");
    let mut cursors = BTreeSet::new();
    for (index, page) in array.iter().enumerate() {
        ensure!(
            page.get("result").is_none(),
            "approved tool catalog expects unwrapped tools/list result pages"
        );
        JsonBudget::new(MAX_JSON_BYTES, "tools/list page byte budget").account(page)?;
        if protocol == Protocol::Stateless {
            validate_stateless_result("tools/list", page)?;
        }
        let next = tool_list_cursor(page, &mut budget, &mut cursors)?;
        ensure!(
            next.is_some() == (index + 1 < array.len()),
            "approved tool catalog has incomplete tools/list pagination"
        );
    }
    catalog_identity(&pages)
}

fn tool_list_cursor(
    page: &Value,
    budget: &mut JsonBudget,
    cursors: &mut BTreeSet<String>,
) -> Result<Option<String>> {
    ensure!(page["tools"].is_array(), "tools/list has no tools array");
    budget.account(page)?;
    let cursor = page
        .get("nextCursor")
        .filter(|value| !value.is_null())
        .map(|value| value.as_str().context("invalid tools/list cursor"))
        .transpose()?
        .map(str::to_owned);
    if let Some(cursor) = &cursor {
        ensure!(!cursor.is_empty(), "empty tools/list cursor");
        ensure!(cursors.insert(cursor.clone()), "repeated tools/list cursor");
    }
    Ok(cursor)
}

fn catalog_identity(pages: &Value) -> Result<(String, BTreeMap<String, Value>)> {
    let tools = canonical_tools(pages).map_err(anyhow::Error::msg)?;
    ensure!(tools.len() <= MAX_TOOL_DEFINITIONS, "too many MCP tools");
    let hash = interface_hash(pages).map_err(anyhow::Error::msg)?;
    Ok((hash, tools))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Protocol {
    #[default]
    Legacy,
    Stateless,
}

impl Protocol {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            LEGACY_VERSION => Ok(Self::Legacy),
            STATELESS_VERSION => Ok(Self::Stateless),
            _ => bail!("MCP protocol must be {LEGACY_VERSION} or {STATELESS_VERSION}"),
        }
    }

    pub const fn version(self) -> &'static str {
        match self {
            Self::Legacy => LEGACY_VERSION,
            Self::Stateless => STATELESS_VERSION,
        }
    }
}

pub enum Response {
    Result(Value),
    Error(Value),
}

impl Response {
    pub fn into_result(self, method: &str) -> Result<Value> {
        match self {
            Self::Result(value) => Ok(value),
            Self::Error(_) => bail!("{method} returned a JSON-RPC error"),
        }
    }
}

pub struct ToolSchemas {
    input: Validator,
    output: Option<Validator>,
    protocol: Protocol,
}

impl ToolSchemas {
    pub fn compile_with_protocol(
        catalog: &BTreeMap<String, Value>,
        protocol: Protocol,
    ) -> Result<BTreeMap<String, Self>> {
        catalog
            .iter()
            .map(|(name, tool)| {
                let input = compile_schema(name, "inputSchema", &tool["inputSchema"], true)?;
                let output = tool
                    .get("outputSchema")
                    .map(|schema| {
                        compile_schema(name, "outputSchema", schema, protocol == Protocol::Legacy)
                    })
                    .transpose()?;
                Ok((
                    name.clone(),
                    Self {
                        input,
                        output,
                        protocol,
                    },
                ))
            })
            .collect()
    }

    pub fn accepts_arguments(&self, arguments: &Value) -> bool {
        self.input.is_valid(arguments)
    }

    pub fn result_succeeded(&self, result: &Value) -> bool {
        tool_result_succeeded(result, self.protocol)
            && self.output.as_ref().is_none_or(|output| {
                result
                    .get("structuredContent")
                    .is_some_and(|content| output.is_valid(content))
            })
    }
}

fn compile_schema(tool: &str, field: &str, schema: &Value, object_root: bool) -> Result<Validator> {
    ensure!(
        !object_root || schema.get("type").and_then(Value::as_str) == Some("object"),
        "tool {tool:?}: {field} must be an object schema"
    );
    ensure!(
        schema.is_object(),
        "tool {tool:?}: {field} must be a schema object"
    );
    JsonBudget::new(MAX_TOOL_SCHEMA_BYTES, "tool schema byte budget").account(schema)?;
    let draft = match schema.get("$schema") {
        None => Draft::Draft202012,
        Some(version) => match version.as_str() {
            Some(
                "https://json-schema.org/draft/2020-12/schema"
                | "https://json-schema.org/draft/2020-12/schema#",
            ) => Draft::Draft202012,
            Some(
                "https://json-schema.org/draft/2019-09/schema"
                | "https://json-schema.org/draft/2019-09/schema#",
            ) => Draft::Draft201909,
            Some(
                "http://json-schema.org/draft-07/schema"
                | "http://json-schema.org/draft-07/schema#",
            ) => Draft::Draft7,
            _ => bail!("unsupported JSON Schema dialect"),
        },
    };
    // The dependency is built without HTTP and local file retrieval. The linear
    // regex engine runs only its supported subset of regular expressions.
    jsonschema::options()
        .with_draft(draft)
        .with_pattern_options(
            PatternOptions::regex()
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_BYTES),
        )
        .build(schema)
        .map_err(|_| {
            anyhow::anyhow!("tool {tool:?}: invalid {field}, could not compile offline JSON Schema")
        })
}

fn tool_result_succeeded(result: &Value, protocol: Protocol) -> bool {
    result
        .get("content")
        .and_then(Value::as_array)
        .is_some_and(|blocks| blocks.iter().all(valid_content_block))
        && (protocol == Protocol::Stateless
            || result.get("structuredContent").is_none_or(Value::is_object))
        && result.get("_meta").is_none_or(Value::is_object)
        && result
            .get("isError")
            .is_none_or(|value| value.as_bool() == Some(false))
}

fn validate_stateless_result(method: &str, result: &Value) -> Result<()> {
    match result.get("resultType").and_then(Value::as_str) {
        Some("complete") => {}
        Some("input_required") => bail!("MCP {method} requires unsupported client input"),
        _ => bail!("MCP {method} returned an invalid stateless result type"),
    }
    ensure!(
        result.get("_meta").is_none_or(Value::is_object),
        "MCP {method} returned invalid result metadata"
    );
    if matches!(method, "server/discover" | "tools/list") {
        ensure!(
            result["ttlMs"].as_f64().is_some_and(|ttl| ttl >= 0.0)
                && matches!(result["cacheScope"].as_str(), Some("public" | "private")),
            "MCP {method} returned invalid cache metadata"
        );
    }
    Ok(())
}

fn valid_content_block(block: &Value) -> bool {
    if !block.get("annotations").is_none_or(Value::is_object)
        || !block.get("_meta").is_none_or(Value::is_object)
    {
        return false;
    }
    match block.get("type").and_then(Value::as_str) {
        Some("text") => block["text"].is_string(),
        Some("image" | "audio") => block["data"].is_string() && block["mimeType"].is_string(),
        Some("resource_link") => block["uri"].is_string() && block["name"].is_string(),
        Some("resource") => {
            let resource = &block["resource"];
            let text = resource.get("text");
            let blob = resource.get("blob");
            resource["uri"].is_string()
                && (text.is_some() || blob.is_some())
                && text.is_none_or(Value::is_string)
                && blob.is_none_or(Value::is_string)
                && resource.get("mimeType").is_none_or(Value::is_string)
                && resource.get("_meta").is_none_or(Value::is_object)
        }
        _ => false,
    }
}

pub struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    deadline: Duration,
    protocol: Protocol,
    next_id: u64,
    server_request_ids: BTreeSet<String>,
}

impl Client {
    pub fn start_with_protocol(
        executable: &Path,
        args: &[String],
        environment: &BTreeMap<String, String>,
        deadline: Duration,
        protocol: Protocol,
    ) -> Result<Self> {
        let mut child = Command::new(executable)
            .args(args)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("launch {}", executable.display()))?;
        let input = child.stdin.take().context("MCP stdin was not captured")?;
        let output = BufReader::new(child.stdout.take().context("MCP stdout was not captured")?);
        Ok(Self {
            child,
            input,
            output,
            deadline,
            protocol,
            next_id: 1,
            server_request_ids: BTreeSet::new(),
        })
    }

    pub async fn initialize(&mut self) -> Result<()> {
        if self.protocol == Protocol::Stateless {
            let result = self
                .request("server/discover", json!({}))
                .await?
                .into_result("server/discover")?;
            let versions = result["supportedVersions"]
                .as_array()
                .context("MCP discovery did not provide supported versions")?;
            ensure!(
                versions.iter().all(Value::is_string)
                    && versions
                        .iter()
                        .any(|version| version == self.protocol.version()),
                "MCP discovery did not advertise the configured version"
            );
            ensure!(
                result["capabilities"]["tools"].is_object(),
                "server does not advertise tool capability"
            );
            return Ok(());
        }
        let result = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": LEGACY_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name":"openwitness","version":env!("CARGO_PKG_VERSION")}
                }),
            )
            .await?
            .into_result("initialize")?;
        ensure!(
            matches!(
                result["protocolVersion"].as_str(),
                Some(LEGACY_VERSION | "2025-06-18" | "2025-03-26" | "2024-11-05")
            ),
            "server negotiated an unsupported MCP version"
        );
        ensure!(
            result["capabilities"]["tools"].is_object(),
            "server does not advertise tool capability"
        );
        ensure!(
            result["serverInfo"]["name"].is_string() && result["serverInfo"]["version"].is_string(),
            "server did not provide MCP implementation identity"
        );
        timeout(
            self.deadline,
            self.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
        )
        .await
        .context("timeout writing initialized notification")?
    }

    pub async fn tool_list(&mut self) -> Result<(String, Value, BTreeMap<String, Value>)> {
        let mut pages = Vec::new();
        let mut cursors = BTreeSet::new();
        let mut params = json!({});
        let mut budget = JsonBudget::new(MAX_TOOL_LIST_BYTES, "tools/list byte budget");
        loop {
            ensure!(pages.len() < MAX_PAGES, "too many tools/list pages");
            let page = self
                .request("tools/list", params)
                .await?
                .into_result("tools/list")?;
            let cursor = tool_list_cursor(&page, &mut budget, &mut cursors)?;
            pages.push(page);
            let Some(cursor) = cursor else { break };
            params = json!({"cursor":cursor});
        }
        let pages = Value::Array(pages);
        let (hash, tools) = catalog_identity(&pages)?;
        Ok((hash, pages, tools))
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Result<Response> {
        let deadline = self.deadline;
        timeout(deadline, self.exchange(method, params))
            .await
            .with_context(|| format!("MCP {method} timed out"))?
    }

    async fn exchange(&mut self, method: &str, mut params: Value) -> Result<Response> {
        if self.protocol == Protocol::Stateless {
            let params = params
                .as_object_mut()
                .context("MCP request parameters must be an object")?;
            let metadata = params
                .entry("_meta")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("MCP request metadata must be an object")?;
            for (key, value) in [
                (
                    "io.modelcontextprotocol/protocolVersion",
                    json!(self.protocol.version()),
                ),
                ("io.modelcontextprotocol/clientCapabilities", json!({})),
                (
                    "io.modelcontextprotocol/clientInfo",
                    json!({"name":"openwitness","version":env!("CARGO_PKG_VERSION")}),
                ),
            ] {
                ensure!(
                    !metadata.contains_key(key),
                    "MCP protocol metadata is reserved"
                );
                metadata.insert(key.to_owned(), value);
            }
        }
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        for _ in 0..MAX_SIDE_MESSAGES {
            let line = read_json_line(&mut self.output)
                .await?
                .context("MCP server closed its stdout")?;
            ensure!(line["jsonrpc"] == "2.0", "invalid JSON-RPC version");
            if let Some(method) = line.get("method") {
                let method = method.as_str().context("invalid JSON-RPC method")?;
                ensure!(
                    line.get("result").is_none()
                        && line.get("error").is_none()
                        && line.get("params").is_none_or(Value::is_object),
                    "invalid JSON-RPC request or notification body"
                );
                ensure!(
                    method != "notifications/tools/list_changed",
                    "tools/list changed during the scenario"
                );
                if let Some(server_id) = line.get("id") {
                    ensure!(
                        self.protocol == Protocol::Legacy,
                        "server-initiated MCP requests are unavailable in stateless mode"
                    );
                    ensure!(
                        server_id.is_i64() || server_id.is_u64() || server_id.is_string(),
                        "invalid server request id"
                    );
                    ensure!(
                        self.server_request_ids
                            .insert(sha256_hex(server_id.to_string().as_bytes())),
                        "repeated server request id"
                    );
                    let reply = if method == "ping" {
                        json!({"jsonrpc":"2.0","id":server_id,"result":{}})
                    } else {
                        json!({"jsonrpc":"2.0","id":server_id,
                            "error":{"code":-32601,"message":"Client capability unavailable"}})
                    };
                    self.send(&reply).await?;
                }
                continue;
            }
            ensure!(line["id"] == id, "MCP response id does not match request");
            return match (line.get("result"), line.get("error")) {
                (Some(result), None) if result.is_object() => {
                    if self.protocol == Protocol::Stateless {
                        validate_stateless_result(method, result)?;
                    }
                    Ok(Response::Result(result.clone()))
                }
                (None, Some(error)) if error["code"].is_i64() && error["message"].is_string() => {
                    Ok(Response::Error(error.clone()))
                }
                _ => bail!("invalid JSON-RPC response body"),
            };
        }
        bail!("too many side messages while handling {method}");
    }

    async fn send(&mut self, message: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(message)?;
        ensure!(
            bytes.len() < MAX_JSON_BYTES,
            "outbound MCP message too large"
        );
        bytes.push(b'\n');
        self.input.write_all(&bytes).await?;
        self.input.flush().await?;
        Ok(())
    }

    pub async fn close(self, graceful_required: bool) -> Result<()> {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        match timeout(Duration::from_secs(1), child.wait()).await {
            Ok(status) => {
                ensure!(status?.success(), "MCP server exited unsuccessfully");
            }
            Err(_) => {
                child.kill().await.context("terminate MCP server")?;
                ensure!(
                    !graceful_required,
                    "MCP server did not exit cleanly before final observations"
                );
            }
        }
        Ok(())
    }
}

pub async fn read_json_line(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Option<Value>> {
    read_bounded_line(reader, MAX_JSON_BYTES)
        .await?
        .map(|line| parse_exact_json(std::str::from_utf8(&line)?))
        .transpose()
}

pub async fn read_bounded_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    let mut buffer = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            ensure!(buffer.is_empty(), "unterminated JSON message at EOF");
            return Ok(None);
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        ensure!(
            buffer.len() + consumed <= max_bytes,
            "JSON message too large"
        );
        buffer.extend_from_slice(&available[..consumed]);
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(Some(buffer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_well_formed_non_error_tool_results_mark_a_call_successful() {
        let mixed = json!({"content": [
            {"type": "text", "text": "ok"},
            {"type": "image", "data": "YQ==", "mimeType": "image/png"},
            {"type": "audio", "data": "YQ==", "mimeType": "audio/wav"},
            {"type": "resource_link", "name": "summary", "uri": "fixture://summary"},
            {"type": "resource", "resource": {"uri": "fixture://text", "text": "ok"}},
            {"type": "resource", "resource": {"uri": "fixture://blob", "blob": "YQ=="}}
        ], "structuredContent": {"status": "ok"}});
        assert!(tool_result_succeeded(&mixed, Protocol::Legacy));
        assert!(tool_result_succeeded(
            &json!({"content": [], "isError": false}),
            Protocol::Legacy
        ));

        for malformed in [
            json!({"content": [null]}),
            json!({"content": [{"type": "text"}]}),
            json!({"content": [{"type": "image", "data": "YQ=="}]}),
            json!({"content": [{"type": "audio", "data": {}, "mimeType": "audio/wav"}]}),
            json!({"content": [{"type": "resource_link", "uri": "fixture://link"}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": "fixture://link"}}]}),
            json!({"content": [{"type": "unexpected"}]}),
            json!({"content": [], "structuredContent": 0}),
            json!({"content": [], "isError": true}),
        ] {
            assert!(
                !tool_result_succeeded(&malformed, Protocol::Legacy),
                "{malformed}"
            );
        }
    }

    #[test]
    fn stateless_results_require_a_complete_discriminator_and_valid_discovery_cache_fields() {
        let valid = json!({"resultType":"complete","ttlMs":0,"cacheScope":"private"});
        assert!(validate_stateless_result("server/discover", &valid).is_ok());
        for invalid in [
            json!({"resultType":"input_required","content":[]}),
            json!({"resultType":"complete","ttlMs":-1,"cacheScope":"private"}),
            json!({"resultType":"complete","ttlMs":0,"cacheScope":"global"}),
            json!({"ttlMs":0,"cacheScope":"private"}),
        ] {
            assert!(validate_stateless_result("tools/list", &invalid).is_err());
        }
        assert!(validate_stateless_result("tools/call", &json!({"resultType":"complete"})).is_ok());
        assert!(validate_stateless_result("tools/call", &json!({"resultType":"other"})).is_err());
        assert!(
            validate_stateless_result("tools/call", &json!({"resultType":"input_required"}))
                .is_err()
        );
    }

    #[test]
    fn stateless_allows_non_object_structured_results_that_match_the_output_schema() -> Result<()> {
        let catalog = BTreeMap::from([(
            "list".to_owned(),
            json!({
                "inputSchema":{"type":"object"},
                "outputSchema":{"type":"array","items":{"type":"string"}}
            }),
        )]);
        assert!(ToolSchemas::compile_with_protocol(&catalog, Protocol::Legacy).is_err());
        let stateless = ToolSchemas::compile_with_protocol(&catalog, Protocol::Stateless)?;
        assert!(stateless["list"].result_succeeded(&json!({
            "resultType":"complete","content":[],"structuredContent":["value"]
        })));
        assert!(!stateless["list"].result_succeeded(&json!({
            "resultType":"complete","content":[],"structuredContent":[5]
        })));
        assert!(!stateless["list"].result_succeeded(&json!({
            "resultType":"complete","content":[]
        })));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_frames_before_interpreting_their_contents() {
        let mut duplicate = BufReader::new(&b"{\"id\":1,\"id\":2}\n"[..]);
        assert!(read_json_line(&mut duplicate).await.is_err());

        let mut missing_newline = BufReader::new(&b"{\"id\":1}"[..]);
        assert!(read_json_line(&mut missing_newline).await.is_err());

        let mut bytes = vec![b' '; MAX_JSON_BYTES];
        bytes.push(b'\n');
        let mut oversized = BufReader::new(bytes.as_slice());
        assert!(read_json_line(&mut oversized).await.is_err());
    }

    #[tokio::test]
    async fn reads_exactly_one_message_per_line() {
        let mut reader = BufReader::new(&b"{\"id\":1}\n{\"id\":2}\n"[..]);
        assert_eq!(
            read_json_line(&mut reader).await.unwrap(),
            Some(json!({"id":1}))
        );
        assert_eq!(
            read_json_line(&mut reader).await.unwrap(),
            Some(json!({"id":2}))
        );
        assert_eq!(read_json_line(&mut reader).await.unwrap(), None);
    }
}
