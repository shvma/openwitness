//! Pinned MCP output protection shared by the client harness and HTTP adapter.

mod sensitive;
mod siem;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use ow_core::interface::sha256_hex;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{mcp_content::valid_content, parse_json, read_file_limited, validate_sha256};
pub use sensitive::SensitiveData;
use sensitive::SensitiveWithheld;
use siem::Decision;
pub use siem::{Siem, Transport};

const SCHEMA: &str = "openwitness.mcp-response-policy/v1";
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_TOOLS: usize = 128;
const MAX_FIELDS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyConfig {
    schema: String,
    tools: BTreeMap<String, ToolPolicy>,
    #[serde(default, deserialize_with = "SensitiveData::deserialize_optional")]
    sensitive_data: Option<SensitiveData>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolPolicy {
    public_fields: Vec<String>,
}

pub struct ResponsePolicy {
    config: PolicyConfig,
    digest: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Legacy,
    Stateless,
}

pub fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

impl ResponsePolicy {
    pub fn load(path: &Path, expected_digest: &str) -> Result<Self> {
        validate_sha256(expected_digest)?;
        let bytes = read_file_limited(path, MAX_POLICY_BYTES)
            .map_err(|_| anyhow!("could not read bounded MCP response policy"))?;
        ensure!(
            sha256_hex(&bytes) == expected_digest,
            "MCP response policy digest mismatch"
        );
        let text = std::str::from_utf8(&bytes).context("MCP response policy is not UTF-8")?;
        let policy: PolicyConfig =
            parse_json(text).map_err(|_| anyhow!("invalid MCP response policy"))?;
        ensure!(
            policy.schema == SCHEMA,
            "unsupported MCP response policy schema"
        );
        ensure!(
            !policy.tools.is_empty() && policy.tools.len() <= MAX_TOOLS,
            "invalid MCP response policy tool count"
        );
        for (name, tool) in &policy.tools {
            ensure!(
                valid_tool_name(name),
                "invalid tool name in MCP response policy"
            );
            let unique: BTreeSet<_> = tool.public_fields.iter().collect();
            ensure!(
                unique.len() == tool.public_fields.len()
                    && unique.len() <= MAX_FIELDS
                    && unique.iter().all(|field| valid_tool_name(field)),
                "invalid public fields in MCP response policy"
            );
        }
        if let Some(sensitive_data) = &policy.sensitive_data {
            sensitive_data.validate()?;
        }
        Ok(Self {
            config: policy,
            digest: expected_digest.to_owned(),
        })
    }

    pub fn check_tool(&self, name: &str) -> Result<()> {
        ensure!(
            self.config.tools.contains_key(name),
            "MCP tool is not covered by the response policy"
        );
        Ok(())
    }

    pub async fn check_request(&self, name: &str, audit: Option<(&Siem, Transport)>) -> Result<()> {
        let result = self.check_tool(name);
        if result.is_err() {
            self.record(audit, Decision::ToolNotCovered, 0).await?;
        }
        result
    }

    pub async fn protect(
        &self,
        name: &str,
        result: &Value,
        profile: Profile,
        audit: Option<(&Siem, Transport)>,
    ) -> Result<Value> {
        let tool = self
            .config
            .tools
            .get(name)
            .context("MCP tool is not covered by the response policy")?;
        match tool.project(result, profile, self.config.sensitive_data.as_ref()) {
            Ok((result, decision, redacted_fields)) => {
                self.record(audit, decision, redacted_fields).await?;
                Ok(result)
            }
            Err(error) => {
                let decision = if error.is::<SensitiveWithheld>() {
                    Decision::SensitiveWithheld
                } else {
                    Decision::InvalidResult
                };
                self.record(audit, decision, 0).await?;
                Err(error)
            }
        }
    }

    pub async fn protect_error(&self, audit: Option<(&Siem, Transport)>) -> Result<Value> {
        self.record(audit, Decision::ToolError, 0).await?;
        Ok(json!({"code": -32000, "message": "MCP endpoint returned an error"}))
    }

    async fn record(
        &self,
        audit: Option<(&Siem, Transport)>,
        decision: Decision,
        redacted_fields: usize,
    ) -> Result<()> {
        if let Some((siem, transport)) = audit {
            siem.send(&self.digest, transport, decision, redacted_fields)
                .await?;
        }
        Ok(())
    }
}

impl ToolPolicy {
    fn project(
        &self,
        result: &Value,
        profile: Profile,
        sensitive_data: Option<&SensitiveData>,
    ) -> Result<(Value, Decision, usize)> {
        ensure!(
            valid_content(result)
                && result.get("_meta").is_none_or(Value::is_object)
                && (profile == Profile::Legacy || result["resultType"] == "complete")
                && (profile == Profile::Stateless
                    || result.get("structuredContent").is_none_or(Value::is_object)),
            "MCP response policy requires a complete tool result"
        );
        let is_error = match result.get("isError") {
            None => false,
            Some(value) => value.as_bool().context("invalid MCP tool outcome")?,
        };
        let mut output = json!({"isError": is_error, "content": []});
        if profile == Profile::Stateless {
            output["resultType"] = json!("complete");
        }
        if is_error {
            output["content"] = json!([{"type": "text", "text": "MCP tool returned an error"}]);
            return Ok((output, Decision::ToolError, 0));
        }

        let mut public = Map::new();
        let mut redacted_fields = 0;
        for field in &self.public_fields {
            let value = result["structuredContent"]
                .get(field)
                .filter(|value| !value.is_array() && !value.is_object())
                .context("required scalar field missing from protected MCP result")?;
            let filtered = match sensitive_data {
                Some(filter) => filter.filter(value)?,
                None => value.clone(),
            };
            redacted_fields += usize::from(&filtered != value);
            public.insert(field.clone(), filtered);
        }
        let text = serde_json::to_string(&public)?;
        output["content"] = json!([{"type": "text", "text": text}]);
        output["structuredContent"] = Value::Object(public);
        let decision = if redacted_fields == 0 {
            Decision::Allowed
        } else {
            Decision::Redacted
        };
        Ok((output, decision, redacted_fields))
    }
}
