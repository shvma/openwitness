use serde_json::Value;

/// Check the MCP content blocks accepted by the adapter and the qualification harness.
pub fn valid_content(result: &Value) -> bool {
    result
        .get("content")
        .and_then(Value::as_array)
        .is_some_and(|blocks| blocks.iter().all(valid_content_block))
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
