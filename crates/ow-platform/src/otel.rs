//! Read caller-supplied OTLP/JSON trace context for correlation.
//! Parsed spans carry no authority over approvals, execution, or observed effects.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SPANS: usize = 16_383;
const MAX_NAME_BYTES: usize = 512;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub trace_id: String,
    pub span_id: String,
}

impl Key {
    pub fn validate(&self) -> Result<()> {
        ensure!(valid_id(&self.trace_id, 32), "invalid OTLP trace ID");
        ensure!(valid_id(&self.span_id, 16), "invalid OTLP span ID");
        Ok(())
    }
}

fn valid_id(id: &str, width: usize) -> bool {
    id.len() == width
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && id.bytes().any(|byte| byte != b'0')
}

/// A selection of display fields from a span supplied by the caller.
#[derive(Clone, Debug, Serialize)]
pub struct SpanEvidence {
    pub key: Key,
    pub name: String,
    pub start_time_unix_nano: String,
    pub end_time_unix_nano: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Export {
    resource_spans: Vec<ResourceSpans>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans {
    #[serde(default)]
    scope_spans: Vec<ScopeSpans>,
}

#[derive(Deserialize)]
struct ScopeSpans {
    #[serde(default)]
    spans: Vec<Span>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Span {
    trace_id: String,
    span_id: String,
    name: String,
    start_time_unix_nano: Nanoseconds,
    end_time_unix_nano: Nanoseconds,
    status: Option<Status>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Nanoseconds {
    Decimal(String),
    Integer(u64),
}

impl Nanoseconds {
    fn value(self) -> Result<u64> {
        match self {
            Self::Decimal(value) => {
                ensure!(
                    value.bytes().all(|byte| byte.is_ascii_digit()),
                    "invalid decimal OTLP timestamp"
                );
                value.parse().context("invalid decimal OTLP timestamp")
            }
            Self::Integer(value) => Ok(value),
        }
    }
}

#[derive(Deserialize)]
struct Status {
    #[serde(default)]
    code: i32,
}

impl Span {
    fn into_evidence(self) -> Result<SpanEvidence> {
        let key = Key {
            trace_id: self.trace_id.to_ascii_lowercase(),
            span_id: self.span_id.to_ascii_lowercase(),
        };
        key.validate()?;
        ensure!(
            !self.name.is_empty()
                && self.name.len() <= MAX_NAME_BYTES
                && !self.name.chars().any(char::is_control),
            "invalid OTLP span name"
        );
        let start = self.start_time_unix_nano.value()?;
        let end = self.end_time_unix_nano.value()?;
        ensure!(start <= end, "OTLP span ends before it starts");
        Ok(SpanEvidence {
            key,
            name: self.name,
            start_time_unix_nano: start.to_string(),
            end_time_unix_nano: end.to_string(),
            status_code: self.status.map(|status| status.code),
        })
    }
}

/// Index one OTLP/JSON traces export by normalized trace and span identifiers.
/// Unknown fields are ignored. Attributes, events, and status messages are discarded.
pub fn index(input: &str) -> Result<BTreeMap<Key, SpanEvidence>> {
    ensure!(
        input.len() <= MAX_EXPORT_BYTES,
        "OTLP export exceeds byte limit"
    );
    ensure!(
        input.trim_start().starts_with('{'),
        "OTLP export must be an object"
    );
    let export: Export = serde_json::from_str(input).map_err(|error| {
        anyhow!(
            "invalid OTLP JSON traces export at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    let spans = export
        .resource_spans
        .into_iter()
        .flat_map(|resource| resource.scope_spans)
        .flat_map(|scope| scope.spans);
    let mut indexed = BTreeMap::new();
    for span in spans {
        ensure!(indexed.len() < MAX_SPANS, "OTLP export exceeds span limit");
        let span = span.into_evidence()?;
        ensure!(
            indexed.insert(span.key.clone(), span).is_none(),
            "duplicate OTLP trace and span ID"
        );
    }
    Ok(indexed)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const TRACE_ID: &str = "5b8efff798038103d269b633813fc60c";
    const SPAN_ID: &str = "09b36ade41d97cad";

    fn span() -> Value {
        json!({
            "traceId": TRACE_ID.to_ascii_uppercase(),
            "spanId": SPAN_ID.to_ascii_uppercase(),
            "name": "mcp tools/call",
            "startTimeUnixNano": "1738790605228309001",
            "endTimeUnixNano": 1738790605228309002_u64,
            "status": {"code": 1, "message": "ignore status message"},
            "attributes": [{"key": "argument", "value": {"stringValue": "ignore body"}}],
            "events": [{"name": "ignore event"}],
        })
    }

    fn export(spans: Vec<Value>) -> String {
        json!({
            "resourceSpans": [{
                "resource": {"attributes": []},
                "scopeSpans": [{"scope": {"name": "fixture"}, "spans": spans}],
            }],
        })
        .to_string()
    }

    #[test]
    fn indexes_normalized_ids_and_only_selected_fields() -> Result<()> {
        let records = index(&export(vec![span()]))?;
        let key = Key {
            trace_id: TRACE_ID.to_owned(),
            span_id: SPAN_ID.to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&records[&key])?,
            json!({
                "key": {"trace_id": TRACE_ID, "span_id": SPAN_ID},
                "name": "mcp tools/call",
                "start_time_unix_nano": "1738790605228309001",
                "end_time_unix_nano": "1738790605228309002",
                "status_code": 1,
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicate_ids_across_resources_and_scopes() {
        let original = span();
        let mut duplicate = span();
        duplicate["traceId"] = json!(TRACE_ID);
        duplicate["spanId"] = json!(SPAN_ID);
        let input = json!({
            "resourceSpans": [
                {"scopeSpans": [{"spans": [original]}]},
                {"scopeSpans": [{}, {"spans": [duplicate]}]},
            ],
        });
        assert!(index(&input.to_string()).is_err());
    }

    #[test]
    fn rejects_invalid_ids_and_timestamps() {
        let noncanonical_key = Key {
            trace_id: TRACE_ID.to_ascii_uppercase(),
            span_id: SPAN_ID.to_owned(),
        };
        assert!(noncanonical_key.validate().is_err());
        for (field, invalid_value) in [
            ("traceId", json!("0".repeat(32))),
            ("spanId", json!("123")),
            ("spanId", json!("09b36ade41d97caz")),
            ("startTimeUnixNano", json!("18446744073709551616")),
            ("endTimeUnixNano", json!(1)),
            ("startTimeUnixNano", json!(1.5)),
        ] {
            let mut invalid = span();
            invalid[field] = invalid_value;
            assert!(index(&export(vec![invalid])).is_err(), "accepted {field}");
        }
    }

    #[test]
    fn accepts_missing_status_and_rejects_another_signal() -> Result<()> {
        let mut no_status = span();
        no_status.as_object_mut().unwrap().remove("status");
        let records = index(&export(vec![no_status]))?;
        assert_eq!(records.values().next().unwrap().status_code, None);
        assert!(index(r#"{"resourceSpans":[]}"#)?.is_empty());
        assert!(index(r#"{"resourceLogs":[]}"#).is_err());
        assert!(index("[[]]").is_err());
        Ok(())
    }

    #[test]
    fn keeps_span_ids_scoped_to_their_trace() -> Result<()> {
        let mut other_trace = span();
        other_trace["traceId"] = json!("0".repeat(31) + "1");
        assert_eq!(index(&export(vec![span(), other_trace]))?.len(), 2);
        Ok(())
    }

    #[test]
    fn parse_errors_omit_export_values() {
        let mut invalid = span();
        invalid["status"]["code"] = json!("discard this text");
        let error = index(&export(vec![invalid])).unwrap_err();
        assert!(error.to_string().contains("line 1"));
        assert!(!format!("{error:#}").contains("discard this text"));
    }

    #[test]
    fn enforces_span_and_byte_limits() {
        let mut value = span();
        let too_many = (1..=MAX_SPANS + 1)
            .map(|number| {
                value["spanId"] = json!(format!("{number:016x}"));
                value.clone()
            })
            .collect();
        let error = index(&export(too_many)).unwrap_err();
        assert!(error.to_string().contains("span limit"));
        let error = index(&" ".repeat(MAX_EXPORT_BYTES + 1)).unwrap_err();
        assert!(error.to_string().contains("byte limit"));
    }
}
