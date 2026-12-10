use std::{borrow::Cow, collections::BTreeSet, sync::LazyLock};

use anyhow::{Result, bail, ensure};
use regex::{Regex, RegexSet};
use serde::{Deserialize, Deserializer};
use serde_json::{Number, Value};

const MAX_FIELD_BYTES: usize = 64 * 1024;
const REDACTED: &str = "[REDACTED]";

#[derive(Debug)]
pub(super) struct SensitiveWithheld;

impl std::fmt::Display for SensitiveWithheld {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MCP response withheld by sensitive data policy")
    }
}

impl std::error::Error for SensitiveWithheld {}

static SECRETS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|sk-[A-Za-z0-9_-]{20,})",
        r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}",
        r"(?i)\bbearer[ \t]+[A-Za-z0-9._~+/-]{8,}",
        r#"(?i)\b(?:api[ _-]?key|access[ _-]?token|auth[ _-]?token|client[ _-]?secret|password|passwd|secret|token)["']?[ \t]*[:=][ \t]*["']?[^\s"',;{}\[\]]{4,}"#,
    ])
    .expect("valid built-in secret patterns")
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{L}\p{N}._%+'-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+")
        .expect("valid built-in email pattern")
});
static PHONE: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"\+[1-9](?:[ \t\u{00a0}\u{202f}().-]{0,4}[0-9]){6,14}",
        r"(?:\b[178][ \t\u{00a0}\u{202f}-]{0,2})?(?:\([0-9]{3}\)|\b[0-9]{3})[ \t\u{00a0}\u{202f}.-]{0,2}[0-9]{3}[ \t\u{00a0}\u{202f}.-](?:[0-9]{4}|[0-9]{2}[ \t\u{00a0}\u{202f}.-][0-9]{2})\b",
        r#"(?i)\b(?:phone|tel|telephone|mobile|тел|телефон)["']?[ \t]*[:=][ \t]*["']?(?:[178])?[0-9]{10}\b"#,
    ])
    .expect("valid built-in phone patterns")
});
static CARD_CANDIDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9](?:[ \t\u{00a0}\u{202f}-]?[0-9])*")
        .expect("valid built-in card candidate pattern")
});

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Detector {
    Secrets,
    Email,
    Phone,
    PaymentCard,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Redact,
    Block,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensitiveData {
    mode: Mode,
    detectors: Vec<Detector>,
}

impl SensitiveData {
    pub(super) fn deserialize_optional<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::deserialize(deserializer).map(Some)
    }

    /// Validate the operator's selection of built-in detectors.
    pub fn validate(&self) -> Result<()> {
        let unique: BTreeSet<_> = self.detectors.iter().collect();
        ensure!(
            !unique.is_empty() && unique.len() == self.detectors.len(),
            "MCP sensitive data policy requires distinct detectors"
        );
        Ok(())
    }

    /// Apply the configured policy to a complete, bounded text value.
    pub fn filter_text<'a>(&self, text: &'a str) -> Result<Cow<'a, str>> {
        ensure!(text.len() <= MAX_FIELD_BYTES, SensitiveWithheld);
        if self.detectors.iter().any(|detector| detector.matches(text)) {
            return match self.mode {
                Mode::Redact => Ok(Cow::Borrowed(REDACTED)),
                Mode::Block => bail!(SensitiveWithheld),
            };
        }
        Ok(Cow::Borrowed(text))
    }

    pub(super) fn filter(&self, value: &Value) -> Result<Value> {
        match value {
            Value::String(text) => return Ok(Value::String(self.filter_text(text)?.into_owned())),
            Value::Number(number) => {
                ensure!(
                    !self
                        .detectors
                        .iter()
                        .any(|detector| detector.matches_number(number)),
                    SensitiveWithheld
                );
            }
            _ => {}
        }
        Ok(value.clone())
    }
}

impl Detector {
    fn matches(self, text: &str) -> bool {
        match self {
            Self::Secrets => SECRETS.is_match(text),
            Self::Email => EMAIL.is_match(text),
            Self::Phone => standalone_phone(text.trim()) || PHONE.is_match(text),
            Self::PaymentCard => CARD_CANDIDATE
                .find_iter(text)
                .any(|run| card_in_digit_run(run.as_str())),
        }
    }

    fn matches_number(self, number: &Number) -> bool {
        let numeric_check = match self {
            Self::Phone => standalone_phone,
            Self::PaymentCard => card_at_start,
            _ => return false,
        };
        if let Some(value) = number
            .as_u64()
            .or_else(|| number.as_i64().map(i64::unsigned_abs))
        {
            return numeric_check(&value.to_string());
        }
        let Some(value) = number
            .as_f64()
            .map(f64::abs)
            .filter(|value| value.fract() == 0.0)
        else {
            return false;
        };
        // Floating-point JSON may already have lost the original digits.
        if self == Self::PaymentCard && (9_007_199_254_740_992.0..=1.0e19).contains(&value) {
            return true;
        }
        value < 1.0e19 && numeric_check(&format!("{value:.0}"))
    }
}

fn standalone_phone(text: &str) -> bool {
    (text.len() == 10 || (text.len() == 11 && text.starts_with(['1', '7', '8'])))
        && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn card_in_digit_run(mut run: &str) -> bool {
    loop {
        if card_at_start(run) {
            return true;
        }
        let Some((_, tail)) = run.split_once(digit_separator) else {
            return false;
        };
        run = tail;
    }
}

fn digit_separator(character: char) -> bool {
    !character.is_ascii_digit()
}

fn card_at_start(candidate: &str) -> bool {
    let mut digits = [0; 19];
    let mut length = 0;
    for group in candidate.split(digit_separator) {
        let end = length + group.len();
        let Some(slot) = digits.get_mut(length..end) else {
            return false;
        };
        for (target, digit) in slot.iter_mut().zip(group.bytes()) {
            *target = digit - b'0';
        }
        length = end;
        if valid_card_number(&digits[..length]) {
            return true;
        }
    }
    false
}

fn valid_card_number(digits: &[u8]) -> bool {
    digits.len() >= 13
        && digits.iter().any(|&digit| digit != 0)
        && digits
            .iter()
            .rev()
            .enumerate()
            .map(|(index, digit)| {
                let digit = if index % 2 == 0 { *digit } else { *digit * 2 };
                if digit > 9 { digit - 9 } else { digit }
            })
            .map(u16::from)
            .sum::<u16>()
            .is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recognizes_supported_formats_and_preserves_known_clean_values() -> Result<()> {
        let filter = SensitiveData {
            mode: Mode::Redact,
            detectors: vec![
                Detector::Secrets,
                Detector::Email,
                Detector::Phone,
                Detector::PaymentCard,
            ],
        };
        for text in [
            "api_key: synthetic-fixture-value".into(),
            format!("token {}", ["ghp_", &"Z".repeat(36)].concat()),
            "header: Bearer synthetic-fixture-value".into(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            "owner: fixture@example.test".into(),
            "почта тест@пример.тест".into(),
            "call +1 (202) 555-0148".into(),
            "phone: 2025550148".into(),
            "202-555-0148".into(),
            "card 4111\u{00a0}1111-1111 1111 confirmed".into(),
            "receipt 42 4111 1111 1111 1111 123".into(),
            "cards 4111111111111112 4111111111111111".into(),
        ] {
            assert_eq!(filter.filter(&Value::String(text))?, REDACTED);
        }
        for value in [
            json!("available"),
            json!("4111 1111 1111 1112"),
            json!("2025-11-25"),
            json!(42),
            json!(12.50),
            json!(false),
            json!(null),
        ] {
            assert_eq!(filter.filter(&value)?, value);
        }
        Ok(())
    }

    #[test]
    fn protects_numeric_fields_without_changing_their_type() {
        let filter = SensitiveData {
            mode: Mode::Redact,
            detectors: vec![Detector::Phone, Detector::PaymentCard],
        };
        for value in [
            json!(2_025_550_148u64),
            json!(4_111_111_111_111_111u64),
            json!(4_111_111_111_111_111.0),
            json!(9_007_199_254_740_992.0),
            json!(1.0e19),
        ] {
            assert!(filter.filter(&value).unwrap_err().is::<SensitiveWithheld>());
        }
    }

    #[test]
    fn oversized_and_blocked_values_have_the_same_safe_error() {
        let filter = SensitiveData {
            mode: Mode::Block,
            detectors: vec![Detector::Email],
        };
        for value in [
            json!("fixture@example.test"),
            json!("x".repeat(MAX_FIELD_BYTES + 1)),
        ] {
            assert!(filter.filter(&value).unwrap_err().is::<SensitiveWithheld>());
        }
    }
}
