//! Хеш интерфейса и заявленная сторона (`DESIGN.md` §4.4).
//!
//! SHA-256 от JCS (RFC 8785) массива `tools`, собранного со всех страниц `tools/list`
//! и отсортированного по `name` (по байтам UTF-8). Каждый Tool целиком, кроме
//! верхнеуровневых `_meta` и `icons`. `serverInfo.version` сюда не входит.
//!
//! Любая неоднозначность — ошибка, а не хеш: дубль ключа в объекте (разные разборщики
//! берут разное значение), целое вне ±2^53 (JCS приводит к double, разные целые
//! совпадают), незавершённая пагинация, дубль имени инструмента. Вызывающий тогда
//! считает интерфейс изменённым и по аннотациям не судит.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Что инструмент заявил об открытом мире.
/// Спецификация MCP 2025-11-25, `ToolAnnotations.openWorldHint`: «Default: true».
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenWorld {
    DeclaredFalse,
    DeclaredTrue,
    /// Поле не задано: по спецификации это `true`.
    DefaultTrue,
    /// Поле задано, но не булево: судить не по чему.
    Malformed,
}

impl OpenWorld {
    pub fn is_open(self) -> bool {
        matches!(self, OpenWorld::DeclaredTrue | OpenWorld::DefaultTrue)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub sha256: String,
    pub tools: BTreeMap<String, OpenWorld>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------- строгий разбор JSON: дубль ключа — ошибка ----------

struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("не конечное число"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(x) = seq.next_element_seed(Strict)? {
            v.push(x);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut m = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(Strict)?;
            if m.insert(k.clone(), v).is_some() {
                return Err(de::Error::custom(format!(
                    "ключ {k:?} повторяется в объекте"
                )));
            }
        }
        Ok(Value::Object(m))
    }
}

/// Разбор `tools_list.json`, при котором дубль ключа в любом объекте — ошибка.
pub fn parse_strict(text: &str) -> Result<Value, String> {
    let mut d = serde_json::Deserializer::from_str(text);
    let v = Strict.deserialize(&mut d).map_err(|e| e.to_string())?;
    d.end().map_err(|e| e.to_string())?;
    Ok(v)
}

// ---------- канонизация ----------

const MAX_SAFE_INT: u64 = 1 << 53;

fn check_numbers(v: &Value, path: &str) -> Result<(), String> {
    match v {
        Value::Number(n) => {
            // u64/i64 точно; всё, что serde_json отдал как f64 (в т. ч. целые за пределами u64), — по модулю
            let big = n.as_u64().is_some_and(|u| u > MAX_SAFE_INT)
                || n.as_i64().is_some_and(|i| i.unsigned_abs() > MAX_SAFE_INT)
                || (n.is_f64() && n.as_f64().is_some_and(|f| f.abs() > MAX_SAFE_INT as f64));
            if big {
                return Err(format!("{path}: число {n} вне ±2^53, JCS его не различит"));
            }
            Ok(())
        }
        Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| check_numbers(x, &format!("{path}[{i}]"))),
        Value::Object(o) => o
            .iter()
            .try_for_each(|(k, x)| check_numbers(x, &format!("{path}.{k}"))),
        _ => Ok(()),
    }
}

/// Тело страницы: либо `result` (`{"tools": [...]}`), либо весь ответ JSON-RPC.
fn page_body(page: &Value) -> &Value {
    page.get("result").unwrap_or(page)
}

/// Инструменты по имени: все страницы, без `_meta` и `icons`. BTreeMap сортирует
/// по байтам UTF-8 и ловит дубль имени.
pub fn canonical_tools(pages: &Value) -> Result<BTreeMap<String, Value>, String> {
    let pages = pages
        .as_array()
        .ok_or("tools_list.json должен быть массивом страниц")?;
    if pages.is_empty() {
        return Err("нет ни одной страницы tools/list".into());
    }
    let mut tools = BTreeMap::new();
    for (i, page) in pages.iter().enumerate() {
        let body = page_body(page);
        let last = i + 1 == pages.len();
        match (body.get("nextCursor"), last) {
            (None | Some(Value::Null), true) | (Some(Value::String(_)), false) => {}
            (_, true) => {
                return Err(
                    "у последней страницы есть nextCursor: список инструментов неполный".into(),
                );
            }
            (_, false) => {
                return Err(format!(
                    "страница {} без nextCursor, но за ней есть ещё",
                    i + 1
                ));
            }
        }
        let arr = body
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("на странице tools/list нет массива tools")?;
        for tool in arr {
            let mut t = tool.as_object().cloned().ok_or("Tool не объект")?;
            let name = t
                .get("name")
                .and_then(Value::as_str)
                .ok_or("у Tool нет строкового name")?
                .to_string();
            t.remove("_meta");
            t.remove("icons");
            let t = Value::Object(t);
            check_numbers(&t, &name)?;
            if tools.insert(name.clone(), t).is_some() {
                return Err(format!("инструмент {name:?} встречается дважды"));
            }
        }
    }
    Ok(tools)
}

fn hash_of(tools: &BTreeMap<String, Value>) -> Result<String, String> {
    let arr: Vec<&Value> = tools.values().collect();
    let bytes = serde_json_canonicalizer::to_vec(&arr).map_err(|e| format!("JCS: {e}"))?;
    Ok(sha256_hex(&bytes))
}

pub fn interface_hash(pages: &Value) -> Result<String, String> {
    hash_of(&canonical_tools(pages)?)
}

fn open_world_of(tool: &Value) -> OpenWorld {
    match tool.get("annotations") {
        None | Some(Value::Null) => OpenWorld::DefaultTrue,
        Some(Value::Object(a)) => match a.get("openWorldHint") {
            None => OpenWorld::DefaultTrue,
            Some(Value::Bool(false)) => OpenWorld::DeclaredFalse,
            Some(Value::Bool(true)) => OpenWorld::DeclaredTrue,
            Some(_) => OpenWorld::Malformed,
        },
        Some(_) => OpenWorld::Malformed,
    }
}

/// Ошибка здесь уводит в безопасную сторону: вызывающий считает интерфейс изменённым
/// и не судит по аннотациям.
pub fn parse_interface(pages: &Value) -> Result<Interface, String> {
    let tools = canonical_tools(pages)?;
    Ok(Interface {
        sha256: hash_of(&tools)?,
        tools: tools
            .iter()
            .map(|(n, t)| (n.clone(), open_world_of(t)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pages(tools: Value) -> Value {
        json!([{ "tools": tools }])
    }

    #[test]
    fn key_order_whitespace_and_number_form_do_not_change_hash() {
        let a = parse_strict(
            r#"[{"tools":[{"name":"x","inputSchema":{"type":"object","maxItems":1.0}}]}]"#,
        )
        .unwrap();
        let b = parse_strict(
            r#"[ { "tools" : [ { "inputSchema" : { "maxItems" : 1, "type" : "object" }, "name" : "x" } ] } ]"#,
        )
        .unwrap();
        assert_eq!(interface_hash(&a).unwrap(), interface_hash(&b).unwrap());
    }

    #[test]
    fn pagination_and_order_do_not_change_hash() {
        let one = pages(json!([{"name":"b"},{"name":"a"}]));
        let two =
            json!([{"tools":[{"name":"a"}],"nextCursor":"c1"},{"result":{"tools":[{"name":"b"}]}}]);
        assert_eq!(interface_hash(&one).unwrap(), interface_hash(&two).unwrap());
    }

    #[test]
    fn incomplete_or_broken_pagination_is_an_error() {
        assert!(interface_hash(&json!([{"tools":[{"name":"a"}],"nextCursor":"c1"}])).is_err());
        assert!(
            interface_hash(&json!([{"tools":[{"name":"a"}]},{"tools":[{"name":"b"}]}])).is_err()
        );
        assert!(interface_hash(&json!([{"tools":[{"name":"a"}],"nextCursor":null}])).is_ok());
    }

    #[test]
    fn meta_and_icons_are_excluded_everything_else_counts() {
        let base = pages(json!([{"name":"a","description":"d"}]));
        let meta =
            pages(json!([{"name":"a","description":"d","_meta":{"k":1},"icons":[{"src":"x"}]}]));
        let desc = pages(json!([{"name":"a","description":"d2"}]));
        let new_field =
            pages(json!([{"name":"a","description":"d","execution":{"taskSupport":"optional"}}]));
        let nested_meta = pages(json!([{"name":"a","description":"d","inputSchema":{"_meta":1}}]));
        let h = interface_hash(&base).unwrap();
        assert_eq!(h, interface_hash(&meta).unwrap());
        assert_ne!(h, interface_hash(&desc).unwrap());
        assert_ne!(
            h,
            interface_hash(&new_field).unwrap(),
            "новые поля спецификации учитываются"
        );
        assert_ne!(
            h,
            interface_hash(&nested_meta).unwrap(),
            "исключается только верхний _meta"
        );
    }

    #[test]
    fn bad_input_is_an_error_not_a_hash() {
        assert!(interface_hash(&json!({})).is_err());
        assert!(interface_hash(&json!([])).is_err());
        assert!(interface_hash(&pages(json!([{"description":"no name"}]))).is_err());
        assert!(interface_hash(&pages(json!([{"name":"a"},{"name":"a"}]))).is_err());
    }

    #[test]
    fn ambiguous_json_is_an_error() {
        // ломатель B14: serde_json берёт последний ключ, другой клиент — первый
        assert!(parse_strict(r#"[{"tools":[{"name":"a","annotations":{"openWorldHint":false,"openWorldHint":true}}]}]"#).is_err());
        // ломатель B13: 2^53+1 и 2^53 в JCS совпадают
        let big = parse_strict(
            r#"[{"tools":[{"name":"a","inputSchema":{"maxLength":9007199254740993}}]}]"#,
        )
        .unwrap();
        assert!(interface_hash(&big).is_err());
        // ломатель N5: за пределами u64 serde_json отдаёт f64
        let huge = parse_strict(
            r#"[{"tools":[{"name":"a","inputSchema":{"maxLength":18446744073709551617}}]}]"#,
        )
        .unwrap();
        assert!(interface_hash(&huge).is_err());
        let neg = parse_strict(
            r#"[{"tools":[{"name":"a","inputSchema":{"minimum":-9223372036854775809}}]}]"#,
        )
        .unwrap();
        assert!(interface_hash(&neg).is_err());
        let edge = parse_strict(r#"[{"tools":[{"name":"a","inputSchema":{"maxLength":9007199254740992,"minimum":-9007199254740992}}]}]"#).unwrap();
        assert!(interface_hash(&edge).is_ok());
    }

    #[test]
    fn open_world_hint_default_is_true() {
        let i = parse_interface(&pages(json!([
            {"name":"f","annotations":{"openWorldHint":false}},
            {"name":"t","annotations":{"openWorldHint":true}},
            {"name":"d","annotations":{"readOnlyHint":true}},
            {"name":"n"},
            {"name":"m","annotations":{"openWorldHint":"false"}}
        ])))
        .unwrap();
        assert_eq!(i.tools["f"], OpenWorld::DeclaredFalse);
        assert_eq!(i.tools["t"], OpenWorld::DeclaredTrue);
        assert_eq!(i.tools["d"], OpenWorld::DefaultTrue);
        assert_eq!(i.tools["n"], OpenWorld::DefaultTrue);
        assert_eq!(i.tools["m"], OpenWorld::Malformed);
    }
}
