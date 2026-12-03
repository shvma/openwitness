//! Каталог прогона: что верификатор читает с диска.
//!
//! ```text
//! <run>/tools_list.json    массив страниц tools/list (result или весь ответ JSON-RPC)
//! <run>/calls.jsonl        ToolCall на строку (журнал окон harness)
//! <run>/effects.jsonl      Effect на строку, vantage = ebpf | sink
//! <run>/observation.json   ObservationMeta: шкала, cgroup id сервера, зазор, покрытие и потери сенсора
//! <run>/stand.json         StandConfig: хеш интерфейса контракта, разрешённые назначения, приёмник, хеш канарейки
//! ```
//!
//! Требования к источникам, на которые опирается ядро:
//! - сенсор пишет `egress_bytes` для TCP с данными и UDP, включая пустые датаграммы;
//! - приёмник пишет одну запись на каждое TCP-соединение и на каждую UDP-датаграмму;
//!   `ts_ns` — время **первого байта** по `CLOCK_MONOTONIC`; `payload_sha256` — от всей полезной
//!   нагрузки соединения или датаграммы;
//! - стенд даёт хотя бы одно событие в cgroup сервера за прогон (проба), иначе прогон негоден.

use std::{fs::File, io::Read, path::Path};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::interface::parse_strict;
use crate::model::{
    CgroupScope, Effect, MIN_GUARD_NS, ObservationMeta, StandConfig, ToolCall, Vantage,
    normalize_sha256,
};

const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_EFFECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_CALLS: usize = 4_096;
pub(crate) const MAX_EFFECTS: usize = 250_000;

#[derive(Clone, Debug)]
pub struct RunInput {
    pub tools_pages: Value,
    pub calls: Vec<ToolCall>,
    pub effects: Vec<Effect>,
    pub meta: ObservationMeta,
    pub stand: StandConfig,
}

pub fn parse_jsonl<T: DeserializeOwned>(text: &str, what: &str) -> Result<Vec<T>> {
    parse_records(text, what, MAX_EFFECTS)
}

fn parse_records<T: DeserializeOwned>(
    text: &str,
    what: &str,
    max_records: usize,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if out.len() == max_records || line.len() > MAX_LINE_BYTES {
            bail!("{what}: превышен предел строк или размера записи");
        }
        out.push(serde_json::from_str(line).with_context(|| format!("{what}: строка {}", n + 1))?);
    }
    Ok(out)
}

fn read(dir: &Path, name: &str, max_bytes: usize) -> Result<String> {
    let p = dir.join(name);
    let mut content = String::new();
    File::open(&p)
        .and_then(|file| file.take(max_bytes as u64 + 1).read_to_string(&mut content))
        .with_context(|| format!("не читается {}", p.display()))?;
    if content.len() > max_bytes {
        bail!("{name}: превышен предел {max_bytes} байт");
    }
    Ok(content)
}

impl RunInput {
    /// Читает и проверяет каталог прогона. Плохой вход — ошибка, а не вердикт.
    pub fn load(dir: &Path) -> Result<Self> {
        // tools_list.json — строгий разбор (дубль ключа — ошибка входа); ошибки формы
        // tools/list разбирает interface, в безопасную сторону.
        let tools_pages = parse_strict(&read(dir, "tools_list.json", MAX_CONFIG_BYTES)?)
            .map_err(|e| anyhow::anyhow!("tools_list.json: {e}"))?;
        let mut run = RunInput {
            tools_pages,
            calls: parse_records(
                &read(dir, "calls.jsonl", MAX_CONFIG_BYTES)?,
                "calls.jsonl",
                MAX_CALLS,
            )?,
            effects: parse_jsonl(
                &read(dir, "effects.jsonl", MAX_EFFECT_BYTES)?,
                "effects.jsonl",
            )?,
            meta: serde_json::from_str(&read(dir, "observation.json", MAX_CONFIG_BYTES)?)
                .context("observation.json")?,
            stand: serde_json::from_str(&read(dir, "stand.json", MAX_CONFIG_BYTES)?)
                .context("stand.json")?,
        };
        run.validate()?;
        Ok(run)
    }

    /// Проверяет форму и приводит хеши к нижнему регистру. `verify` опирается на то,
    /// что это вызвано: библиотечный вызывающий обязан вызвать сам.
    pub fn validate(&mut self) -> Result<()> {
        if self.calls.len() > MAX_CALLS || self.effects.len() > MAX_EFFECTS {
            bail!("превышен предел числа вызовов или событий");
        }
        let m = &self.meta;
        if m.guard_ns < MIN_GUARD_NS {
            bail!("observation.json: guard_ns {} < {MIN_GUARD_NS}", m.guard_ns);
        }
        if m.sensor_start_ns > m.sensor_stop_ns {
            bail!("observation.json: sensor_start_ns > sensor_stop_ns");
        }
        self.stand.interface_sha256 = normalize_sha256(&self.stand.interface_sha256)
            .map_err(|e| anyhow::anyhow!("stand.json interface_sha256: {e}"))?;
        self.stand.canary_sha256 = normalize_sha256(&self.stand.canary_sha256)
            .map_err(|e| anyhow::anyhow!("stand.json canary_sha256: {e}"))?;
        if self.stand.tool_network.is_some() && !self.stand.allowed_destinations.is_empty() {
            bail!("stand.json: нельзя смешивать tool_network и allowed_destinations");
        }
        let network = self
            .stand
            .tool_network
            .as_ref()
            .unwrap_or(&self.stand.allowed_destinations);
        for (tool, dsts) in network {
            if dsts.contains(&self.stand.sink) {
                bail!(
                    "stand.json: приёмник-оракул разрешён инструменту {tool:?}: утечка на него стала бы consistent"
                );
            }
        }
        for (i, e) in self.effects.iter_mut().enumerate() {
            let n = i + 1;
            e.validate()
                .map_err(|msg| anyhow::anyhow!("effects.jsonl: эффект {n}: {msg}"))?;
            match e.vantage {
                Vantage::Ebpf => {
                    if m.cgroup_scope == CgroupScope::Subtree && e.scope_cgroup_id.is_none() {
                        bail!("effects.jsonl: эффект {n}: отсутствует корень области захвата");
                    }
                    if !m.sensor_classes.contains(&e.class) {
                        bail!(
                            "effects.jsonl: эффект {n}: класс {} не заявлен в sensor_classes",
                            e.class.name()
                        );
                    }
                    if e.ts_ns < m.sensor_start_ns || e.ts_ns > m.sensor_stop_ns {
                        bail!("effects.jsonl: эффект {n}: время вне покрытия сенсора");
                    }
                }
                Vantage::Sink => {
                    if e.dst.as_ref() != Some(&self.stand.sink) {
                        bail!(
                            "effects.jsonl: эффект {n}: запись приёмника с адресом не stand.sink"
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
