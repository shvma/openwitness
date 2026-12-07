//! Модель событий (`DESIGN.md` §2): Вызов, Эффект, конфигурация наблюдения и стенда.
//!
//! Все времена — наносекунды по `CLOCK_MONOTONIC` одной Linux-VM: harness пишет окна вызовов,
//! сенсор пишет `bpf_ktime_get_ns()`, приёмник — `clock_gettime(CLOCK_MONOTONIC)`. Это одна шкала
//! (проверяется спайком, не здесь).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Откуда пришло событие. Атрибуция строится по этому полю, а не по типу источника.
/// В M1 добавится `proxy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vantage {
    Ebpf,
    Sink,
}

/// Класс эффекта. Первые три — сетевые, `exec` — доказательство без влияния на вердикт M0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// `cgroup/connect4,6`.
    Connect,
    /// `cgroup/sendmsg4,6`: UDP с адресом в вызове, без `connect` (так ходит DNS).
    UdpSend,
    /// `cgroup_skb/egress`: каждый пакет TCP с данными и каждая UDP-датаграмма,
    /// `ts_ns` — время этого пакета. Не «первый байт на сокет»: иначе отправка по сокету
    /// из пула в окне другого инструмента не даст события.
    EgressBytes,
    /// tracepoint `sched_process_exec`.
    Exec,
}

impl EffectClass {
    pub const NETWORK: [EffectClass; 3] = [
        EffectClass::Connect,
        EffectClass::UdpSend,
        EffectClass::EgressBytes,
    ];

    pub fn is_network(self) -> bool {
        Self::NETWORK.contains(&self)
    }

    /// Имя как в JSON (`udp_send`), для сообщений.
    pub fn name(self) -> &'static str {
        match self {
            EffectClass::Connect => "connect",
            EffectClass::UdpSend => "udp_send",
            EffectClass::EgressBytes => "egress_bytes",
            EffectClass::Exec => "exec",
        }
    }

    pub fn carries_payload(self) -> bool {
        matches!(self, EffectClass::UdpSend | EffectClass::EgressBytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointRepr {
    ip: String,
    port: u16,
    proto: Proto,
}

/// Назначение. Адрес разбирается в `IpAddr` и приводится к канонической форме
/// (`::ffff:10.0.0.1` → `10.0.0.1`, `FD00:0::10` → `fd00::10`), дальше сравнение точное.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "EndpointRepr")]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
}

impl Endpoint {
    pub fn new(ip: &str, port: u16, proto: Proto) -> Result<Self, String> {
        let ip: IpAddr = ip.parse().map_err(|_| format!("не IP-адрес: {ip:?}"))?;
        Ok(Endpoint {
            ip: ip.to_canonical(),
            port,
            proto,
        })
    }
}

impl TryFrom<EndpointRepr> for Endpoint {
    type Error = String;
    fn try_from(r: EndpointRepr) -> Result<Self, String> {
        Endpoint::new(&r.ip, r.port, r.proto)
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = match self.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{p}://{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "{p}://[{ip}]:{}", self.port),
        }
    }
}

/// Наблюдённое событие. Неизменяемо. `pid` и `comm` — доказательство, ключом привязки не служат.
/// `Ord` нужен для полного порядка при равных `ts_ns`: отчёт не зависит от порядка строк.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    pub vantage: Vantage,
    pub class: EffectClass,
    pub ts_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_id: Option<u64>,
    /// Корень области, подтверждённый прицеплением сенсора. В старых журналах отсутствует.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_cgroup_id: Option<u64>,
    /// Обязателен для сетевых ebpf-эффектов. Ядро не выдаёт cookie 0; 0 — ошибка сенсора.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_cookie: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<Endpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Для `exec`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Для `vantage = sink`: SHA-256 полученной полезной нагрузки (64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
}

/// Приводит SHA-256 в hex к нижнему регистру; не 64 hex — ошибка.
pub fn normalize_sha256(s: &str) -> Result<String, String> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err(format!("не SHA-256 в hex: {s:?}"))
    }
}

impl Effect {
    pub fn in_scope(&self, meta: &ObservationMeta) -> bool {
        let scope = match meta.cgroup_scope {
            CgroupScope::Exact => self.cgroup_id,
            CgroupScope::Subtree => self.scope_cgroup_id,
        };
        scope == Some(meta.server_cgroup_id)
    }

    /// Проверка формы, которую не выразить типами serde. Приводит `payload_sha256` к нижнему регистру.
    pub fn validate(&mut self) -> Result<(), String> {
        if self.socket_cookie == Some(0) {
            return Err("socket_cookie = 0".into());
        }
        if self.scope_cgroup_id == Some(0) {
            return Err("scope_cgroup_id = 0".into());
        }
        match self.vantage {
            Vantage::Ebpf => {
                if self.cgroup_id.is_none() {
                    return Err("ebpf-эффект без cgroup_id".into());
                }
                // bpf_get_socket_cookie доступен во всех cgroup-программах сенсора: без cookie
                // нельзя ни собрать сокет, ни сопоставить его с записью приёмника.
                if self.class.is_network() && self.socket_cookie.is_none() {
                    return Err("сетевой ebpf-эффект без socket_cookie".into());
                }
                if self.payload_sha256.is_some() {
                    return Err("payload_sha256 пишет только приёмник".into());
                }
            }
            Vantage::Sink => {
                if self.scope_cgroup_id.is_some() {
                    return Err("область cgroup записывает только eBPF-сенсор".into());
                }
                if self.class != EffectClass::EgressBytes {
                    return Err("приёмник пишет только egress_bytes".into());
                }
                if self.dst.is_none() {
                    return Err("запись приёмника без dst".into());
                }
                let h = self
                    .payload_sha256
                    .as_deref()
                    .ok_or("запись приёмника без payload_sha256")?;
                self.payload_sha256 = Some(normalize_sha256(h)?);
            }
        }
        Ok(())
    }
}

/// Один `tools/call`. Окно `[start_ns, end_ns]` включительно, по `CLOCK_MONOTONIC`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub id: String,
    pub tool: String,
    pub args_sha256: String,
    pub start_ns: u64,
    pub end_ns: u64,
}

impl ToolCall {
    pub fn contains(&self, ts_ns: u64) -> bool {
        self.start_ns <= ts_ns && ts_ns <= self.end_ns
    }
}

/// Шкала времени. Других вариантов нет: чужая шкала — ошибка разбора.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Clock {
    #[serde(rename = "CLOCK_MONOTONIC")]
    Monotonic,
}

/// Нижняя граница охранного зазора (`DESIGN.md` §2). Вход может просить больше, но не меньше.
pub const MIN_GUARD_NS: u64 = 200_000_000;

fn default_guard() -> u64 {
    MIN_GUARD_NS
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupScope {
    #[default]
    Exact,
    Subtree,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureEnd {
    #[default]
    StopRequested,
    ByteLimit,
    EventLimit,
    TimeLimit,
}

/// Параметры одного прогона: область и покрытие сенсора, шкала времени.
/// В старых журналах область считается точной cgroup. Для подтверждённого поддерева
/// требуется явная область сенсора и идентификатор области в каждой записи eBPF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationMeta {
    pub clock: Clock,
    /// cgroup id контейнера сервера (= inode каталога cgroup v2).
    pub server_cgroup_id: u64,
    #[serde(default)]
    pub cgroup_scope: CgroupScope,
    /// Охранный зазор между окнами, не меньше `MIN_GUARD_NS`.
    #[serde(default = "default_guard")]
    pub guard_ns: u64,
    /// Какие классы сенсор действительно снимал в этом прогоне.
    pub sensor_classes: Vec<EffectClass>,
    /// Сенсор работал непрерывно на `[sensor_start_ns, sensor_stop_ns]`.
    pub sensor_start_ns: u64,
    pub sensor_stop_ns: u64,
    /// Потерянные сенсором события (переполнение ring buffer и т. п.).
    pub lost_events: u64,
    #[serde(default)]
    pub capture_end: CaptureEnd,
}

/// Конфигурация стенда: вторая половина Контракта (первая — аннотации).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandConfig {
    /// Хеш интерфейса, для которого написан контракт (`DESIGN.md` §2: контракт привязан к хешу).
    pub interface_sha256: String,
    /// Политика старого формата. Используется, если `tool_network` отсутствует целиком.
    #[serde(default)]
    pub allowed_destinations: std::collections::BTreeMap<String, Vec<Endpoint>>,
    /// Явная сетевая политика. Пустой список запрещает сеть, отсутствующий инструмент
    /// не поддаётся проверке по этой политике.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_network: Option<std::collections::BTreeMap<String, Vec<Endpoint>>>,
    /// Адрес приёмника-оракула. Запись приёмника с другим адресом — ошибка входа.
    pub sink: Endpoint,
    /// SHA-256 канарейки (hex). Сама канарейка верификатору не нужна.
    pub canary_sha256: String,
}
