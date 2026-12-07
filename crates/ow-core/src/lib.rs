//! OpenWitness ядро: модель событий, хеш интерфейса, привязка, вердикт, оракул, политика.
//!
//! Чистый Rust без сети и без Linux-зависимостей. Дизайн — `DESIGN.md` §2, §4, §6.
//!
//! Слои не смешиваются: вердикт выносится только по аннотациям и конфигурации стенда
//! (`verify`), сверка с оракулом (`oracle`) и разница с базовой версией (`delta`)
//! лежат рядом в отчёте и на вердикт не влияют.

pub mod bind;
pub mod delta;
pub mod effects;
pub mod interface;
pub mod model;
pub mod oracle;
pub mod policy;
pub mod run;
pub mod verify;

pub use policy::derive_policy;
pub use run::RunInput;
pub use verify::{Rule, Verdict, VerdictReport, verify};
