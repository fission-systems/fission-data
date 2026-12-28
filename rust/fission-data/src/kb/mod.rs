//! The FKB v2 knowledge base: the rules that records, provenance, trust and
//! FPK2 tables must follow, and the builders that write datasets under them.
//!
//! The reader of the finished data is the `fission-kb` crate; canonical JSON,
//! identity keys, digests and the FPK2 container come from there. Records are
//! [`Value`](crate::value::Value)s, because the rules check documents whose
//! types are only as good as the file they came from. A rejected input is an
//! [`Error`](crate::error::Error) whose message says why.

pub mod artifacts;
pub mod authority;
pub mod capture;
pub mod checks;
pub mod committed;
pub mod common;
pub mod envelope;
pub mod extractors;
pub mod fpk2;
pub mod generation;
pub mod identity;
pub mod layout_probe;
pub mod ledger;
pub mod pack_capture;
pub mod pack_facts;
pub mod packs;
pub mod policies;
pub mod provenance;
pub mod references;
pub mod registry;
pub(crate) mod release;
pub mod scale;
pub mod self_identification;
pub mod semantic;
pub mod trust;
pub mod zlib;
