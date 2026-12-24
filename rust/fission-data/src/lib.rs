//! Validation of the fission-data repository: catalogs, native datasets and
//! FPK tables. `cargo xtask validate` is the command line for it.
//!
//! The data rules compare values loosely typed as they were read (TOML and
//! JSON), so they are written against [`value::Value`] rather than fixed
//! structures. The formats the rules compare byte for byte (canonical JSON,
//! FPK1 packs) are the ones the Python builders under `tools/` write.

pub mod catalog;
pub mod error;
pub mod fpk;
pub mod json;
mod pattern;
pub mod policy;
mod repr;
pub mod schema;
pub mod semantic;
pub mod semantic_build;
pub mod text;
pub mod typedb;
mod validate;
pub mod value;

pub use validate::{validate, validate_semantics, Options, Report};
