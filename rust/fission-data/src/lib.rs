//! Validation and building of the fission-data repository: catalogs, native
//! datasets, FPK tables and the FKB knowledge base ([`kb`]). `cargo xtask` is
//! the command line for it.
//!
//! Native datasets are built in two stages: [`compile`] builds the pinned
//! library in the toolchain [`container`], and extraction reads the objects
//! with [`elf`] ([`functiondb`]) or their DWARF with the toolchain's
//! `readelf` ([`typedb`]).
//!
//! The data rules compare values loosely typed as they were read (TOML and
//! JSON), so they are written against [`value::Value`] rather than fixed
//! structures. The formats the rules compare byte for byte (canonical JSON,
//! FPK1 packs) are the ones the builders write.

pub mod ar;
pub mod archive;
pub mod catalog;
pub mod collect;
pub mod compile;
pub mod compilerdb;
pub mod container;
pub mod detection;
pub mod elf;
pub mod error;
pub mod fpk;
pub mod functiondb;
pub mod go;
pub mod json;
pub mod kb;
pub mod matrix;
pub mod measure;
mod pattern;
pub mod policy;
mod repr;
pub mod schema;
pub mod semantic;
pub mod semantic_build;
pub mod semantic_commands;
pub mod sources;
pub mod text;
pub mod toolchains;
pub mod typedb;
mod validate;
pub mod value;

pub use validate::{validate, validate_semantics, Options, Report};
