//! Reference Rust reader for Fission Knowledge Base (FKB) v2 artifacts.

mod byte_identification;
pub mod canonical;
pub mod error;
pub mod fpk2;
pub mod fpk3;
pub mod generation;
#[cfg(feature = "writer")]
pub mod names;
pub mod provenance;
pub mod resolver;
pub mod target;
pub mod trust;

pub use error::{Error, Result};
pub use provenance::{KnowledgeClaimProvenance, KnowledgeProvenance};
