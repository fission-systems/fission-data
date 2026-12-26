//! Reference Rust reader for Fission Knowledge Base (FKB) v2 artifacts.

mod byte_identification;
pub mod canonical;
pub mod detection;
pub mod error;
pub mod fpk2;
pub mod fpk3;
pub mod generation;
#[doc(hidden)]
pub mod identity;
#[cfg(all(feature = "install", any(unix, windows)))]
pub mod install;
#[cfg(feature = "writer")]
pub mod names;
pub mod provenance;
pub mod release;
pub mod resolver;
#[doc(hidden)]
pub mod synthetic;
pub mod target;
pub mod trust;

pub use error::{Error, Result};
pub use provenance::{KnowledgeClaimProvenance, KnowledgeProvenance};
