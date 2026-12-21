//! FPK3 single-file runtime images (`docs/FPK3_SPEC.md`).
//!
//! - [`deep`] is the `Deep` validator and build-time equivalence check of
//!   spec sections 8.4 and 15.
//! - `writer` (cargo feature `writer`) compiles a canonical generation into an
//!   image.
//!
//! The two modules share no layout code or constants: each follows the spec
//! text on its own, so a layout mistake in one is caught by the other.

pub mod deep;
#[cfg(feature = "writer")]
pub mod writer;
