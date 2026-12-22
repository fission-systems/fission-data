//! FPK3 single-file runtime images (`docs/FPK3_SPEC.md`).
//!
//! - [`deep`] is the `Deep` validator and build-time equivalence check of
//!   spec sections 8.4 and 15.
//! - [`reader`] is the runtime reader of spec sections 8 and 17. It shares
//!   the header, directory and `META` checks with [`deep`].
//! - `writer` (cargo feature `writer`) compiles a canonical generation into an
//!   image.
//!
//! The writer and the other two modules share no layout code or constants: each follows the spec
//! text on its own, so a layout mistake in one is caught by the other.

pub mod deep;
mod file;
pub mod reader;
#[cfg(feature = "writer")]
pub mod writer;
