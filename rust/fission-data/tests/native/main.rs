//! The builders that run the pinned toolchain: the native datasets, compiled
//! and then extracted from the objects, and the fixtures captured from it.

#[path = "../common/mod.rs"]
mod common;

mod capture;
mod compile;
mod elf;
mod functiondb;
mod matrix;
mod support;
mod typedb;
