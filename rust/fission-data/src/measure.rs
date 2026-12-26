//! Measurements of byte identification over real static libraries: how many
//! hashes a lookup by bytes costs, and how often code of other libraries
//! matches the implementations of a knowledge base (docs/FPK3_SPEC.md,
//! section 10.2).
//!
//! They read the x86-64 relocatable objects of `ar` archives. Archives are
//! added and functions are chosen in the order Python's `random` module gave
//! for a seed, so the recorded figures can be reproduced.

mod collisions;
mod masks;
mod objects;
mod random;

pub use collisions::collisions;
pub use masks::{
    distribution, functions, hashes, relocation_masks, Corpus, Distribution, Hashes, Masked,
};
pub use objects::members;

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// The bytes of a file.
fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| Error::os(&error, path))
}

/// Appends every entry below `directory` whose name ends in `.a`. Links to
/// directories are not followed, and a missing directory has no entries.
fn archives_below(directory: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
    if !directory.is_dir() {
        return Ok(());
    }
    let os = |error| Error::os(&error, directory);
    for entry in std::fs::read_dir(directory).map_err(os)? {
        let entry = entry.map_err(os)?;
        let path = entry.path();
        if entry.file_name().as_encoded_bytes().ends_with(b".a") {
            found.push(path.clone());
        }
        if entry.file_type().map_err(os)?.is_dir() {
            archives_below(&path, found)?;
        }
    }
    Ok(())
}
