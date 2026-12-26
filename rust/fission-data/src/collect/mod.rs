//! `cargo xtask collect`: names-only images from published packages.
//!
//! A [`Manifest`] pins each downloaded file (a Debian package or a Rust
//! distribution archive) by URL, length and SHA-256, states its licence and
//! where that licence was read, and lists the static libraries to read.
//! [`fetch`] downloads and verifies the files. [`build`] reads the listed
//! members, combines them into one names-only image per platform and reports
//! what was read and named (`docs/FKB_COLLECT.md`).
//!
//! Packages are untrusted input, whatever their digest says: nothing in them is
//! run or written to disk, a member that leaves its archive is refused, links
//! are not followed to read a library, and what an archive expands to is
//! bounded by [`Limits`](crate::archive::Limits).

mod images;
mod manifest;
mod package;

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

pub use images::build;
pub use manifest::{Manifest, Package, Platform, Source};

use crate::error::{Error, Result};
use crate::sources::{self, Transport};

/// Prefixes an error with the package that it is about.
fn in_package<T>(package: &Package, result: Result<T>) -> Result<T> {
    result.map_err(|error| Error::new(error.kind, format!("{}: {error}", package.id)))
}

/// Where the downloaded file of `package` is, below the data directory.
fn downloaded(data: &Path, package: &Package) -> PathBuf {
    data.join("inputs")
        .join(&package.sha256)
        .join(package.file_name())
}

/// The metadata of `path` itself, without following a link; `None` if nothing
/// is there.
fn own_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::os(&error, path)),
    }
}

/// Creates `parent/name` and refuses whatever else is there, a link above all.
fn directory(parent: &Path, name: &str) -> Result<PathBuf> {
    let path = parent.join(name);
    match own_metadata(&path)? {
        Some(metadata) if metadata.is_dir() => {}
        Some(_) => {
            return Err(Error::value(format!(
                "{}: is a link or a file, not a directory",
                path.display()
            )))
        }
        None => fs::create_dir(&path).map_err(|error| Error::os(&error, &path))?,
    }
    Ok(path)
}

/// Downloads the files of the manifest into `data/inputs/<sha256>/` and checks
/// their length and SHA-256. A file that already is there and passes is kept.
pub fn fetch(
    manifest: &Manifest,
    data: &Path,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    fs::create_dir_all(data).map_err(|error| Error::os(&error, data))?;
    let inputs = directory(data, "inputs")?;
    for package in &manifest.packages {
        in_package(package, fetch_package(package, &inputs, transport, report))?;
    }
    report(format!(
        "ok: {} package file(s) fetched and verified",
        manifest.packages.len()
    ));
    Ok(())
}

fn fetch_package(
    package: &Package,
    inputs: &Path,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    let store = directory(inputs, &package.sha256)?;
    let file = store.join(package.file_name());
    // Only a file of its own counts as fetched.
    if own_metadata(&file)?.is_some_and(|metadata| !metadata.is_file()) {
        fs::remove_file(&file).map_err(|error| Error::os(&error, &file))?;
    }
    let pinned = sources::Pinned {
        url: &package.url,
        name: package.file_name(),
        bytes: package.size,
        sha256: &package.sha256,
    };
    sources::fetch_pinned(&pinned, &store, transport, report)
}

/// Writes `content` to `directory/name`: the name is there only with all of
/// it, and nothing is written through a link.
fn publish(directory: &Path, name: &str, content: &[u8]) -> Result<()> {
    let unfinished = directory.join(format!("{name}.part"));
    let target = directory.join(name);
    sources::discard(&unfinished);
    let outcome = sources::create_file(&unfinished)
        .and_then(|mut file| file.write_all(content))
        .and_then(|()| fs::rename(&unfinished, &target));
    if let Err(error) = outcome {
        sources::discard(&unfinished);
        return Err(Error::os(&error, &target));
    }
    Ok(())
}
