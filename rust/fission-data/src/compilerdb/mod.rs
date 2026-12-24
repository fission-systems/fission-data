//! CompilerDB: what the pinned toolchains do, measured in their containers.
//!
//! [`probe::probe`] measures one toolchain on one platform and returns an
//! observation, which is committed below [`OBSERVATIONS`]. [`dataset`] builds
//! the knowledge base records from the observations alone, so that the
//! dataset can be rebuilt byte for byte without a container.

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::{Error, Result};
use crate::kb::common::sha256_hex;
use crate::text::read_bytes;
use crate::toolchains::{Pins, Toolchain};

pub mod archive;
pub mod container;
pub mod dataset;
pub mod measure;
pub mod probe;

/// The probe programs.
pub const PROBES: &str = "fixtures/compilerdb/probes";
/// Every file of [`PROBES`], in name order.
pub const PROBE_FILES: [&str; 10] = [
    "callconv.c",
    "callconv_aarch64.S",
    "callconv_x86_64.S",
    "defaults.c",
    "defaults_main.c",
    "layout.c",
    "preserved.c",
    "preserved_aarch64.S",
    "preserved_x86_64.S",
    "pressure.c",
];
/// The committed observations.
pub const OBSERVATIONS: &str = "fixtures/compilerdb/observations";
pub const OBSERVATION_SCHEMA: &str = "fission-kb/compilerdb-observation/1";

/// The file name of the observation of a toolchain on a platform.
#[must_use]
pub fn observation_name(toolchain: &str, platform: &str) -> String {
    format!("{toolchain}.{}.json", platform.replace('/', "-"))
}

/// The SHA-256 of each probe program.
pub fn probe_digests(root: &Path) -> Result<BTreeMap<String, String>> {
    PROBE_FILES
        .iter()
        .map(|name| {
            let bytes = read_bytes(&root.join(PROBES).join(name))?;
            Ok(((*name).to_owned(), sha256_hex(&bytes)))
        })
        .collect()
}

/// The image of one platform that a toolchain runs in, named by the digest of
/// its manifest.
pub fn image_reference(pins: &Pins, toolchain: &Toolchain, platform: &str) -> Result<String> {
    let id = &toolchain.id;
    let container = match &toolchain.environment {
        Some(environment) => pins.toolchain(environment)?,
        None => toolchain,
    };
    let manifest = container
        .platform(platform)
        .and_then(|entry| entry.manifest.as_deref())
        .ok_or_else(|| Error::value(format!("{id}: no image manifest for {platform}")))?;
    let repository = container
        .image
        .as_deref()
        .and_then(|image| image.split_once('@'))
        .map(|(name, _)| name.rsplit_once(':').map_or(name, |(name, _)| name))
        .ok_or_else(|| Error::value(format!("{id}: the image is not digest-pinned")))?;
    Ok(format!("{repository}@{manifest}"))
}
