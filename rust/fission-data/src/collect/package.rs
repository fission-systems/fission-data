//! Reading a `.deb` or a Rust distribution archive in memory.

use std::collections::BTreeMap;
use std::io::Read;

use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use object::read::archive::ArchiveFile;

use super::manifest::Source;
use crate::archive::{self, Limits};
use crate::error::{Error, Result};

const XZ_MAGIC: &[u8] = b"\xfd7zXZ\0";
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";

pub(super) enum Member {
    File(Vec<u8>),
    /// A symbolic or hard link, with its target as written.
    Link {
        target: String,
        hard: bool,
    },
}

/// The member of a `.deb` that holds its files, by name and content.
fn data_tar(data: &[u8]) -> Result<(String, &[u8])> {
    let invalid = || Error::value("not a .deb package");
    let archive = ArchiveFile::parse(data).map_err(|_| invalid())?;
    let (mut format, mut found) = (false, None);
    for member in archive.members() {
        let member = member.map_err(|_| invalid())?;
        let content = member.data(data).map_err(|_| invalid())?;
        if member.name() == b"debian-binary" {
            format = content.starts_with(b"2.");
        } else if member.name().starts_with(b"data.tar") {
            let name = String::from_utf8_lossy(member.name()).into_owned();
            if found.replace((name, content)).is_some() {
                return Err(Error::value("the package has two data.tar members"));
            }
        }
    }
    if !format {
        return Err(invalid());
    }
    found.ok_or_else(|| Error::value("the package has no data.tar member"))
}

/// The decompressed tar archive of a package.
fn tar_stream(source: Source, data: &[u8]) -> Result<Box<dyn Read + '_>> {
    Ok(match source {
        Source::Debian => {
            let (name, data) = data_tar(data)?;
            match name.as_str() {
                "data.tar" => Box::new(data),
                "data.tar.gz" => Box::new(MultiGzDecoder::new(data)),
                "data.tar.xz" => Box::new(XzReader::new(data, true)),
                _ => {
                    return Err(Error::value(format!("unsupported compression: {name}")));
                }
            }
        }
        Source::RustDist if data.starts_with(XZ_MAGIC) => Box::new(XzReader::new(data, true)),
        Source::RustDist if data.starts_with(GZIP_MAGIC) => Box::new(MultiGzDecoder::new(data)),
        Source::RustDist => return Err(Error::value("not a tar.xz or tar.gz archive")),
    })
}

/// The files and links of a package for which `wanted` holds, by their path
/// without a leading `./`. The whole archive is read, within `limits`, and
/// refused if any member names a place outside it.
pub(super) fn read(
    source: Source,
    data: &[u8],
    limits: Limits,
    wanted: &dyn Fn(&str, bool) -> bool,
) -> Result<BTreeMap<String, Member>> {
    let stream = tar_stream(source, data)?;
    let mut members = BTreeMap::new();
    let mut left = limits.bytes;
    archive::walk(stream, limits, "package", |name, entry| {
        let kind = entry.header().entry_type();
        let link = kind.is_symlink() || kind.is_hard_link();
        if !link && (!archive::is_regular(entry) || name.ends_with('/')) {
            return Ok(());
        }
        let mut path = name;
        while let Some(rest) = path.strip_prefix("./") {
            path = rest;
        }
        if !wanted(path, link) {
            return Ok(());
        }
        let member = if link {
            let target = entry.link_name_bytes().unwrap_or_default();
            Member::Link {
                target: String::from_utf8_lossy(&target).into_owned(),
                hard: kind.is_hard_link(),
            }
        } else {
            let content = archive::content(entry, left, limits, "package")?;
            left -= content.len() as u64;
            Member::File(content)
        };
        if members.insert(path.to_owned(), member).is_some() {
            return Err(Error::value(format!(
                "the package holds {path} more than once"
            )));
        }
        Ok(())
    })?;
    Ok(members)
}
