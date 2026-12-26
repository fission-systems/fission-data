//! The Go build-info blob (`\xff Go buildinf:`), as written by the Go linker
//! and read by `debug/buildinfo`.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::go::image::Image;

const MAGIC: &[u8] = b"\xff Go buildinf:";
const HEADER_SIZE: usize = 32;
const ALIGN: u64 = 16;
// Go's runtime/debug modinfo framing sentinels (16 bytes each).
const MODINFO_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODINFO_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";

/// The toolchain version and module metadata embedded in a Go image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub go_version: String,
    pub path: Option<String>,
    pub main_module: Option<String>,
    pub deps: Vec<(String, String)>,
    pub settings: BTreeMap<String, String>,
}

impl BuildInfo {
    pub fn setting(&self, key: &str) -> Option<&str> {
        self.settings.get(key).map(String::as_str)
    }
}

fn uvarint(data: &[u8], position: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *data
            .get(*position)
            .ok_or_else(|| Error::value("truncated varint in build info"))?;
        *position += 1;
        if index == 9 && byte > 1 {
            return Err(Error::value("build info varint overflows"));
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::value("build info varint is too long"))
}

fn decode_bytes<'a>(data: &'a [u8], position: &mut usize) -> Result<&'a [u8]> {
    let length = usize::try_from(uvarint(data, position)?)
        .map_err(|_| Error::value("build info string length is out of range"))?;
    let end = position
        .checked_add(length)
        .ok_or_else(|| Error::value("build info string length overflows"))?;
    let bytes = data
        .get(*position..end)
        .ok_or_else(|| Error::value("build info string is truncated"))?;
    *position = end;
    Ok(bytes)
}

fn decode_string<'a>(data: &'a [u8], position: &mut usize) -> Result<&'a str> {
    let bytes = decode_bytes(data, position)?;
    std::str::from_utf8(bytes).map_err(|_| Error::value("build info string is not UTF-8"))
}

fn decode_module_string(data: &[u8], position: &mut usize) -> Result<String> {
    let mut bytes = decode_bytes(data, position)?;
    if bytes.len() >= MODINFO_START.len() + MODINFO_END.len()
        && bytes.starts_with(MODINFO_START)
        && bytes.ends_with(MODINFO_END)
    {
        bytes = &bytes[MODINFO_START.len()..bytes.len() - MODINFO_END.len()];
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::value("build info string is not UTF-8"))
}

fn parse_module_info(
    module: &str,
) -> (
    Option<String>,
    Option<String>,
    Vec<(String, String)>,
    BTreeMap<String, String>,
) {
    let module = if module.len() >= 33 && module.as_bytes()[module.len() - 17] == b'\n' {
        module.get(16..module.len() - 16).unwrap_or("")
    } else {
        ""
    };
    let mut path = None;
    let mut main_module = None;
    let mut deps = Vec::new();
    let mut settings = BTreeMap::new();
    for line in module.split('\n') {
        let mut parts = line.split('\t');
        let Some(kind) = parts.next() else {
            continue;
        };
        match kind {
            "path" => {
                if let Some(value) = parts.next() {
                    path = Some(value.to_owned());
                }
            }
            "mod" => {
                if let Some(value) = parts.next() {
                    main_module = Some(value.to_owned());
                }
            }
            "dep" => {
                if let (Some(dep_path), Some(version)) = (parts.next(), parts.next()) {
                    deps.push((dep_path.to_owned(), version.to_owned()));
                }
            }
            "build" => {
                if let Some(value) = parts.next() {
                    if let Some((key, value)) = value.split_once('=') {
                        settings.insert(key.to_owned(), value.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    (path, main_module, deps, settings)
}

fn parse_inline(
    data: &[u8],
    header: &[u8],
) -> Result<(
    String,
    Option<String>,
    Option<String>,
    Vec<(String, String)>,
    BTreeMap<String, String>,
)> {
    let flags = header[15];
    if flags & 0x2 != 0 {
        let mut position = HEADER_SIZE;
        let version = decode_string(data, &mut position)?.to_owned();
        let module = decode_module_string(data, &mut position)?;
        let (path, main_module, deps, settings) = parse_module_info(&module);
        Ok((version, path, main_module, deps, settings))
    } else {
        Err(Error::value(
            "pointer build info is not handled by the inline reader",
        ))
    }
}

fn parse_pointer(
    image: &Image<'_>,
    header: &[u8],
) -> Result<(
    String,
    Option<String>,
    Option<String>,
    Vec<(String, String)>,
    BTreeMap<String, String>,
)> {
    let ptr_size = header[14];
    if !matches!(ptr_size, 4 | 8) {
        return Err(Error::value("invalid build info pointer size"));
    }
    let big_endian = header[15] & 1 != 0;
    if big_endian {
        return Err(Error::value("big-endian build info is not supported"));
    }
    let ptr = |offset: usize| -> Result<u64> {
        if ptr_size == 4 {
            let bytes = header
                .get(offset..offset + 4)
                .ok_or_else(|| Error::value("truncated build info pointer"))?;
            Ok(u64::from(u32::from_le_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::value("short build info pointer"))?,
            )))
        } else {
            let bytes = header
                .get(offset..offset + 8)
                .ok_or_else(|| Error::value("truncated build info pointer"))?;
            Ok(u64::from_le_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::value("short build info pointer"))?,
            ))
        }
    };
    let read_string = |address: u64| -> Result<String> {
        let sizes = image.slice(address, u64::from(ptr_size) * 2)?;
        let (data_addr, data_len) = if ptr_size == 4 {
            (
                u64::from(u32::from_le_bytes(
                    sizes[..4]
                        .try_into()
                        .map_err(|_| Error::value("short string header"))?,
                )),
                u64::from(u32::from_le_bytes(
                    sizes[4..8]
                        .try_into()
                        .map_err(|_| Error::value("short string header"))?,
                )),
            )
        } else {
            (
                u64::from_le_bytes(
                    sizes[..8]
                        .try_into()
                        .map_err(|_| Error::value("short string header"))?,
                ),
                u64::from_le_bytes(
                    sizes[8..16]
                        .try_into()
                        .map_err(|_| Error::value("short string header"))?,
                ),
            )
        };
        let bytes = image.slice(data_addr, data_len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Error::value("build info string is not UTF-8"))
    };
    let version = read_string(ptr(16)?)?;
    let module = read_string(ptr(16 + usize::from(ptr_size))?)?;
    let (path, main_module, deps, settings) = parse_module_info(&module);
    Ok((version, path, main_module, deps, settings))
}

fn try_header(image: &Image<'_>, start: &[u8]) -> Option<BuildInfo> {
    if start.len() < HEADER_SIZE || !start.starts_with(MAGIC) {
        return None;
    }
    let header = &start[..HEADER_SIZE];
    let result = if header[15] & 0x2 != 0 {
        parse_inline(start, header)
    } else {
        parse_pointer(image, header)
    };
    let (go_version, path, main_module, deps, settings) = result.ok()?;
    if go_version.is_empty() {
        return None;
    }
    Some(BuildInfo {
        go_version,
        path,
        main_module,
        deps,
        settings,
    })
}

/// Finds and decodes the build-info blob, if the image has a valid one.
pub(crate) fn find(image: &Image<'_>) -> Option<BuildInfo> {
    if let Some(section) = image.section(".go.buildinfo") {
        if let Some(start) = image.read(section.address, section.size) {
            if let Some(info) = try_header(image, start) {
                return Some(info);
            }
        }
        if let Some(start) = image.section_bytes(section) {
            if let Some(info) = try_header(image, start) {
                return Some(info);
            }
        }
    }
    for segment in image.segments() {
        let Ok(bytes) = image.slice(segment.vaddr, segment.file_size) else {
            continue;
        };
        let mut offset = (ALIGN - segment.vaddr % ALIGN) % ALIGN;
        while offset + HEADER_SIZE as u64 <= segment.file_size {
            let position = usize::try_from(offset).ok()?;
            if bytes[position..].starts_with(MAGIC) {
                if let Some(info) = try_header(image, &bytes[position..]) {
                    return Some(info);
                }
            }
            offset += ALIGN;
        }
    }
    None
}
