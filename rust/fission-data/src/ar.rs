//! Members of `ar` archives, the format of a static library.

use crate::error::{Error, Result};

pub const MAGIC: &[u8] = b"!<arch>\n";
const HEADER: usize = 60;
/// Name fields of the symbol and long name tables.
const TABLES: [&[u8]; 3] = [b"/", b"//", b"/SYM64/"];

/// A member or table as the archive stores it.
#[derive(Debug, Clone, Copy)]
pub struct Stored<'a> {
    /// The name field of its header, without the padding.
    pub field: &'a [u8],
    /// What the archive holds of its data.
    pub data: &'a [u8],
    /// Whether the archive ends before the size its header gives.
    pub cut_short: bool,
}

impl Stored<'_> {
    /// Whether it is a symbol table or the table of long names.
    #[must_use]
    pub fn is_table(&self) -> bool {
        TABLES.contains(&self.field)
    }
}

/// Every header of an archive with its data, and where the last one ends.
/// A file that is no archive has none.
pub fn stored(data: &[u8]) -> Result<(Vec<Stored<'_>>, usize)> {
    let mut found = Vec::new();
    if !data.starts_with(MAGIC) {
        return Ok((found, 0));
    }
    let mut at = MAGIC.len();
    while let Some(header) = data.get(at..at + HEADER) {
        let size: usize = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|field| field.trim().parse().ok())
            .ok_or_else(|| Error::value(format!("invalid archive member size at byte {at}")))?;
        let start = at + HEADER;
        let end = start.saturating_add(size).min(data.len());
        found.push(Stored {
            field: header[..16].trim_ascii_end(),
            data: &data[start..end],
            cut_short: end - start < size,
        });
        at = start + size + size % 2;
    }
    Ok((found, at))
}

/// The name that the table of long names holds at `offset`.
fn long_name(table: &[u8], offset: &[u8]) -> Option<String> {
    let offset: usize = std::str::from_utf8(offset).ok()?.parse().ok()?;
    let rest = table.get(offset..)?;
    let end = rest.windows(2).position(|pair| pair == b"/\n")?;
    String::from_utf8(rest[..end].to_vec()).ok()
}

/// The members of a static library as GNU `ar` writes it, each with its name,
/// in the order of the archive. Names need not be unique.
pub fn library(data: &[u8]) -> Result<Vec<(String, &[u8])>> {
    if !data.starts_with(MAGIC) {
        return Err(Error::value("not a static library"));
    }
    let (stored, end) = stored(data)?;
    if end < data.len() {
        return Err(Error::value("the archive ends within a member header"));
    }
    let mut long_names: &[u8] = b"";
    let mut members = Vec::new();
    for member in stored {
        if member.cut_short {
            return Err(Error::value("the archive ends within a member"));
        }
        if member.field == b"//" {
            long_names = member.data;
        }
        if member.is_table() {
            continue;
        }
        let name = match member.field.strip_prefix(b"/") {
            Some(offset) => long_name(long_names, offset),
            None => member
                .field
                .strip_suffix(b"/")
                .and_then(|name| String::from_utf8(name.to_vec()).ok()),
        };
        let name = name.ok_or_else(|| {
            Error::value(format!(
                "unreadable member name {}",
                String::from_utf8_lossy(member.field)
            ))
        })?;
        members.push((name, member.data));
    }
    Ok(members)
}
