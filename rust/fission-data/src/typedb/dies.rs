//! Reading the DWARF dumps of `readelf`: the debugging information entries of
//! `--debug-dump=info` and the file table of `--debug-dump=rawline`.
//!
//! The dumps are read as the first, Python, builder read them, including what
//! it did not understand; `docs/TYPEDB.md` lists those limits.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::error::{Error, Result};
use crate::text::{file_name, is_space, split_lines};

fn pattern(expression: &str) -> Regex {
    Regex::new(expression).expect("the pattern compiles")
}

static DIE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*<(\d+)><([0-9a-f]+)>:\s*(.*)$"));
static TAG: LazyLock<Regex> = LazyLock::new(|| pattern(r"\((DW_TAG_[a-z_]+)\)"));
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^\s*<[0-9a-f]+>\s+(DW_AT_[a-z_]+)\s*:\s*(.*)$"));
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| pattern(r"<0x([0-9a-f]+)>"));
static FILE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*(\d+)\s+\d+\s+(?:.*?\): )?(.*)$"));

/// One debugging information entry with its attributes as printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Die {
    /// The nesting level; 0 for a compilation unit.
    pub depth: usize,
    /// The offset in `.debug_info`, which references name.
    pub offset: u64,
    /// The `DW_TAG_*` name.
    pub tag: String,
    /// The `DW_AT_*` attributes and their printed values.
    pub attrs: HashMap<String, String>,
}

impl Die {
    pub(crate) fn has(&self, attribute: &str) -> bool {
        self.attrs.contains_key(attribute)
    }

    /// The string of an attribute, empty when it is absent.
    pub(crate) fn string(&self, attribute: &str) -> &str {
        self.attrs.get(attribute).map_or("", |value| string(value))
    }

    /// The entry an attribute refers to.
    pub(crate) fn reference(&self, attribute: &str) -> Option<u64> {
        let value = self.attrs.get(attribute)?;
        let found = REFERENCE.captures(value)?;
        u64::from_str_radix(&found[1], 16).ok()
    }

    /// The number an attribute starts with, if it starts with one.
    pub(crate) fn integer(&self, attribute: &str) -> Result<Option<i128>> {
        let Some(value) = self.attrs.get(attribute) else {
            return Ok(None);
        };
        let token = value
            .split(is_space)
            .find(|token| !token.is_empty())
            .ok_or_else(|| {
                Error::value(format!(
                    "DWARF entry {:#x} has an empty {attribute}",
                    self.offset
                ))
            })?;
        Ok(integer(token.trim_matches(',')))
    }
}

/// The text of a printed string: what follows the note about where the string
/// is stored.
fn string(value: &str) -> &str {
    let value = value.trim_matches(is_space);
    let text = value.rsplit_once("): ").map_or(value, |(_, text)| text);
    text.trim_matches(is_space)
}

/// An integer literal: a sign, then `0x`, `0o` or `0b` digits, or decimal
/// digits without a leading zero. `readelf` writes no digit separators.
fn integer(token: &str) -> Option<i128> {
    let (negative, unsigned) = match token.as_bytes().first() {
        Some(b'-') => (true, &token[1..]),
        Some(b'+') => (false, &token[1..]),
        _ => (false, token),
    };
    let prefixed = |prefix: &str| {
        unsigned
            .get(..2)
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    let (radix, digits) = if prefixed("0x") {
        (16, &unsigned[2..])
    } else if prefixed("0o") {
        (8, &unsigned[2..])
    } else if prefixed("0b") {
        (2, &unsigned[2..])
    } else if unsigned.starts_with('0') && unsigned.bytes().any(|digit| digit != b'0') {
        return None;
    } else {
        (10, unsigned)
    };
    if !digits
        .bytes()
        .all(|digit| char::from(digit).is_digit(radix))
    {
        return None;
    }
    let value = i128::from_str_radix(digits, radix).ok()?;
    Some(if negative { -value } else { value })
}

/// The entries of `readelf --debug-dump=info`, one list per compilation unit,
/// in the order of the dump.
///
/// An entry whose tag is not lowercase, like `DW_TAG_GNU_call_site`, is not
/// read, and its attributes are taken for the entry before it.
pub fn parse_dies(output: &str) -> Vec<Vec<Die>> {
    let mut dies: Vec<Die> = Vec::new();
    for line in split_lines(output) {
        if let Some(found) = DIE.captures(line) {
            let Some(tag) = TAG.captures(&found[3]) else {
                continue;
            };
            let (Ok(depth), Ok(offset)) = (found[1].parse(), u64::from_str_radix(&found[2], 16))
            else {
                continue;
            };
            dies.push(Die {
                depth,
                offset,
                tag: tag[1].to_owned(),
                attrs: HashMap::new(),
            });
            continue;
        }
        if let Some(die) = dies.last_mut() {
            if let Some(found) = ATTRIBUTE.captures(line) {
                die.attrs.insert(
                    found[1].to_owned(),
                    found[2].trim_matches(is_space).to_owned(),
                );
            }
        }
    }
    let mut units: Vec<Vec<Die>> = Vec::new();
    for die in dies {
        match units.last_mut() {
            Some(unit) if die.depth > 0 => unit.push(die),
            _ => units.push(vec![die]),
        }
    }
    units
}

/// The file names of the line table, by the index that `DW_AT_decl_file` uses.
/// Only the last component of a path is kept.
pub fn parse_file_table(output: &str) -> HashMap<i128, String> {
    let mut files = HashMap::new();
    let mut in_table = false;
    for line in split_lines(output) {
        if line.contains("The File Name Table") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if line.trim_matches(is_space).is_empty() {
            in_table = false;
            continue;
        }
        let Some(found) = FILE.captures(line) else {
            continue;
        };
        if let Ok(index) = found[1].parse() {
            let path = found.get(2).map_or("", |name| name.as_str());
            files.insert(index, file_name(path.trim_matches(is_space)).to_owned());
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_literals_with_an_optional_prefix() {
        for (text, value) in [
            ("16", Some(16)),
            ("-7", Some(-7)),
            ("+3", Some(3)),
            ("0x10", Some(16)),
            ("0XfF", Some(255)),
            ("0o17", Some(15)),
            ("0b101", Some(5)),
            ("0", Some(0)),
            ("00", Some(0)),
            ("010", None),
            ("", None),
            ("-", None),
            ("0x", None),
            ("1a", None),
            ("--1", None),
            ("é", None),
        ] {
            assert_eq!(integer(text), value, "{text:?}");
        }
    }

    #[test]
    fn an_attribute_is_read_up_to_its_first_space() {
        let die = |value: &str| Die {
            depth: 1,
            offset: 0x2a,
            tag: "DW_TAG_base_type".to_owned(),
            attrs: HashMap::from([("DW_AT_encoding".to_owned(), value.to_owned())]),
        };
        let read = |value: &str| die(value).integer("DW_AT_encoding").unwrap();
        assert_eq!(read("5\t(signed)"), Some(5));
        assert_eq!(read("8, "), Some(8));
        assert_eq!(read("(signed)"), None);
        assert_eq!(die("1").integer("DW_AT_byte_size").unwrap(), None);
        assert_eq!(
            die("").integer("DW_AT_encoding").unwrap_err().to_string(),
            "DWARF entry 0x2a has an empty DW_AT_encoding"
        );
    }
}
