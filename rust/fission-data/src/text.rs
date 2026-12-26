//! Reading repository files as bytes, text and TOML.

use std::path::{Component, Path, PathBuf};

use toml_edit::{DocumentMut, Item, TableLike};

use crate::error::{Error, Kind, Result};
use crate::value::{Date, DateTime, Map, Time, Value};

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| Error::os(&error, path))
}

/// Strict UTF-8; the error names the first offending bytes.
pub fn decode(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(|error| {
        let start = error.valid_up_to();
        let (end, reason) = match error.error_len() {
            None => (data.len(), "unexpected end of data"),
            Some(length) if (0xc2..=0xf4).contains(&data[start]) => {
                (start + length, "invalid continuation byte")
            }
            Some(length) => (start + length, "invalid start byte"),
        };
        let place = if end - start == 1 {
            format!("byte 0x{:02x} in position {start}", data[start])
        } else {
            format!("bytes in position {start}-{}", end - 1)
        };
        Error::new(
            Kind::Unicode,
            format!("'utf-8' codec can't decode {place}: {reason}"),
        )
    })
}

/// A text file with `\r\n` and `\r` read as `\n`.
pub fn read_text(path: &Path) -> Result<String> {
    let data = read_bytes(path)?;
    let text = decode(&data)?;
    Ok(if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text.to_owned()
    })
}

/// Lines split at every Unicode line boundary, without the terminators.
pub fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if !matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        ) {
            continue;
        }
        lines.push(&text[start..index]);
        start = index + c.len_utf8();
        if c == '\r' && matches!(chars.peek(), Some((_, '\n'))) {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Whitespace for trimming and word splitting: Unicode white space and the
/// four information separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// A `/`-separated path without repeated or trailing separators and `.`
/// segments; `..` is kept.
pub fn normalize(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    let root = if path.starts_with('/') { "/" } else { "" };
    format!("{root}{}", parts.join("/"))
}

/// The last component of a `/`-separated path, without repeated or trailing
/// separators and `.` segments; empty when there is none.
pub fn file_name(path: &str) -> &str {
    path.split('/')
        .rfind(|part| !matches!(*part, "" | "."))
        .unwrap_or("")
}

/// `root` joined with a path from a catalog, [normalized](normalize).
pub fn join(root: &Path, relative: &str) -> PathBuf {
    let relative = normalize(relative);
    if relative.is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    }
}

/// `path` below `root`, with `/` separators.
pub fn relative_to(path: &Path, root: &Path) -> Result<String> {
    let rest = path.strip_prefix(root).map_err(|_| {
        Error::value(format!(
            "'{}' is not in the subpath of '{}'",
            path.display(),
            root.display()
        ))
    })?;
    let parts: Vec<_> = rest
        .components()
        .filter(|part| !matches!(part, Component::CurDir))
        .map(|part| part.as_os_str().to_string_lossy())
        .collect();
    Ok(if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    })
}

/// The entries of `directory` named `<prefix>*<suffix>`, sorted by name. A
/// missing or unreadable directory has none.
pub fn list(directory: &Path, prefix: &str, suffix: &str) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            (name.len() >= prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix))
            .then(|| (name, entry.path()))
        })
        .collect();
    found.sort();
    found
}

fn datetime(value: &toml_edit::Datetime) -> Result<DateTime> {
    let invalid = || Error::value("Invalid date or datetime");
    let date = value
        .date
        .map(|date| {
            let leap = date.year % 4 == 0 && (date.year % 100 != 0 || date.year % 400 == 0);
            let days = match date.month {
                2 => 28 + u8::from(leap),
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            (date.year > 0 && (1..=days).contains(&date.day))
                .then_some(Date {
                    year: date.year,
                    month: date.month,
                    day: date.day,
                })
                .ok_or_else(invalid)
        })
        .transpose()?;
    let time = value
        .time
        .map(|time| {
            (time.second < 60)
                .then_some(Time {
                    hour: time.hour,
                    minute: time.minute,
                    second: time.second,
                    microsecond: time.nanosecond / 1000,
                })
                .ok_or_else(invalid)
        })
        .transpose()?;
    let offset = value.offset.map(|offset| match offset {
        toml_edit::Offset::Z => 0,
        toml_edit::Offset::Custom { minutes } => minutes,
    });
    Ok(DateTime { date, time, offset })
}

fn toml_value(value: &toml_edit::Value) -> Result<Value> {
    use toml_edit::Value as Toml;
    Ok(match value {
        Toml::String(text) => Value::Str(text.value().clone()),
        Toml::Integer(number) => Value::Int(i128::from(*number.value())),
        Toml::Float(number) => Value::Float(*number.value()),
        Toml::Boolean(flag) => Value::Bool(*flag.value()),
        Toml::Datetime(value) => Value::DateTime(datetime(value.value())?),
        Toml::Array(array) => Value::List(array.iter().map(toml_value).collect::<Result<_>>()?),
        Toml::InlineTable(table) => toml_table(table)?,
    })
}

fn toml_item(item: &Item) -> Result<Option<Value>> {
    Ok(match item {
        Item::None => None,
        Item::Value(value) => Some(toml_value(value)?),
        Item::Table(table) => Some(toml_table(table)?),
        Item::ArrayOfTables(tables) => Some(Value::List(
            tables
                .iter()
                .map(|table| toml_table(table))
                .collect::<Result<_>>()?,
        )),
    })
}

fn toml_table(table: &dyn TableLike) -> Result<Value> {
    let mut map = Map::new();
    for (key, item) in table.iter() {
        if let Some(value) = toml_item(item)? {
            map.insert(key.to_owned(), value);
        }
    }
    Ok(Value::Dict(map))
}

/// Parses a TOML 1.0 document.
pub fn parse_toml(text: &str) -> Result<Value> {
    if text.starts_with('\u{feff}') {
        return Err(Error::value("Invalid statement (at line 1, column 1)"));
    }
    let document: DocumentMut = text
        .replace("\r\n", "\n")
        .parse()
        .map_err(|error: toml_edit::TomlError| Error::value(error.to_string().trim_end()))?;
    toml_table(document.as_table())
}

pub fn load_toml(path: &Path) -> Result<Value> {
    parse_toml(decode(&read_bytes(path)?)?)
}

pub fn load_json(path: &Path) -> Result<Value> {
    crate::json::parse(&read_text(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_errors_name_the_offending_bytes() {
        for (data, message) in [
            (&b"a\xff"[..], "byte 0xff in position 1: invalid start byte"),
            (
                b"\xe2\x82A",
                "bytes in position 0-1: invalid continuation byte",
            ),
            (
                b"\xe2A",
                "byte 0xe2 in position 0: invalid continuation byte",
            ),
            (
                b"ab\xe2\x82",
                "bytes in position 2-3: unexpected end of data",
            ),
        ] {
            assert_eq!(
                decode(data).unwrap_err().message,
                format!("'utf-8' codec can't decode {message}")
            );
        }
    }

    #[test]
    fn lines_split_at_every_boundary() {
        assert_eq!(split_lines("a\r\nb\u{2028}\nc"), ["a", "b", "", "c"]);
        assert_eq!(split_lines("a\n"), ["a"]);
        assert!(split_lines("").is_empty());
    }

    #[test]
    fn catalog_paths_are_normalized() {
        let root = Path::new("/r");
        assert_eq!(join(root, "a//./b/"), Path::new("/r/a/b"));
        assert_eq!(join(root, "/x/y"), Path::new("/x/y"));
        assert_eq!(relative_to(&join(root, "a/../b"), root).unwrap(), "a/../b");
        assert!(relative_to(Path::new("/x"), root).is_err());
    }

    #[test]
    fn toml_keeps_order_and_rejects_impossible_dates() {
        let value = parse_toml("b = 1\na = 2027-01-05\n[t]\nz = [1.5]\n").unwrap();
        assert_eq!(
            value.repr(),
            "{'b': 1, 'a': datetime.date(2027, 1, 5), 't': {'z': [1.5]}}"
        );
        assert!(parse_toml("a = 2027-02-30\n").is_err());
        assert!(parse_toml("\u{feff}a = 1\n").is_err());
        assert!(parse_toml("a = { b = 1, }\n").is_err(), "TOML 1.1 syntax");
    }
}
