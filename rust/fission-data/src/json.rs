//! JSON as the datasets define it.
//!
//! Committed records are compared byte for byte with [`canonical`] and hashed
//! over it: sorted keys, no spaces, ASCII only. The reader accepts what that
//! writer can produce, including `NaN` and `Infinity`, and names errors by
//! line, column and character offset.

use std::cell::Cell;

use crate::error::{Error, Kind, Result};
use crate::repr::{repr_float, repr_str};
use crate::value::{Map, Value};

/// Deepest nesting that is read.
const MAX_DEPTH: usize = 512;

struct Parser {
    chars: Vec<char>,
    depth: usize,
    /// The first escaped surrogate that no string can hold.
    surrogate: Cell<Option<u32>>,
    /// Reject duplicate keys and number tokens that are not integers.
    strict: bool,
}

impl Parser {
    fn error(&self, message: &str, position: usize) -> Error {
        let before = &self.chars[..position.min(self.chars.len())];
        let line = before.iter().filter(|&&c| c == '\n').count() + 1;
        let column = match before.iter().rposition(|&c| c == '\n') {
            Some(newline) => position - newline,
            None => position + 1,
        };
        Error::new(
            Kind::Json,
            format!("{message}: line {line} column {column} (char {position})"),
        )
    }

    fn peek(&self, position: usize) -> Option<char> {
        self.chars.get(position).copied()
    }

    fn skip_space(&self, mut position: usize) -> usize {
        while matches!(self.peek(position), Some(' ' | '\t' | '\n' | '\r')) {
            position += 1;
        }
        position
    }

    fn literal(&self, position: usize, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(index, c)| self.peek(position + index) == Some(c))
    }

    fn value(&mut self, position: usize) -> Result<(Value, usize)> {
        let constant = match self.peek(position) {
            Some('N' | 'I') if self.strict => self.non_finite(position)?,
            Some('"') => {
                let (text, end) = self.string(position + 1)?;
                return Ok((Value::Str(text), end));
            }
            Some(open @ ('{' | '[')) => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(Error::type_error("JSON is nested too deeply"));
                }
                let parsed = if open == '{' {
                    self.object(position + 1)?
                } else {
                    self.array(position + 1)?
                };
                self.depth -= 1;
                return Ok(parsed);
            }
            Some('n') => Some(("null", Value::None)),
            Some('t') => Some(("true", Value::Bool(true))),
            Some('f') => Some(("false", Value::Bool(false))),
            Some('N') => Some(("NaN", Value::Float(f64::NAN))),
            Some('I') => Some(("Infinity", Value::Float(f64::INFINITY))),
            Some('-') if self.literal(position, "-Infinity") => {
                if self.strict {
                    return Err(not_canonical("-Infinity"));
                }
                Some(("-Infinity", Value::Float(f64::NEG_INFINITY)))
            }
            _ => None,
        };
        match constant {
            Some((text, value)) if self.literal(position, text) => {
                Ok((value, position + text.len()))
            }
            Some(_) => Err(self.error("Expecting value", position)),
            None => self.number(position),
        }
    }

    fn digits(&self, mut position: usize) -> usize {
        while matches!(self.peek(position), Some('0'..='9')) {
            position += 1;
        }
        position
    }

    fn number(&self, start: usize) -> Result<(Value, usize)> {
        let mut position = start;
        if self.peek(position) == Some('-') {
            position += 1;
        }
        position = match self.peek(position) {
            Some('0') => position + 1,
            Some('1'..='9') => self.digits(position),
            _ => return Err(self.error("Expecting value", start)),
        };
        let mut integral = true;
        if self.peek(position) == Some('.') && self.digits(position + 1) > position + 1 {
            position = self.digits(position + 1);
            integral = false;
        }
        if matches!(self.peek(position), Some('e' | 'E')) {
            let sign = usize::from(matches!(self.peek(position + 1), Some('+' | '-')));
            let end = self.digits(position + 1 + sign);
            if end > position + 1 + sign {
                position = end;
                integral = false;
            }
        }
        let text: String = self.chars[start..position].iter().collect();
        if self.strict && !integral {
            return Err(not_canonical(&text));
        }
        let value = if integral {
            Value::Int(
                text.parse()
                    .map_err(|_| Error::value(format!("integer is too large: {text}")))?,
            )
        } else {
            Value::Float(
                text.parse()
                    .map_err(|_| Error::value(format!("invalid number: {text}")))?,
            )
        };
        Ok((value, position))
    }

    fn hex4(&self, position: usize, report: usize) -> Result<u32> {
        let mut code = 0;
        for index in position..position + 4 {
            let digit = self
                .peek(index)
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| self.error("Invalid \\uXXXX escape", report))?;
            code = code * 16 + digit;
        }
        Ok(code)
    }

    /// Reads a string whose opening quote is just before `position`.
    fn string(&self, mut position: usize) -> Result<(String, usize)> {
        let begin = position - 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek(position) else {
                return Err(self.error("Unterminated string starting at", begin));
            };
            match c {
                '"' => return Ok((out, position + 1)),
                '\\' => {}
                '\0'..='\x1f' => return Err(self.error("Invalid control character at", position)),
                _ => {
                    out.push(c);
                    position += 1;
                    continue;
                }
            }
            let Some(escape) = self.peek(position + 1) else {
                return Err(self.error("Unterminated string starting at", begin));
            };
            if escape != 'u' {
                out.push(match escape {
                    '"' | '\\' | '/' => escape,
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    _ => return Err(self.error("Invalid \\escape", position)),
                });
                position += 2;
                continue;
            }
            let digits = position + 2;
            if digits + 4 >= self.chars.len() {
                return Err(self.error("Invalid \\uXXXX escape", position + 1));
            }
            let mut code = self.hex4(digits, position + 1)?;
            position += 6;
            if (0xd800..0xdc00).contains(&code)
                && position + 6 < self.chars.len()
                && self.literal(position, "\\u")
            {
                let low = self.hex4(position + 2, position + 1)?;
                if (0xdc00..0xe000).contains(&low) {
                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                    position += 6;
                }
            }
            out.push(char::from_u32(code).unwrap_or_else(|| {
                if self.surrogate.get().is_none() {
                    self.surrogate.set(Some(code));
                }
                char::REPLACEMENT_CHARACTER
            }));
        }
    }

    /// `NaN` and `Infinity`, which the canonical profile rejects.
    fn non_finite(&self, position: usize) -> Result<Option<(&'static str, Value)>> {
        match ["NaN", "Infinity"]
            .into_iter()
            .find(|text| self.literal(position, text))
        {
            Some(text) => Err(not_canonical(text)),
            None => Ok(None),
        }
    }

    fn object(&mut self, position: usize) -> Result<(Value, usize)> {
        let mut map = Map::new();
        let mut duplicate: Option<String> = None;
        let mut position = self.skip_space(position);
        if self.peek(position) == Some('}') {
            return Ok((Value::Dict(map), position + 1));
        }
        loop {
            if self.peek(position) != Some('"') {
                return Err(self.error(
                    "Expecting property name enclosed in double quotes",
                    position,
                ));
            }
            let (key, end) = self.string(position + 1)?;
            position = self.skip_space(end);
            if self.peek(position) != Some(':') {
                return Err(self.error("Expecting ':' delimiter", position));
            }
            let (value, end) = self.value(self.skip_space(position + 1))?;
            if map.contains_key(&key) && duplicate.is_none() {
                duplicate = Some(key.clone());
            }
            map.insert(key, value);
            position = self.skip_space(end);
            match self.peek(position) {
                Some('}') => {
                    // Reported when the object is complete.
                    if let Some(key) = duplicate.filter(|_| self.strict) {
                        return Err(Error::value(format!(
                            "duplicate object key {}",
                            repr_str(&key)
                        )));
                    }
                    return Ok((Value::Dict(map), position + 1));
                }
                Some(',') => position = self.skip_space(position + 1),
                _ => return Err(self.error("Expecting ',' delimiter", position)),
            }
        }
    }

    fn array(&mut self, position: usize) -> Result<(Value, usize)> {
        let mut items = Vec::new();
        let mut position = self.skip_space(position);
        if self.peek(position) == Some(']') {
            return Ok((Value::List(items), position + 1));
        }
        loop {
            let (value, end) = self.value(position)?;
            items.push(value);
            position = self.skip_space(end);
            match self.peek(position) {
                Some(']') => return Ok((Value::List(items), position + 1)),
                Some(',') => position = self.skip_space(position + 1),
                _ => return Err(self.error("Expecting ',' delimiter", position)),
            }
        }
    }
}

fn not_canonical(token: &str) -> Error {
    Error::value(format!("non-canonical number token {}", repr_str(token)))
}

/// Parses one JSON document.
pub fn parse(text: &str) -> Result<Value> {
    parse_with(text, false)
}

/// [`parse`] for the canonical profile: a duplicate key or a number that is
/// not an integer is an error.
pub fn parse_strict(text: &str) -> Result<Value> {
    parse_with(text, true)
}

fn parse_with(text: &str, strict: bool) -> Result<Value> {
    let mut parser = Parser {
        chars: text.chars().collect(),
        depth: 0,
        surrogate: Cell::new(None),
        strict,
    };
    if text.starts_with('\u{feff}') {
        return Err(parser.error("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let (value, end) = parser.value(parser.skip_space(0))?;
    let end = parser.skip_space(end);
    if end != parser.chars.len() {
        return Err(parser.error("Extra data", end));
    }
    if let Some(code) = parser.surrogate.get() {
        return Err(Error::type_error(format!(
            "unpaired surrogate \\u{code:04x} in a JSON string"
        )));
    }
    Ok(value)
}

fn utf16(bytes: &[u8], read: fn([u8; 2]) -> u16) -> Result<String> {
    let units = bytes.chunks(2).map(|pair| match pair {
        [a, b] => Ok(read([*a, *b])),
        _ => Err(Error::new(Kind::Unicode, "truncated UTF-16 data")),
    });
    String::from_utf16(&units.collect::<Result<Vec<_>>>()?)
        .map_err(|_| Error::new(Kind::Unicode, "invalid UTF-16 data"))
}

fn utf32(bytes: &[u8], read: fn([u8; 4]) -> u32) -> Result<String> {
    bytes
        .chunks(4)
        .map(|unit| {
            <[u8; 4]>::try_from(unit)
                .ok()
                .and_then(|unit| char::from_u32(read(unit)))
                .ok_or_else(|| Error::new(Kind::Unicode, "invalid UTF-32 data"))
        })
        .collect()
}

/// Parses a JSON file read as bytes; UTF-8, UTF-16 and UTF-32 are recognised.
pub fn parse_bytes(data: &[u8]) -> Result<Value> {
    let text = match data {
        [0xff, 0xfe, 0, 0, rest @ ..] => utf32(rest, u32::from_le_bytes)?,
        [0, 0, 0xfe, 0xff, rest @ ..] => utf32(rest, u32::from_be_bytes)?,
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes)?,
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes)?,
        [0xef, 0xbb, 0xbf, rest @ ..] => crate::text::decode(rest)?.to_owned(),
        [0, a, _, _, ..] if *a != 0 => utf16(data, u16::from_be_bytes)?,
        [0, 0, _, _, ..] => utf32(data, u32::from_be_bytes)?,
        [_, 0, b, c, ..] if *b != 0 || *c != 0 => utf16(data, u16::from_le_bytes)?,
        [_, 0, _, _, ..] => utf32(data, u32::from_le_bytes)?,
        [0, _] => utf16(data, u16::from_be_bytes)?,
        [_, 0] => utf16(data, u16::from_le_bytes)?,
        _ => crate::text::decode(data)?.to_owned(),
    };
    parse(&text)
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// `text` as a JSON string literal of ASCII characters.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::new();
    write_string(&mut out, text);
    out
}

struct Writer {
    out: String,
    indent: Option<usize>,
    sorted: bool,
}

impl Writer {
    fn newline(&mut self, depth: usize) {
        if let Some(width) = self.indent {
            self.out.push('\n');
            self.out.extend(std::iter::repeat_n(' ', width * depth));
        }
    }

    fn value(&mut self, value: &Value, depth: usize) -> Result<()> {
        match value {
            Value::None => self.out.push_str("null"),
            Value::Bool(value) => self.out.push_str(if *value { "true" } else { "false" }),
            Value::Int(value) => self.out.push_str(&value.to_string()),
            Value::Float(value) if value.is_nan() => self.out.push_str("NaN"),
            Value::Float(value) if value.is_infinite() => self.out.push_str(if *value > 0.0 {
                "Infinity"
            } else {
                "-Infinity"
            }),
            Value::Float(value) => self.out.push_str(&repr_float(*value)),
            Value::Str(text) => write_string(&mut self.out, text),
            Value::List(items) => {
                self.out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        self.out.push(',');
                    }
                    self.newline(depth + 1);
                    self.value(item, depth + 1)?;
                }
                if !items.is_empty() {
                    self.newline(depth);
                }
                self.out.push(']');
            }
            Value::Dict(map) => self.table(map, depth)?,
            Value::DateTime(_) => {
                return Err(Error::type_error("a date cannot be written as JSON"))
            }
        }
        Ok(())
    }

    fn table(&mut self, map: &Map, depth: usize) -> Result<()> {
        let mut keys: Vec<&String> = map.keys().collect();
        if self.sorted {
            keys.sort_unstable();
        }
        self.out.push('{');
        for (index, key) in keys.iter().enumerate() {
            if index > 0 {
                self.out.push(',');
            }
            self.newline(depth + 1);
            write_string(&mut self.out, key);
            self.out.push(':');
            if self.indent.is_some() {
                self.out.push(' ');
            }
            self.value(&map[key.as_str()], depth + 1)?;
        }
        if !map.is_empty() {
            self.newline(depth);
        }
        self.out.push('}');
        Ok(())
    }
}

fn write(value: &Value, indent: Option<usize>, sorted: bool) -> Result<String> {
    let mut writer = Writer {
        out: String::new(),
        indent,
        sorted,
    };
    writer.value(value, 0)?;
    Ok(writer.out)
}

/// The compact, key-sorted, ASCII-only form that records are stored in.
pub fn canonical(value: &Value) -> Result<String> {
    write(value, None, true)
}

/// The key-sorted, two-space-indented form that statistics files are stored in.
pub fn indented(value: &Value) -> Result<String> {
    write(value, Some(2), true)
}

/// [`indented`] with the keys in the order of the tables, for reports that are
/// read rather than compared.
pub fn indented_in_order(value: &Value) -> Result<String> {
    write(value, Some(2), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_form_sorts_keys_and_escapes_to_ascii() {
        let value = parse("{ \"b\": [1, 2.5, 1e16, -0.0], \"a\": \"é\\u007f😀\\n/\" }").unwrap();
        assert_eq!(
            canonical(&value).unwrap(),
            "{\"a\":\"\\u00e9\\u007f\\ud83d\\ude00\\n/\",\"b\":[1,2.5,1e+16,-0.0]}"
        );
    }

    #[test]
    fn indented_form_keeps_empty_containers_closed() {
        let value = parse("{\"a\":{},\"b\":[],\"c\":{\"d\":[1]}}").unwrap();
        assert_eq!(
            indented(&value).unwrap(),
            "{\n  \"a\": {},\n  \"b\": [],\n  \"c\": {\n    \"d\": [\n      1\n    ]\n  }\n}"
        );
    }

    #[test]
    fn errors_name_the_position_in_characters() {
        for (text, message) in [
            ("", "Expecting value: line 1 column 1 (char 0)"),
            ("[1,]", "Expecting value: line 1 column 4 (char 3)"),
            (
                "{\"é\":1,}",
                "Expecting property name enclosed in double quotes: line 1 column 8 (char 7)",
            ),
            (
                "{\n \"a\" 1}",
                "Expecting ':' delimiter: line 2 column 6 (char 7)",
            ),
            ("[1 2]", "Expecting ',' delimiter: line 1 column 4 (char 3)"),
            ("1 2", "Extra data: line 1 column 3 (char 2)"),
            (
                "\"ab",
                "Unterminated string starting at: line 1 column 1 (char 0)",
            ),
            (
                "\"\t\"",
                "Invalid control character at: line 1 column 2 (char 1)",
            ),
            ("\"\\x\"", "Invalid \\escape: line 1 column 2 (char 1)"),
            (
                "\"\\u12\"",
                "Invalid \\uXXXX escape: line 1 column 3 (char 2)",
            ),
        ] {
            assert_eq!(parse(text).unwrap_err().message, message, "{text:?}");
        }
    }

    #[test]
    fn utf16_files_are_recognised() {
        let data: Vec<u8> = "[1]".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            parse_bytes(&data).unwrap(),
            Value::List(vec![Value::Int(1)])
        );
    }
}
