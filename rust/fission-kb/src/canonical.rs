//! FKB canonical JSON profile `fission-fkb-json/1` and hashing.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

pub const CANONICAL_PROFILE: &str = "fission-fkb-json/1";
pub const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;
pub const MIN_SAFE_INTEGER: i64 = -((1_i64 << 53) - 1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalError {
    message: String,
}

impl CanonicalError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CanonicalError {}

/// A value parsed under the profile's rules.
pub(crate) struct StrictValue(Value);

impl StrictValue {
    pub(crate) fn into_value(self) -> Value {
        self.0
    }
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value in the FKB canonical profile")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER as i64).contains(&value) {
            Ok(StrictValue(Value::Number(Number::from(value))))
        } else {
            Err(E::custom(
                "integers outside the safe JSON integer range are not permitted",
            ))
        }
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value <= MAX_SAFE_INTEGER {
            Ok(StrictValue(Value::Number(Number::from(value))))
        } else {
            Err(E::custom(
                "integers outside the safe JSON integer range are not permitted",
            ))
        }
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "JSON floating point numbers are not permitted in the FKB canonical profile",
        ))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictValue(Value::Null))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element::<StrictValue>()? {
            values.push(value.0);
        }
        Ok(StrictValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate object key {key:?}")));
            }
            let value = map.next_value::<StrictValue>()?;
            values.insert(key, value.0);
        }
        Ok(StrictValue(Value::Object(values)))
    }
}

/// Parse JSON strictly under the FKB profile: no duplicate keys, no floats,
/// no non-finite constants, safe integers only.
pub fn parse_strict_json(input: &[u8]) -> Result<Value, CanonicalError> {
    let text =
        std::str::from_utf8(input).map_err(|_| CanonicalError::new("input is not valid UTF-8"))?;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = StrictValue::deserialize(&mut deserializer)
        .map_err(|error| CanonicalError::new(error.to_string()))?
        .0;
    deserializer
        .end()
        .map_err(|error| CanonicalError::new(error.to_string()))?;
    Ok(value)
}

/// Parse JSON and require the input bytes to already be in canonical form.
pub fn parse_canonical_json(input: &[u8]) -> Result<Value, CanonicalError> {
    let source =
        std::str::from_utf8(input).map_err(|_| CanonicalError::new("input is not valid UTF-8"))?;
    let value = parse_strict_json(input)?;
    if canonical_json(&value)? != source {
        return Err(CanonicalError::new(
            "input is not in canonical FKB JSON form",
        ));
    }
    Ok(value)
}

/// Serialize a JSON value under `fission-fkb-json/1`.
pub fn canonical_json(value: &Value) -> Result<String, CanonicalError> {
    let mut output = String::new();
    write_value(&mut output, value)?;
    Ok(output)
}

fn write_value(output: &mut String, value: &Value) -> Result<(), CanonicalError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => write_number(output, number)?,
        Value::String(text) => write_string(output, text),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_value(output, item)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            output.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(output, key);
                output.push(':');
                if let Some(item) = map.get(key) {
                    write_value(output, item)?;
                }
            }
            output.push('}');
        }
    }
    Ok(())
}

fn write_number(output: &mut String, number: &Number) -> Result<(), CanonicalError> {
    if let Some(value) = number.as_i64() {
        if value < MIN_SAFE_INTEGER || value > MAX_SAFE_INTEGER as i64 {
            return Err(CanonicalError::new(
                "integers outside the safe JSON integer range are not permitted",
            ));
        }
        output.push_str(&value.to_string());
        return Ok(());
    }
    if let Some(value) = number.as_u64() {
        if value > MAX_SAFE_INTEGER {
            return Err(CanonicalError::new(
                "integers outside the safe JSON integer range are not permitted",
            ));
        }
        output.push_str(&value.to_string());
        return Ok(());
    }
    Err(CanonicalError::new(
        "JSON floating point numbers are not permitted in the FKB canonical profile",
    ))
}

fn write_string(output: &mut String, text: &str) {
    output.push('"');
    for character in text.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => output.push(c),
        }
    }
    output.push('"');
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn jcs_sha256(value: &Value) -> Result<String, CanonicalError> {
    canonical_json(value).map(|text| sha256_hex(text.as_bytes()))
}
