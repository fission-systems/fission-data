//! Canonical JSON over [`Value`], target contexts, languages and versions.

use std::collections::BTreeSet;

use fission_kb::target::{
    data_model_conflict, is_lowercase_identifier, ARCHITECTURES, BINARY_FORMATS, DATA_MODELS,
    ENDIANNESS, POINTER_WIDTHS, TARGET_KEYS,
};

use crate::error::{Error, Result};
use crate::value::{repr_list, Key, Map, Value};

pub use fission_kb::canonical::{sha256_hex, CANONICAL_PROFILE};

pub const MAX_SAFE_INTEGER: i128 = (1 << 53) - 1;
/// Languages with identities of their own; records may also be `multi`.
pub const LANGUAGES: [&str; 4] = ["c", "cpp", "rust", "go"];
pub const MULTI_LANGUAGE: &str = "multi";

/// A rejected input.
pub fn invalid(message: impl Into<String>) -> Error {
    Error::value(message)
}

/// The value as `serde_json` holds it, if the canonical profile admits it.
pub fn to_json(value: &Value) -> Result<serde_json::Value> {
    Ok(match value {
        Value::None => serde_json::Value::Null,
        Value::Bool(flag) => serde_json::Value::Bool(*flag),
        Value::Str(text) => serde_json::Value::String(text.clone()),
        Value::Int(number) => {
            if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(number) {
                return Err(invalid(
                    "integers outside the safe JSON integer range must use typed \
                     canonical string encodings",
                ));
            }
            serde_json::Value::from(*number as i64)
        }
        Value::Float(_) => {
            return Err(invalid(
                "JSON floating point numbers are not permitted in the FKB canonical profile",
            ))
        }
        Value::List(items) => {
            serde_json::Value::Array(items.iter().map(to_json).collect::<Result<_>>()?)
        }
        Value::Dict(map) => {
            // In canonical order, so that the first rejected value is named.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            let mut object = serde_json::Map::new();
            for key in keys {
                object.insert(key.clone(), to_json(&map[key])?);
            }
            serde_json::Value::Object(object)
        }
        Value::DateTime(_) => {
            return Err(invalid(format!(
                "unsupported canonical value type {}",
                value.type_name()
            )))
        }
    })
}

/// The value of a `serde_json` document.
pub fn from_json(value: serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::None,
        serde_json::Value::Bool(flag) => Value::Bool(flag),
        serde_json::Value::Number(number) => match number.as_i64() {
            Some(number) => Value::Int(i128::from(number)),
            None => match number.as_u64() {
                Some(number) => Value::Int(i128::from(number)),
                None => Value::Float(number.as_f64().unwrap_or(f64::NAN)),
            },
        },
        serde_json::Value::String(text) => Value::Str(text),
        serde_json::Value::Array(items) => Value::List(items.into_iter().map(from_json).collect()),
        serde_json::Value::Object(map) => Value::Dict(
            map.into_iter()
                .map(|(key, value)| (key, from_json(value)))
                .collect(),
        ),
    }
}

/// Deterministic FKB canonical JSON text (profile `fission-fkb-json/1`).
pub fn canonical_json(value: &Value) -> Result<String> {
    fission_kb::canonical::canonical_json(&to_json(value)?)
        .map_err(|error| invalid(error.to_string()))
}

/// SHA-256 over the canonical text.
pub fn jcs_sha256(value: &Value) -> Result<String> {
    canonical_json(value).map(|text| sha256_hex(text.as_bytes()))
}

/// Parses text that must already be in canonical form.
pub fn parse_canonical_json(input: &[u8]) -> Result<Value> {
    let source = std::str::from_utf8(input).map_err(|_| invalid("input is not valid UTF-8"))?;
    let value = crate::json::parse_strict(source).map_err(|error| match error.kind {
        crate::error::Kind::Json => invalid(format!("invalid JSON: {}", error.message)),
        // An escape that names a lone surrogate parses but cannot be written.
        crate::error::Kind::Type if error.message.starts_with("unpaired surrogate") => {
            invalid("strings must contain valid Unicode scalar values")
        }
        _ => error,
    })?;
    if canonical_json(&value)? != source {
        return Err(invalid("input is not in canonical FKB JSON form"));
    }
    Ok(value)
}

/// `text` without the one newline that may follow a match of an anchored
/// pattern.
fn anchored(text: &str) -> &str {
    text.strip_suffix('\n').unwrap_or(text)
}

pub fn is_hex64(text: &str) -> bool {
    let text = anchored(text);
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The string under a value that must be a 64-digit hex digest.
pub fn require_hex64<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    match value {
        Value::Str(text) if is_hex64(text) => Ok(text),
        _ => Err(invalid(format!(
            "{field} must be 64 lowercase hexadecimal characters"
        ))),
    }
}

pub fn require_tag_segment(value: &str, field: &str) -> Result<()> {
    if value.is_empty() {
        return Err(invalid(format!("{field} must be a non-empty string")));
    }
    if !fission_kb::identity::is_id_segment(value) {
        return Err(invalid(format!("{field} contains an unsafe ID segment")));
    }
    Ok(())
}

/// `major.minor.patch` with an optional `-` or `+` suffix.
pub fn is_semver(text: &str) -> bool {
    let text = anchored(text);
    let (core, suffix) = match text.find(['-', '+']) {
        Some(at) => (&text[..at], Some(&text[at + 1..])),
        None => (text, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

/// The independent FKB version axes (design section 5).
#[derive(Debug, Clone)]
pub struct VersionAxes {
    pub pack_version: String,
    pub identity_ruleset_version: String,
    pub schema_version: String,
    pub layout_ruleset_version: String,
    pub trust_policy_version: String,
}

impl VersionAxes {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("pack_version", &self.pack_version),
            ("identity_ruleset_version", &self.identity_ruleset_version),
            ("schema_version", &self.schema_version),
            ("layout_ruleset_version", &self.layout_ruleset_version),
            ("trust_policy_version", &self.trust_policy_version),
        ] {
            if !is_semver(value) {
                return Err(invalid(format!(
                    "{name} must be a semantic version-like string"
                )));
            }
        }
        Ok(())
    }
}

/// Whether `value` is one of `allowed`. A list or a table cannot be looked up
/// in a set, which is a different failure.
pub fn member(value: &Value, allowed: &[&str]) -> Result<bool> {
    hashable(value)?;
    Ok(matches!(value, Value::Str(text) if allowed.contains(&text.as_str())))
}

/// The set key of a value that must be hashable.
pub fn hashable(value: &Value) -> Result<Key> {
    value
        .key()
        .map_err(|_| Error::type_error(format!("unhashable type: '{}'", value.type_name())))
}

/// The entry of a table that must be there; the message is the missing key.
pub fn subscript<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    match value {
        Value::Dict(_) => value.at(key),
        Value::Str(_) => Err(Error::type_error(
            "string indices must be integers, not 'str'",
        )),
        Value::List(_) => Err(Error::type_error(
            "list indices must be integers or slices, not str",
        )),
        _ => Err(Error::type_error(format!(
            "'{}' object is not subscriptable",
            value.type_name()
        ))),
    }
}

/// A list of strings.
pub fn strings<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> Value {
    Value::List(
        items
            .into_iter()
            .map(|item| Value::str(item.as_ref()))
            .collect(),
    )
}

/// A sorted list of strings as it reads in a message.
pub fn repr_strings<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let items: Vec<Value> = items.into_iter().map(Value::str).collect();
    repr_list(&items)
}

/// The string under `key` of a table.
pub fn text_at<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    subscript(value, key)?.as_str()
}

/// The keys of `map` that are not in `allowed`, sorted.
pub fn unknown_keys<'a>(map: &'a Map, allowed: &[&str]) -> BTreeSet<&'a str> {
    map.keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect()
}

/// Validates one complete target tuple and returns it with its keys in order.
pub fn validate_target_context(context: &Value) -> Result<Value> {
    let Value::Dict(map) = context else {
        return Err(invalid("target context must be an object"));
    };
    if map.len() != TARGET_KEYS.len() || TARGET_KEYS.iter().any(|key| !map.contains_key(*key)) {
        let missing: BTreeSet<&str> = TARGET_KEYS
            .into_iter()
            .filter(|key| !map.contains_key(*key))
            .collect();
        return Err(invalid(format!(
            "target context keys mismatch; missing={} extra={}",
            repr_strings(missing),
            repr_strings(unknown_keys(map, &TARGET_KEYS))
        )));
    }
    let unsupported =
        |name: &str, value: &Value| Err(invalid(format!("unsupported {name} {}", value.repr())));
    let architecture = &map["architecture"];
    if !member(architecture, &ARCHITECTURES)? {
        return unsupported("architecture", architecture);
    }
    let identifier = |value: &Value| matches!(value, Value::Str(text) if is_lowercase_identifier(anchored(text)));
    if !identifier(&map["os"]) {
        return Err(invalid("os must be a lowercase identifier"));
    }
    for (name, allowed) in [
        ("binary_format", BINARY_FORMATS.as_slice()),
        ("endianness", ENDIANNESS.as_slice()),
    ] {
        if !member(&map[name], allowed)? {
            return unsupported(name, &map[name]);
        }
    }
    let width = &map["pointer_width"];
    let key = hashable(width)?;
    let known = POINTER_WIDTHS
        .into_iter()
        .find(|known| key == Key::Int(i128::from(*known)));
    let Some(pointer_width) = known.filter(|_| !matches!(width, Value::Bool(_))) else {
        return unsupported("pointer_width", width);
    };
    let data_model = &map["data_model"];
    if !member(data_model, &DATA_MODELS)? {
        return unsupported("data_model", data_model);
    }
    let abi = matches!(&map["abi_ref"], Value::Str(text) if anchored(text).strip_prefix("abi:").is_some_and(is_lowercase_identifier));
    if !abi {
        return Err(invalid("abi_ref must match abi:<id>"));
    }
    if let Some(conflict) = data_model_conflict(pointer_width, data_model.as_str()?) {
        return Err(invalid(conflict));
    }
    Ok(Value::Dict(
        TARGET_KEYS
            .into_iter()
            .map(|key| (key.to_owned(), map[key].clone()))
            .collect(),
    ))
}

/// The languages of an applicability, sorted and without repetitions.
pub fn validate_languages(languages: &Value) -> Result<Vec<String>> {
    let items = match languages {
        Value::List(items) if !items.is_empty() => items,
        _ => return Err(invalid("languages must be a non-empty list")),
    };
    let mut result = BTreeSet::new();
    for language in items {
        if !member(language, &LANGUAGES)? && language.as_str().ok() != Some(MULTI_LANGUAGE) {
            return Err(invalid(format!("unsupported language {}", language.repr())));
        }
        result.insert(language.as_str()?.to_owned());
    }
    Ok(result.into_iter().collect())
}

/// Rejects a target tuple that the language pack does not list.
pub fn require_pack_allows_target(context: &Value, allowed: &[Value], pack_id: &str) -> Result<()> {
    let target = canonical_json(&validate_target_context(context)?)?;
    for item in allowed {
        if canonical_json(&validate_target_context(item)?)? == target {
            return Ok(());
        }
    }
    Err(invalid(format!(
        "target context is not allowed by pack {pack_id}"
    )))
}
