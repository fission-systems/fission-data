//! The JSON Schema 2020-12 subset used by `schemas/*.json`.
//!
//! This is not a general validator: a keyword it does not implement is an
//! error, so that a new schema feature cannot be silently ignored.

use std::path::Path;

use crate::error::{Error, Result};
use crate::pattern;
use crate::repr::repr_str;
use crate::text::{load_json, load_toml};
use crate::value::{distinct, repr_list, sorted, Value};

/// The catalog documents and pin files, and the schema each one follows.
pub const SCHEMA_TARGETS: &[(&str, &str)] = &[
    ("catalog/functions.toml", "schemas/functions.schema.json"),
    ("catalog/types.toml", "schemas/types.schema.json"),
    ("catalog/semantics.toml", "schemas/semantics.schema.json"),
    ("catalog/provenance.toml", "schemas/provenance.schema.json"),
    ("catalog/licenses.toml", "schemas/license.schema.json"),
    ("catalog/sources.toml", "schemas/sources.schema.json"),
    ("catalog/matrix.toml", "schemas/matrix.schema.json"),
    (
        "toolchains/toolchains.toml",
        "schemas/toolchains.schema.json",
    ),
    (
        "catalog/release.toml",
        "schemas/release-descriptor.schema.json",
    ),
    (
        "catalog/coverage.toml",
        "schemas/coverage-ledger.schema.json",
    ),
];

/// Bounds recursion, which a `$ref` back to its own schema would not end.
const MAX_DEPTH: usize = 900;

const SUPPORTED_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "minLength",
    "minimum",
    "pattern",
    "enum",
    "const",
    "oneOf",
    "format",
];

fn type_matches(value: &Value, expected: &Value) -> Result<bool> {
    Ok(match expected.as_str().ok() {
        Some("object") => matches!(value, Value::Dict(_)),
        Some("array") => matches!(value, Value::List(_)),
        Some("string") => matches!(value, Value::Str(_)),
        Some("integer") => matches!(value, Value::Int(_)),
        Some("number") => matches!(value, Value::Int(_) | Value::Float(_)),
        Some("boolean") => matches!(value, Value::Bool(_)),
        Some("null") => value.is_none(),
        _ => {
            return Err(Error::value(format!(
                "unsupported type {}",
                expected.repr()
            )))
        }
    })
}

fn resolve<'a>(reference: &Value, root: &'a Value) -> Result<&'a Value> {
    let text = reference.as_str()?;
    let Some(pointer) = text.strip_prefix("#/") else {
        return Err(Error::value(format!(
            "only local $ref is supported, got {}",
            reference.repr()
        )));
    };
    let mut target = root;
    for part in pointer.split('/') {
        let part = part.replace("~1", "/").replace("~0", "~");
        target = target
            .as_map()
            .ok()
            .and_then(|map| map.get(&part))
            .ok_or_else(|| Error::value(format!("unresolved $ref {}", repr_str(text))))?;
    }
    if target.as_map().is_err() {
        return Err(Error::value(format!(
            "$ref {} does not point to a schema object",
            repr_str(text)
        )));
    }
    Ok(target)
}

/// Refuses keywords outside the subset. A schema that is not a table is read
/// as the collection of its keywords.
fn check_keywords(schema: &Value, path: &str) -> Result<()> {
    let mut unknown = Vec::new();
    for keyword in distinct(schema.items()?)?.into_values() {
        if !keyword
            .as_str()
            .is_ok_and(|keyword| SUPPORTED_KEYWORDS.contains(&keyword))
        {
            unknown.push(keyword);
        }
    }
    if unknown.is_empty() {
        return Ok(());
    }
    Err(Error::value(format!(
        "unsupported JSON Schema keyword(s) at {path}: {}",
        repr_list(&sorted(unknown)?)
    )))
}

/// A list or string where a schema object belongs constrains nothing, unless
/// the value would make a keyword be looked up in it.
fn check_bare(value: &Value, schema: &Value) -> Result<()> {
    let mut looked_up = matches!(value, Value::Str(_) | Value::Dict(_));
    for keyword in ["$ref", "const", "enum", "oneOf", "type"] {
        looked_up = looked_up || schema.has(keyword)?;
    }
    looked_up = looked_up
        || match value {
            Value::Int(_) => schema.has("minimum")?,
            Value::List(items) => {
                schema.has("minItems")? || (!items.is_empty() && schema.has("items")?)
            }
            _ => false,
        };
    if looked_up {
        return Err(Error::type_error(format!(
            "{} is not a schema object",
            schema.type_name()
        )));
    }
    Ok(())
}

/// The violations of `schema` by `value`; `path` names `value` in the messages.
pub fn validate(value: &Value, schema: &Value, path: &str) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    check(value, schema, schema, path, MAX_DEPTH, &mut errors)?;
    Ok(errors)
}

fn check(
    value: &Value,
    schema: &Value,
    root: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) -> Result<()> {
    let Some(depth) = depth.checked_sub(1) else {
        return Err(Error::type_error(format!(
            "{path}: schema recursion is too deep"
        )));
    };
    check_keywords(schema, path)?;
    let Value::Dict(keywords) = schema else {
        return check_bare(value, schema);
    };
    if let Some(reference) = keywords.get("$ref") {
        return check(value, resolve(reference, root)?, root, path, depth, errors);
    }

    if let Some(expected) = keywords.get("const") {
        if value != expected {
            errors.push(format!(
                "{path}: expected {}, got {}",
                expected.repr(),
                value.repr()
            ));
        }
    }
    if let Some(allowed) = keywords.get("enum") {
        if !allowed.contains(value)? {
            errors.push(format!(
                "{path}: value {} is not one of {}",
                value.repr(),
                allowed.repr()
            ));
        }
    }
    if let Some(branches) = keywords.get("oneOf") {
        let mut matches = 0;
        let mut details = Vec::new();
        for branch in branches.items()? {
            let mut branch_errors = Vec::new();
            check(value, &branch, root, path, depth, &mut branch_errors)?;
            match branch_errors.into_iter().next() {
                Some(first) => details.push(first),
                None => matches += 1,
            }
        }
        if matches != 1 {
            details.truncate(2);
            errors.push(format!(
                "{path}: value matches {matches} oneOf branches (detail: {})",
                details.join("; ")
            ));
        }
    }
    if let Some(expected) = keywords.get("type") {
        let types = match expected {
            Value::Str(_) => Value::List(vec![expected.clone()]),
            _ => expected.clone(),
        };
        let mut matched = false;
        for item in types.items()? {
            if type_matches(value, &item)? {
                matched = true;
                break;
            }
        }
        if !matched {
            errors.push(format!(
                "{path}: expected type {}, got {}",
                types.repr(),
                value.type_name()
            ));
            return Ok(());
        }
    }

    match value {
        Value::Str(text) => {
            if let Some(minimum) = keywords.get("minLength") {
                if Value::Int(text.chars().count() as i128).lt(minimum)? {
                    errors.push(format!("{path}: shorter than {minimum} characters"));
                }
            }
            if let Some(expression) = keywords.get("pattern") {
                if !pattern::search(expression.as_str()?, text)? {
                    errors.push(format!(
                        "{path}: {} does not match pattern {}",
                        value.repr(),
                        expression.repr()
                    ));
                }
            }
            if schema.get("format")? == &Value::str("uri") && !text.contains("://") {
                errors.push(format!("{path}: {} is not a URI", value.repr()));
            }
        }
        Value::Int(_) => {
            if let Some(minimum) = keywords.get("minimum") {
                if value.lt(minimum)? {
                    errors.push(format!("{path}: {value} is below minimum {minimum}"));
                }
            }
        }
        Value::List(items) => {
            if let Some(minimum) = keywords.get("minItems") {
                if Value::Int(items.len() as i128).lt(minimum)? {
                    errors.push(format!("{path}: fewer than {minimum} items"));
                }
            }
            if let Some(item_schema) = keywords.get("items") {
                for (index, item) in items.iter().enumerate() {
                    let item_path = format!("{path}[{index}]");
                    check(item, item_schema, root, &item_path, depth, errors)?;
                }
            }
        }
        Value::Dict(map) => {
            for key in schema.items_of("required")? {
                key.key()?;
                if !key.as_str().is_ok_and(|key| map.contains_key(key)) {
                    errors.push(format!("{path}: missing required field {}", key.repr()));
                }
            }
            let empty = Value::table([]);
            // A list or string names properties but holds no schema for them.
            let properties = schema.entry("properties")?.unwrap_or(&empty);
            let additional = schema.entry("additionalProperties")?;
            for (key, item) in map {
                let item_path = format!("{path}.{key}");
                if properties.has(key)? {
                    check(item, properties.at(key)?, root, &item_path, depth, errors)?;
                } else if let Some(Value::Bool(false)) = additional {
                    errors.push(format!("{path}: unexpected field {}", repr_str(key)));
                } else if let Some(other @ Value::Dict(_)) = additional {
                    check(item, other, root, &item_path, depth, errors)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Checks one of the [`SCHEMA_TARGETS`] below `root` against its schema.
pub fn validate_document(root: &Path, document_path: &str) -> Result<Vec<String>> {
    let (_, schema_path) = SCHEMA_TARGETS
        .iter()
        .find(|(document, _)| *document == document_path)
        .ok_or_else(|| Error::key(document_path))?;
    let document = load_toml(&root.join(document_path))?;
    let schema = load_json(&root.join(schema_path))?;
    validate(&document, &schema, "$")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn errors(value: &str, schema: &str) -> Vec<String> {
        validate(&parse(value).unwrap(), &parse(schema).unwrap(), "$").unwrap()
    }

    #[test]
    fn reports_each_violation_with_its_path() {
        let schema = r##"{
            "type": "object",
            "additionalProperties": false,
            "required": ["a"],
            "properties": {
                "b": {"type": "array", "minItems": 2, "items": {"$ref": "#/$defs/n"}},
                "c": {"oneOf": [{"const": 1}, {"enum": ["x"]}]},
                "d": {"type": "string", "minLength": 2, "pattern": "^z", "format": "uri"}
            },
            "$defs": {"n": {"type": "integer", "minimum": 3}}
        }"##;
        assert_eq!(
            errors(r#"{"b": [true], "c": 2, "d": "q", "e": 0}"#, schema),
            [
                "$: missing required field 'a'",
                "$.b: fewer than 2 items",
                "$.b[0]: expected type ['integer'], got bool",
                "$.c: value matches 0 oneOf branches (detail: $.c: expected 1, got 2; $.c: value 2 is not one of ['x'])",
                "$.d: shorter than 2 characters",
                "$.d: 'q' does not match pattern '^z'",
                "$.d: 'q' is not a URI",
                "$: unexpected field 'e'",
            ]
        );
        assert_eq!(
            errors(r#"{"a": 0, "b": [3, 2]}"#, schema),
            ["$: unexpected field 'a'", "$.b[1]: 2 is below minimum 3"]
        );
    }

    #[test]
    fn unknown_keywords_are_refused() {
        let error =
            validate(&Value::Int(1), &parse(r#"{"maximum": 1}"#).unwrap(), "$").unwrap_err();
        assert_eq!(
            error.message,
            "unsupported JSON Schema keyword(s) at $: ['maximum']"
        );
    }
}
