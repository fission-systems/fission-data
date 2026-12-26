//! TypeDB: the named types and function prototypes of the compiled library
//! objects, read from their DWARF with the toolchain's `readelf`, and the
//! canonical structure and layout hashes of a record. A port of
//! `tools/build_typedb.py` and `tools/typedb.py`, with byte-identical output.
//!
//! `structural_sha256` hashes the definition without member names and source
//! type spellings. `layout_sha256` hashes ABI size, alignment, member offsets
//! and sizes, and canonical member types.

mod dataset;
mod dies;
mod render;

pub use dataset::{build, extract_object, merge_records, ObjectStats};
pub use dies::{parse_dies, parse_file_table, Die};

use crate::error::Result;
use crate::fpk::sha256_hex;
use crate::json::canonical;
use crate::value::{sorted, Value};

pub const TYPE_FPK_KIND: u16 = 21;

fn hash(payload: &Value) -> Result<String> {
    Ok(sha256_hex(canonical(payload)?.as_bytes()))
}

/// `record[key]`, or `default` when the key is absent.
fn or_default(record: &Value, key: &str, default: Value) -> Result<Value> {
    Ok(record.entry(key)?.cloned().unwrap_or(default))
}

fn structural_payload(record: &Value) -> Result<Value> {
    let mut fields = Vec::new();
    for field in record.items_of("fields")? {
        let mut item = vec![(
            "canonical_type",
            or_default(&field, "canonical_type", Value::str(""))?,
        )];
        if !field.get("bit_size")?.is_none() {
            item.push(("bit_size", field.at("bit_size")?.clone()));
        }
        fields.push(Value::Dict(
            item.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        ));
    }
    let mut values = Vec::new();
    for item in record.items_of("enumerators")? {
        values.push(or_default(&item, "value", Value::Int(0))?);
    }
    let mut parameters = Vec::new();
    for item in record.items_of("parameters")? {
        parameters.push(or_default(&item, "canonical_type", Value::str(""))?);
    }
    Ok(Value::table([
        ("kind", record.get("kind")?.clone()),
        ("fields", Value::List(fields)),
        ("enumerator_values", Value::List(sorted(values)?)),
        (
            "underlying_type_canonical",
            record.get("underlying_type_canonical")?.clone(),
        ),
        (
            "return_type_canonical",
            record.get("return_type_canonical")?.clone(),
        ),
        ("parameter_canonical_types", Value::List(parameters)),
        (
            "variadic",
            or_default(record, "variadic", Value::Bool(false))?,
        ),
    ]))
}

fn layout_payload(record: &Value) -> Result<Value> {
    let layout = or_default(record, "layout", Value::table([]))?;
    let mut fields = Vec::new();
    for field in record.items_of("fields")? {
        let mut item = vec![
            ("offset", or_default(&field, "offset", Value::Int(0))?),
            ("size", or_default(&field, "size", Value::Int(0))?),
            (
                "canonical_type",
                or_default(&field, "canonical_type", Value::str(""))?,
            ),
        ];
        for key in ["bit_offset", "bit_size"] {
            if !field.get(key)?.is_none() {
                item.push((key, field.at(key)?.clone()));
            }
        }
        fields.push(Value::Dict(
            item.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        ));
    }
    Ok(Value::table([
        ("kind", record.get("kind")?.clone()),
        (
            "layout",
            Value::table([
                ("size", or_default(&layout, "size", Value::Int(0))?),
                (
                    "alignment",
                    or_default(&layout, "alignment", Value::Int(0))?,
                ),
            ]),
        ),
        ("fields", Value::List(fields)),
    ]))
}

/// `(structural_sha256, layout_sha256)` of a record.
pub fn compute_hashes(record: &Value) -> Result<(String, String)> {
    Ok((
        hash(&structural_payload(record)?)?,
        hash(&layout_payload(record)?)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn member_names_are_not_hashed_and_offsets_only_in_the_layout() {
        let record = |names: [&str; 2], offsets: [u8; 2]| {
            parse(&format!(
                r#"{{"kind":"struct","fields":[
                    {{"name":"{}","canonical_type":"u32","offset":{},"size":4}},
                    {{"name":"{}","canonical_type":"u8","offset":{},"size":1}}],
                    "layout":{{"size":8,"alignment":4}}}}"#,
                names[0], offsets[0], names[1], offsets[1]
            ))
            .unwrap()
        };
        let base = compute_hashes(&record(["a", "b"], [0, 4])).unwrap();
        assert_eq!(base, compute_hashes(&record(["x", "y"], [0, 4])).unwrap());
        let moved = compute_hashes(&record(["a", "b"], [8, 12])).unwrap();
        assert_eq!(base.0, moved.0);
        assert_ne!(base.1, moved.1);
    }
}
