//! The index keys of the FKB domain rows, derived only from the canonical row
//! so that a table can be checked however it was built.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::parse;
use crate::kb::common::{invalid, subscript};
use crate::value::{distinct, sorted, Map, Value};

/// The lookup keys of one row for one index: nothing, one value or a list.
pub type Extractor = Box<dyn Fn(u64, &str) -> Result<Value>>;

/// An extractor for every index of a table.
pub type Extractors = BTreeMap<String, Extractor>;

fn payload(record: &Value) -> Result<&Value> {
    subscript(record, "payload")
}

/// A field of the payload, or nothing.
fn optional(record: &Value, field: &str) -> Result<Value> {
    Ok(payload(record)?.get(field)?.clone())
}

/// Canonical multi-key index values: each once, in order.
fn unique(values: Vec<Value>) -> Result<Value> {
    sorted(distinct(values)?.into_values().collect()).map(Value::List)
}

fn listed(record: &Value, field: &str) -> Result<Value> {
    unique(payload(record)?.items_of(field)?)
}

fn facts(record: &Value) -> Result<Vec<Value>> {
    payload(record)?.items_of("facts")
}

fn first_build(record: &Value) -> Result<Value> {
    let empty = Value::Dict(Map::new());
    let refs = record
        .entry("applicability")?
        .unwrap_or(&empty)
        .entry("build_refs")?;
    match refs {
        Some(refs) if refs.truthy() => {
            if refs.length()? != 1 {
                return Err(invalid(
                    "single-valued build_ref index found multiple build_refs",
                ));
            }
            Ok(refs.items()?.swap_remove(0))
        }
        _ => Ok(Value::None),
    }
}

fn entity_id(record: &Value) -> Result<Value> {
    subscript(record, "entity_id").cloned()
}

fn is_build(record: &Value) -> Result<bool> {
    Ok(*subscript(record, "record_kind")? == Value::str("build"))
}

fn id_of(record: &Value, prefix: &str) -> Result<Value> {
    let id = subscript(record, "id")?;
    Ok(if id.as_str()?.starts_with(prefix) {
        id.clone()
    } else {
        Value::None
    })
}

fn trust_scopes(record: &Value) -> Result<Value> {
    let mut ids = Vec::new();
    for scope in subscript(subscript(record, "trust")?, "scopes")?.items()? {
        ids.push(subscript(&scope, "scope_id")?.clone());
    }
    let empty = Value::Dict(Map::new());
    for fact in facts(record)? {
        if !matches!(fact, Value::Dict(_)) {
            continue;
        }
        for scope in fact.entry("trust")?.unwrap_or(&empty).items_of("scopes")? {
            ids.push(subscript(&scope, "scope_id")?.clone());
        }
    }
    unique(ids)
}

fn fact_field(record: &Value, field: &str) -> Result<Value> {
    let values = facts(record)?
        .iter()
        .map(|fact| subscript(fact, field).cloned())
        .collect::<Result<_>>()?;
    unique(values)
}

fn extractor(read: impl Fn(&Value) -> Result<Value> + 'static) -> Extractor {
    Box::new(move |_, row| read(&parse(row)?))
}

macro_rules! table {
    ($($name:literal => $read:expr),+ $(,)?) => {
        [$(($name.to_owned(), extractor($read))),+].into_iter().collect()
    };
}

/// The extractors of a table kind.
pub fn extractors_for_kind(kind: i128) -> Result<Extractors> {
    Ok(match kind {
        20 => table! {
            "primary" => entity_id,
            "code_sha256" => |record| optional(record, "code_sha256"),
            "normalized_code_sha256" => |record| optional(record, "normalized_code_sha256"),
            "size" => |record| {
                let size = payload(record)?.entry("size")?;
                Ok(size.map_or(Value::None, |size| Value::Str(size.to_string())))
            },
            "symbol" => |record| optional(record, "symbol_ref"),
            "build_ref" => first_build,
            "instance_ref" => |record| optional(record, "instance_ref"),
        },
        21 => table! {
            "primary" => entity_id,
            "typelayout" => |record| listed(record, "typelayout_refs"),
            "name" => |record| listed(record, "names"),
            "symbol" => |record| listed(record, "symbol_refs"),
        },
        22 => table! {
            "entity" => entity_id,
            "fact" => |record| fact_field(record, "id"),
            "predicate" => |record| fact_field(record, "predicate"),
            "trust_scope" => trust_scopes,
        },
        23 => table! {
            "primary" => entity_id,
            "mangled" => |record| optional(record, "mangled"),
            "definition" => |record| listed(record, "definition_refs"),
            "instance" => |record| listed(record, "instance_refs"),
            "scope" => |record| optional(record, "linkage_scope"),
        },
        24 => table! {
            "primary" => entity_id,
            "name_version" => |record| {
                let name = subscript(payload(record)?, "name")?;
                let version = subscript(payload(record)?, "version")?;
                Ok(Value::Str(format!("{name}:{version}")))
            },
            "component" => |record| listed(record, "components"),
        },
        25 => table! {
            "primary" => entity_id,
            "compiler" => |record| optional(record, "compiler_ref"),
            "build" => |record| if is_build(record)? {
                entity_id(record)
            } else {
                Ok(Value::None)
            },
            "library" => |record| Ok(if is_build(record)? {
                record.get("library_ref")?.clone()
            } else {
                Value::None
            }),
        },
        26 => table! {
            "evidence" => |record| id_of(record, "evidence:"),
            "attestation" => |record| id_of(record, "attestation:"),
            "claim_target" => |record| record.get("target_claim_sha256").cloned(),
        },
        27 => table! {
            "primary" => entity_id,
            "scenario" => |record| optional(record, "scenario_id"),
            "build" => first_build,
            "contract" => |record| optional(record, "contract_id"),
        },
        28 => table! {
            "primary" => entity_id,
            "kind" => |record| optional(record, "pattern_kind"),
            "target" => |record| listed(record, "targets"),
        },
        29 => table! {
            "legacy_id" => |record| record.get("legacy_id").cloned(),
        },
        _ => {
            return Err(Error::value(format!(
                "no canonical index extractors for kind {kind}"
            )))
        }
    })
}
