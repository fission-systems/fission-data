//! The FPK kind and index registry, and the check that the indexes of an FPK2
//! table are exactly what its rows give. A table that the reader accepts is
//! structurally valid; this ties it to its domain.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fission_kb::fpk2::Fpk2Reader;
use indexmap::IndexMap;

use crate::error::{Error, Kind, Result};
use crate::kb::common::{invalid, member, repr_strings};
use crate::kb::extractors::Extractors;
use crate::kb::fpk2::{self, encode_key, Cardinality, IndexSpec, IndexValue, KeyType, Record};
use crate::text::load_toml;
use crate::value::{repr_list, Value};

pub const DEFAULT_REGISTRY: &str = "schemas/fpk-kinds.toml";

const FORMATS: [&str; 2] = ["fpk1", "fpk2"];
const KEY_TYPE_NAMES: [&str; 3] = ["utf8", "bytes", "sha256"];

#[derive(Debug, Clone, Copy)]
pub struct IndexRule {
    pub key_type: KeyType,
    pub unique: bool,
    pub cardinality: Cardinality,
}

#[derive(Debug, Clone)]
pub struct KindSpec {
    pub id: u16,
    pub domain: String,
    pub status: Value,
    pub allowed_formats: BTreeSet<String>,
    pub fpk1_key: Value,
    /// The indexes of an FPK2 table, in registry order.
    pub indexes: IndexMap<String, IndexRule>,
}

pub type Registry = BTreeMap<u16, KindSpec>;

impl KindSpec {
    /// The index definitions to write a table of this kind with.
    #[must_use]
    pub fn index_specs(&self) -> BTreeMap<String, IndexSpec> {
        self.indexes
            .iter()
            .map(|(name, rule)| {
                let spec = IndexSpec {
                    key_type: rule.key_type,
                    unique: rule.unique,
                    cardinality: Some(rule.cardinality),
                };
                (name.clone(), spec)
            })
            .collect()
    }
}

/// A row with the index keys that `extractors` derive from it.
pub fn index_row(extractors: &Extractors, row: String) -> Result<Record> {
    let mut indexes = BTreeMap::new();
    for (name, extractor) in extractors {
        let values = match extractor(0, &row)? {
            Value::None => continue,
            Value::List(values) => values.iter().map(IndexValue::from).collect(),
            value => vec![IndexValue::from(&value)],
        };
        indexes.insert(name.clone(), values);
    }
    Ok(Record { row, indexes })
}

fn index_rule(kind: u16, name: &str, entry: &Value) -> Result<IndexRule> {
    let fail = |reason: String| invalid(format!("kind {kind} index {name}: {reason}"));
    let key_type = entry.get("key_type")?;
    let parsed = member(key_type, &KEY_TYPE_NAMES)?
        .then(|| key_type.as_str().ok().and_then(KeyType::parse))
        .flatten();
    let Some(key_type) = parsed else {
        return Err(fail(format!("invalid key_type {}", key_type.repr())));
    };
    let Value::Bool(unique) = *entry.get("unique")? else {
        return Err(fail("unique must be boolean".into()));
    };
    let cardinality = entry.get("cardinality")?;
    let parsed = member(cardinality, &Cardinality::NAMES)?
        .then(|| cardinality.as_str().ok().and_then(Cardinality::parse))
        .flatten();
    let Some(cardinality) = parsed else {
        return Err(fail(format!(
            "cardinality must be one of {}",
            repr_strings(Cardinality::NAMES)
        )));
    };
    Ok(IndexRule {
        key_type,
        unique,
        cardinality,
    })
}

fn kind_spec(entry: &Value, known: &Registry, domains: &BTreeSet<String>) -> Result<KindSpec> {
    let id = entry.get("id")?;
    let Some(id) = (match id {
        Value::Int(id) => u16::try_from(*id).ok(),
        _ => None,
    }) else {
        return Err(invalid(format!("invalid kind id {}", id.repr())));
    };
    if known.contains_key(&id) {
        return Err(invalid(format!("duplicate kind {id}")));
    }
    let fail = |reason: String| invalid(format!("kind {id}: {reason}"));
    let domain = match entry.get("domain")? {
        Value::Str(domain) if !domain.is_empty() && !domains.contains(domain) => domain,
        other => {
            return Err(fail(format!(
                "invalid or duplicate domain {}",
                other.repr()
            )))
        }
    };
    let formats = match entry.get("allowed_formats")? {
        Value::List(formats)
            if !formats.is_empty()
                && formats
                    .iter()
                    .all(|f| FORMATS.iter().any(|known| *f == Value::str(*known))) =>
        {
            formats
        }
        _ => return Err(fail("invalid allowed_formats".into())),
    };
    let allowed_formats: BTreeSet<String> = formats
        .iter()
        .map(|format| format.as_str().map(str::to_owned))
        .collect::<Result<_>>()?;
    if allowed_formats.len() != formats.len() {
        return Err(fail("duplicate allowed_formats".into()));
    }
    let names = match entry.get("indexes")? {
        Value::List(names)
            if names
                .iter()
                .all(|n| matches!(n, Value::Str(n) if !n.is_empty())) =>
        {
            names
        }
        _ => return Err(fail("invalid indexes list".into())),
    };
    let distinct: BTreeSet<&str> = names.iter().map(Value::as_str).collect::<Result<_>>()?;
    if distinct.len() != names.len() {
        return Err(fail("duplicate index name in indexes".into()));
    }
    let empty = Value::List(Vec::new());
    let Value::List(tables) = entry.entry("index")?.unwrap_or(&empty) else {
        return Err(fail("index spec must be an array of tables".into()));
    };
    let table_names = tables
        .iter()
        .map(|table| table.get("name").cloned())
        .collect::<Result<Vec<_>>>()?;
    if table_names != *names {
        return Err(fail(format!(
            "indexes list {} does not match [[kind.index]] names {}",
            repr_list(names),
            repr_list(&table_names)
        )));
    }
    let mut indexes = IndexMap::new();
    for (name, table) in names.iter().zip(tables) {
        let name = name.as_str()?;
        indexes.insert(name.to_owned(), index_rule(id, name, table)?);
    }
    let fpk1_key = entry.get("fpk1_key")?.clone();
    if allowed_formats.contains("fpk1") && !matches!(&fpk1_key, Value::Str(k) if !k.is_empty()) {
        return Err(fail("fpk1 format requires fpk1_key".into()));
    }
    if allowed_formats.contains("fpk2") && indexes.is_empty() {
        return Err(fail("fpk2 format requires at least one index".into()));
    }
    Ok(KindSpec {
        id,
        domain: domain.clone(),
        status: entry.get("status")?.clone(),
        allowed_formats,
        fpk1_key,
        indexes,
    })
}

pub fn load_registry(path: &Path) -> Result<Registry> {
    let document = load_toml(path)?;
    if *document.get("schema_version")? != Value::Int(1) {
        return Err(invalid("unsupported fpk-kinds schema_version"));
    }
    let mut kinds = Registry::new();
    let mut domains = BTreeSet::new();
    for entry in document.items_of("kind")? {
        let spec = kind_spec(&entry, &kinds, &domains)?;
        domains.insert(spec.domain.clone());
        kinds.insert(spec.id, spec);
    }
    if kinds.is_empty() {
        return Err(invalid("registry has no kinds"));
    }
    Ok(kinds)
}

fn fail(message: String) -> Error {
    Error::value(message)
}

fn spec_of(registry: &Registry, kind: u16) -> Result<&KindSpec> {
    let Some(spec) = registry.get(&kind) else {
        return Err(fail(format!("kind {kind} is not in the FPK kind registry")));
    };
    if !spec.allowed_formats.contains("fpk2") {
        return Err(fail(format!("kind {kind} does not allow the FPK2 format")));
    }
    Ok(spec)
}

/// Opens `table` and checks it with [`validate_semantics`].
pub fn validate_fpk2_semantics<'a>(
    table: &'a [u8],
    kind: u16,
    extractors: &Extractors,
    registry: &Registry,
) -> Result<Fpk2Reader<'a>> {
    spec_of(registry, kind)?;
    let mut reader = fpk2::open(table)
        .map_err(|error| fail(format!("invalid FPK2 container: {}", error.message)))?;
    validate_semantics(&mut reader, table, kind, extractors, registry)?;
    Ok(reader)
}

/// The failures of an extractor or a key that are about the row.
fn about_row(error: &Error) -> bool {
    error.is_value() || matches!(error.kind, Kind::Key | Kind::Type)
}

/// Checks that the table is of `kind`, has exactly the registered indexes with
/// their key types and uniqueness, and that the entries of each index are the
/// canonical keys of every row, complete and in order. `data` is what
/// `reader` reads.
pub fn validate_semantics(
    reader: &mut Fpk2Reader<'_>,
    data: &[u8],
    kind: u16,
    extractors: &Extractors,
    registry: &Registry,
) -> Result<()> {
    let spec = spec_of(registry, kind)?;
    if reader.info().kind != kind {
        return Err(fail(format!(
            "FPK2 header kind {} does not match requested kind {kind}",
            reader.info().kind
        )));
    }
    let expected: BTreeSet<&str> = spec.indexes.keys().map(String::as_str).collect();
    let actual: BTreeSet<&str> = reader.info().indexes.iter().map(String::as_str).collect();
    if actual != expected {
        return Err(fail(format!(
            "kind {kind} index set mismatch; missing={} extra={}",
            repr_strings(expected.difference(&actual).copied()),
            repr_strings(actual.difference(&expected).copied())
        )));
    }
    if !extractors
        .keys()
        .map(String::as_str)
        .eq(expected.iter().copied())
    {
        return Err(fail(
            "extractors must provide every registered index".into(),
        ));
    }
    let record_count = reader.info().record_count;
    let read = |error| fpk2::reader_error(&error, data);
    // The extractors are in name order, which is the order of the checks.
    for (name, extractor) in extractors {
        let rule = spec.indexes[name];
        let context = format!("kind {kind} index {name}");
        let key_type = reader.index_key_type(name).map_err(read)?;
        let unique = reader.index_is_unique(name).map_err(read)?;
        if key_type != rule.key_type.code() {
            let found = [KeyType::Utf8, KeyType::Bytes, KeyType::Sha256]
                .into_iter()
                .find(|known| known.code() == key_type)
                .map_or("unknown", KeyType::name);
            return Err(fail(format!(
                "{context}: key_type {found} != registry {}",
                rule.key_type.name()
            )));
        }
        if unique != rule.unique {
            return Err(fail(format!(
                "{context}: unique {} != registry {}",
                Value::Bool(unique),
                Value::Bool(rule.unique)
            )));
        }
        let entries = reader.index_entries(name).map_err(read)?;
        let mut wanted: Vec<(Vec<u8>, u64)> = Vec::new();
        for ordinal in 0..record_count {
            let row = reader.get_row(ordinal).map_err(read)?;
            let failed = |error: Error| {
                if about_row(&error) {
                    fail(format!(
                        "{context}: canonical key for row {ordinal} failed: {}",
                        error.message
                    ))
                } else {
                    error
                }
            };
            let values = match extractor(ordinal, &row).map_err(failed)? {
                Value::None => Vec::new(),
                Value::List(values) => values,
                value => vec![value],
            };
            if !rule.cardinality.allows(values.len()) {
                return Err(fail(format!(
                    "{context}: row {ordinal} has {} keys, violates cardinality {}",
                    values.len(),
                    rule.cardinality.name()
                )));
            }
            let mut row_keys = BTreeSet::new();
            for value in &values {
                let key = encode_key(rule.key_type, &IndexValue::from(value)).map_err(failed)?;
                if !row_keys.insert(key.clone()) {
                    return Err(fail(format!("{context}: duplicate key for row {ordinal}")));
                }
                wanted.push((key, ordinal));
            }
        }
        wanted.sort_unstable();
        if rule.unique && wanted.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(fail(format!(
                "{context}: extractor yields duplicate keys for unique index"
            )));
        }
        if *entries != wanted {
            let position = entries.iter().zip(&wanted).position(|(a, b)| a != b);
            return Err(fail(match position {
                Some(position) => {
                    format!("{context}: entry {position} key/ordinal does not match row content")
                }
                None => format!("{context}: entries do not match canonical row keys"),
            }));
        }
    }
    Ok(())
}
