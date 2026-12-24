//! What `catalog/{functions,types,semantics}.toml` must contain, rebuilt from
//! `catalog/sources.toml` and the committed outputs. The files are still
//! written by `tools/generate_catalog.py`.

use std::path::Path;

use crate::error::{Error, Result};
use crate::fpk::{self, sha256_hex};
use crate::text::{join, normalize, read_bytes, relative_to};
use crate::value::{Map, Value};

pub const SCHEMA_VERSION: i128 = 1;

/// Build keys copied from the specification into each dataset.
const BUILD_KEYS: &[&str] = &[
    "library",
    "library_version",
    "platform",
    "compiler",
    "compiler_version",
    "optimization",
];

/// A function or type dataset kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Functions,
    Types,
}

struct JsonlStats {
    records: usize,
    bytes: usize,
    sha256: String,
}

fn jsonl_stats(path: &Path) -> Result<JsonlStats> {
    let data = read_bytes(path)?;
    if !data.is_empty() && !data.ends_with(b"\n") {
        return Err(Error::value(format!(
            "{}: JSONL must end with a newline",
            path.display()
        )));
    }
    Ok(JsonlStats {
        records: data.iter().filter(|&&byte| byte == b'\n').count(),
        bytes: data.len(),
        sha256: sha256_hex(&data),
    })
}

/// Build specifications of `sources[table]` in id order.
fn specs(sources: &Value, table: &str) -> Result<Vec<Value>> {
    let mut specs = Vec::new();
    for spec in sources.items_of(table)? {
        specs.push((spec.at("id")?.clone(), spec));
    }
    let ids = crate::value::sorted(specs.iter().map(|(id, _)| id.clone()).collect())?;
    let mut ordered = Vec::with_capacity(specs.len());
    for id in ids {
        if let Some(position) = specs.iter().position(|(other, _)| *other == id) {
            ordered.push(specs.remove(position).1);
        }
    }
    Ok(ordered)
}

fn provenance_of<'a>(spec: &Value, provenance: &'a Map) -> Result<&'a Value> {
    let id = spec.at("source")?;
    id.key()?;
    match id.as_str().ok().and_then(|id| provenance.get(id)) {
        Some(record) => Ok(record),
        None => Err(Error::value(format!(
            "catalog/sources.toml: {}: unknown source provenance {}",
            spec.at("id")?,
            id.repr()
        ))),
    }
}

fn number(value: impl TryInto<i128>) -> Value {
    Value::Int(value.try_into().unwrap_or(i128::MAX))
}

fn fpk_fields(dataset: &mut Map, info: &fpk::Info) {
    for (key, value) in fpk_metadata(info) {
        dataset.insert(key.to_owned(), value);
    }
}

/// The catalog fields that describe an FPK file.
pub fn fpk_metadata(info: &fpk::Info) -> [(&'static str, Value); 6] {
    [
        ("fpk_bytes", number(info.file_bytes)),
        ("fpk_sha256", Value::str(&info.file_sha256)),
        ("fpk_payload_sha256", Value::str(&info.payload_sha256)),
        ("fpk_records", number(info.record_count)),
        ("fpk_kind", number(info.kind)),
        ("fpk_codec", number(info.codec)),
    ]
}

fn put<const N: usize>(dataset: &mut Map, entries: [(&str, Value); N]) {
    for (key, value) in entries {
        dataset.insert(key.to_owned(), value);
    }
}

fn catalog_of(datasets: Vec<Value>) -> Value {
    Value::table([
        ("schema_version", Value::Int(SCHEMA_VERSION)),
        ("dataset", Value::List(datasets)),
    ])
}

/// The function or type catalog that the committed outputs imply.
pub fn build(root: &Path, sources: &Value, provenance: &Map, table: Table) -> Result<Value> {
    let (build_table, kind, label, stats_name) = match table {
        Table::Functions => (
            "function_build",
            "fission.function",
            "FunctionDB",
            "functions.stats.json",
        ),
        Table::Types => ("type_build", "fission.type", "TypeDB", "types.stats.json"),
    };
    let mut datasets = Vec::new();
    for spec in specs(sources, build_table)? {
        let license_source = provenance_of(&spec, provenance)?;
        let jsonl_rel = spec.at("jsonl")?.as_str()?;
        let fpk_rel = spec.at("fpk")?.as_str()?;
        let jsonl_path = join(root, jsonl_rel);
        let fpk_path = join(root, fpk_rel);
        if !jsonl_path.is_file() {
            return Err(Error::value(format!("missing {label} JSONL {jsonl_rel}")));
        }
        if !fpk_path.is_file() {
            return Err(Error::value(format!("missing {label} FPK {fpk_rel}")));
        }
        let jsonl = jsonl_stats(&jsonl_path)?;
        let stats_path = jsonl_path.with_file_name(stats_name);
        if !stats_path.is_file() {
            return Err(Error::value(format!(
                "missing {label} stats {}",
                relative_to(&stats_path, root)?
            )));
        }
        let stats = read_bytes(&stats_path)?;
        let info = fpk::inspect(&fpk_path)?;

        let mut dataset = Map::new();
        put(
            &mut dataset,
            [("id", spec.at("id")?.clone()), ("kind", Value::str(kind))],
        );
        for key in BUILD_KEYS {
            dataset.insert((*key).to_owned(), spec.at(key)?.clone());
        }
        put(
            &mut dataset,
            [
                ("flags", Value::List(spec.at("flags")?.items()?)),
                ("toolchain_image", spec.at("toolchain_image")?.clone()),
            ],
        );
        if table == Table::Types {
            put(
                &mut dataset,
                [("function_dataset", spec.at("function_dataset")?.clone())],
            );
        }
        put(
            &mut dataset,
            [
                ("provenance", spec.at("source")?.clone()),
                ("license", license_source.at("license")?.clone()),
                ("jsonl_path", Value::str(jsonl_rel)),
                ("jsonl_bytes", number(jsonl.bytes)),
                ("jsonl_sha256", Value::Str(jsonl.sha256)),
                ("jsonl_records", number(jsonl.records)),
                ("stats_path", Value::Str(relative_to(&stats_path, root)?)),
                ("stats_bytes", number(stats.len())),
                ("stats_sha256", Value::Str(sha256_hex(&stats))),
                ("fpk_path", Value::str(fpk_rel)),
            ],
        );
        fpk_fields(&mut dataset, &info);
        datasets.push(Value::Dict(dataset));
    }
    Ok(catalog_of(datasets))
}

/// The SemanticDB catalog that the committed outputs imply.
pub fn build_semantic(root: &Path, sources: &Value, provenance: &Map) -> Result<Value> {
    let mut datasets = Vec::new();
    for spec in specs(sources, "semantic_build")? {
        let license_source = provenance_of(&spec, provenance)?;
        let out_dir = spec.at("out_dir")?.as_str()?;
        let out_dir = normalize(out_dir);
        let rel = |name: &str| match out_dir.as_str() {
            "" => name.to_owned(),
            "/" => format!("/{name}"),
            directory => format!("{directory}/{name}"),
        };
        let jsonl_rel = rel("semantics.jsonl");
        let stats_rel = rel("semantics.stats.json");
        let fpk_rel = rel("semantics.fpk");
        for name in [&jsonl_rel, &stats_rel, &fpk_rel] {
            if !join(root, name).is_file() {
                return Err(Error::value(format!("missing SemanticDB output {name}")));
            }
        }
        let jsonl = jsonl_stats(&join(root, &jsonl_rel))?;
        let stats = read_bytes(&join(root, &stats_rel))?;
        let info = fpk::inspect(&join(root, &fpk_rel))?;

        let mut dataset = Map::new();
        put(
            &mut dataset,
            [
                ("id", spec.at("id")?.clone()),
                ("kind", Value::str("fission.semantic")),
                ("library", spec.at("library")?.clone()),
                ("library_version", spec.at("library_version")?.clone()),
                ("provenance", spec.at("source")?.clone()),
                ("license", license_source.at("license")?.clone()),
                ("annotations", spec.at("annotations")?.clone()),
                ("reviews", spec.at("reviews")?.clone()),
                (
                    "function_datasets",
                    Value::List(spec.at("function_datasets")?.items()?),
                ),
                (
                    "type_datasets",
                    Value::List(spec.at("type_datasets")?.items()?),
                ),
                ("jsonl_path", Value::Str(jsonl_rel)),
                ("jsonl_bytes", number(jsonl.bytes)),
                ("jsonl_sha256", Value::Str(jsonl.sha256)),
                ("jsonl_records", number(jsonl.records)),
                ("stats_path", Value::Str(stats_rel)),
                ("stats_bytes", number(stats.len())),
                ("stats_sha256", Value::Str(sha256_hex(&stats))),
                ("fpk_path", Value::Str(fpk_rel)),
            ],
        );
        fpk_fields(&mut dataset, &info);
        datasets.push(Value::Dict(dataset));
    }
    Ok(catalog_of(datasets))
}
