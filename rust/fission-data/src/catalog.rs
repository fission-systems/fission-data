//! `catalog/{functions,types,semantics}.toml`: what they must contain, rebuilt
//! from `catalog/sources.toml` and the committed outputs, and how they are
//! written. A port of `tools/catalog.py` and `tools/generate_catalog.py`.

use std::path::Path;

use crate::error::{Error, Result};
use crate::fpk::{self, sha256_hex};
use crate::text::{join, load_toml, normalize, read_bytes, relative_to};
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

/// `text` as a JSON string literal that keeps everything but the quote, the
/// backslash and the ASCII control characters; TOML reads it back.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\0'..='\x1f' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A catalog value as written after `key = `.
fn literal(value: &Value) -> Result<String> {
    Ok(match value {
        Value::Str(text) => quote(text),
        Value::Int(_) | Value::Float(_) => value.repr(),
        Value::Bool(flag) => flag.to_string(),
        Value::List(items) => {
            let items = items.iter().map(literal).collect::<Result<Vec<_>>>()?;
            format!("[{}]", items.join(", "))
        }
        Value::None | Value::Dict(_) | Value::DateTime(_) => {
            return Err(Error::type_error(format!(
                "cannot write a value of type {} to a catalog",
                value.type_name()
            )))
        }
    })
}

/// The text of the catalog of `databases/<directory>/`, its datasets' keys in
/// the order they were built.
fn render(document: &Value, directory: &str, label: &str) -> Result<String> {
    let mut lines = vec![
        "# Generated by tools/generate_catalog.py from catalog/sources.toml and".to_owned(),
        format!("# databases/{directory}/. Do not edit by hand; run"),
        format!("# `python3 tools/generate_catalog.py` after rebuilding {label} data."),
        String::new(),
        format!("schema_version = {}", document.at("schema_version")?),
        String::new(),
    ];
    for dataset in document.at("dataset")?.items()? {
        lines.push("[[dataset]]".to_owned());
        for (key, value) in dataset.as_map()? {
            lines.push(format!("{key} = {}", literal(value)?));
        }
        lines.push(String::new());
    }
    Ok(lines.join("\n"))
}

/// Writes one catalog and reports it.
fn write(
    root: &Path,
    document: &Value,
    directory: &str,
    label: &str,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    let relative = format!("catalog/{directory}.toml");
    let path = root.join(&relative);
    std::fs::write(&path, render(document, directory, label)?)
        .map_err(|error| Error::os(&error, &path))?;
    let datasets = document.at("dataset")?.items()?;
    let records = datasets.iter().try_fold(Value::Int(0), |sum, dataset| {
        sum.add(dataset.at("jsonl_records")?)
    })?;
    report(format!(
        "wrote {relative}: {} {label} datasets, {records} JSONL records",
        datasets.len()
    ));
    Ok(())
}

/// Rewrites `catalog/functions.toml`, `types.toml` and, when the sources name
/// a semantic build, `semantics.toml` from the committed outputs: what
/// `tools/generate_catalog.py` does. Each file written is reported as a line.
pub fn generate(root: &Path, report: &mut dyn FnMut(String)) -> Result<()> {
    let mut provenance = Map::new();
    for record in load_toml(&root.join("catalog/provenance.toml"))?
        .at("provenance")?
        .items()?
    {
        // Sources refer to a record by name.
        if let Value::Str(id) = record.at("id")? {
            provenance.insert(id.clone(), record.clone());
        }
    }
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    for (table, directory, label) in [
        (Table::Functions, "functions", "FunctionDB"),
        (Table::Types, "types", "TypeDB"),
    ] {
        let document = build(root, &sources, &provenance, table)?;
        write(root, &document, directory, label, report)?;
    }
    if sources.get("semantic_build")?.truthy() {
        let document = build_semantic(root, &sources, &provenance)?;
        write(root, &document, "semantics", "SemanticDB", report)?;
    }
    Ok(())
}
