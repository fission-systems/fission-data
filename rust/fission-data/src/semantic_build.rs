//! Rebuilds a SemanticDB dataset from annotations and review records, to
//! compare with what is committed. A port of the parts of
//! `tools/build_semanticdb.py` that validation uses; that script still writes
//! the files.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use regex::bytes::Regex as BytesRegex;

use crate::error::{Error, Result};
use crate::fpk::{self, sha256_hex};
use crate::json::{canonical, indented};
use crate::policy::{check_review, derive_verification, Counters};
use crate::schema;
use crate::semantic::{
    check_fact, fact_id, fact_sha256, semantic_id, ANALYSIS_USES, CERTAINTIES, CORE_PREDICATES,
    SCHEMA_VERSION, SEMANTIC_FPK_KIND, STATUSES,
};
use crate::text::{is_space, join, list, load_toml, read_bytes, read_text};
use crate::value::{distinct, sorted, Key, Map, Value};

// The builder reads these two from the repository it belongs to, not from the
// repository being checked.
const ANNOTATION_SCHEMA: &str = include_str!("../../../schemas/semantic-annotation.schema.json");
const REVIEW_SCHEMA: &str = include_str!("../../../schemas/semantic-review.schema.json");

const UNRESOLVED_REASONS: &[&str] = &["macro", "platform_specific", "not_in_functiondb"];
const VERIFIED_STATUSES: &[&str] = &["reviewed", "tested", "proven"];

/// The pinned source archive of `source`, as its files below `archive_root`.
pub fn load_pinned_sources(inputs: &Path, source: &Value) -> Result<BTreeMap<String, Vec<u8>>> {
    let url = source.at("archive_url")?.as_str()?;
    let archive_name = url.rsplit('/').next().unwrap_or(url);
    let archive_path = join(inputs, archive_name);
    if !archive_path.is_file() {
        return Err(Error::value(format!(
            "missing {}; run tools/fetch_sources.py first",
            archive_path.display()
        )));
    }
    let data = read_bytes(&archive_path)?;
    if Value::Int(data.len() as i128) != *source.at("archive_bytes")?
        || Value::Str(sha256_hex(&data)) != *source.at("archive_sha256")?
    {
        return Err(Error::value(format!(
            "{}: does not match pinned archive digest",
            archive_path.display()
        )));
    }
    let root = format!(
        "{}/",
        source.at("archive_root")?.as_str()?.trim_end_matches('/')
    );
    read_archive(&data, &root)
}

/// The regular files below `root` in a gzip-compressed tar archive.
fn read_archive(data: &[u8], root: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    let broken =
        |error: std::io::Error| Error::type_error(format!("broken source archive: {error}"));
    let mut files = BTreeMap::new();
    let mut archive = tar::Archive::new(flate2::read::MultiGzDecoder::new(data));
    for entry in archive.entries().map_err(broken)? {
        let mut entry = entry.map_err(broken)?;
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if name.starts_with('/') || name.split('/').any(|part| part == "..") {
            return Err(Error::value(format!(
                "unsafe archive member {}",
                crate::repr::repr_str(&name)
            )));
        }
        let kind = entry.header().entry_type();
        let regular = (kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse())
            && !name.ends_with('/');
        let Some(relative) = name.strip_prefix(root).filter(|_| regular) else {
            continue;
        };
        let mut content = Vec::new();
        entry.read_to_end(&mut content).map_err(broken)?;
        files.insert(relative.to_owned(), content);
    }
    Ok(files)
}

/// The exported functions that `zlib.h` declares, commented macros included.
pub fn extract_public_api(header: &[u8]) -> BTreeSet<String> {
    let pattern = BytesRegex::new(r"(?-u)ZEXTERN\s+[^;]*?\bZEXPORT[A-Z]*\s+(\w+)\s*(?:OF\s*)?\(")
        .expect("the public API pattern compiles");
    pattern
        .captures_iter(header)
        .map(|found| String::from_utf8_lossy(&found[1]).into_owned())
        .collect()
}

/// `{dataset id: jsonl path}` of `sources[table]`.
fn dataset_paths(sources: &Value, table: &str) -> Result<BTreeMap<Key, Value>> {
    let mut paths = BTreeMap::new();
    for entry in sources.items_of(table)? {
        paths.insert(entry.at("id")?.key()?, entry.at("jsonl")?.clone());
    }
    Ok(paths)
}

fn read_jsonl(root: &Path, paths: &BTreeMap<Key, Value>, dataset: &Value) -> Result<Vec<Value>> {
    let path = paths
        .get(&dataset.key()?)
        .ok_or_else(|| Error::missing(dataset))?;
    let text = read_text(&join(root, path.as_str()?))?;
    text.split_inclusive('\n')
        .filter(|line| !line.chars().all(is_space))
        .map(crate::json::parse)
        .collect()
}

struct References {
    /// Function ids per symbol, sorted.
    function_ids: BTreeMap<Key, Vec<Value>>,
    /// The prototype record per function name.
    prototypes: BTreeMap<Key, Value>,
}

fn load_reference_index(root: &Path, spec: &Value) -> Result<References> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let function_paths = dataset_paths(&sources, "function_build")?;
    let type_paths = dataset_paths(&sources, "type_build")?;
    let mut ids: BTreeMap<Key, Vec<Value>> = BTreeMap::new();
    for dataset in spec.at("function_datasets")?.items()? {
        for record in read_jsonl(root, &function_paths, &dataset)? {
            let symbol = record.at("symbol")?.key()?;
            ids.entry(symbol)
                .or_default()
                .push(record.at("function_id")?.clone());
        }
    }
    let mut prototypes: BTreeMap<Key, Value> = BTreeMap::new();
    for dataset in spec.at("type_datasets")?.items()? {
        for record in read_jsonl(root, &type_paths, &dataset)? {
            if record.get("kind")?.as_str().ok() != Some("prototype") {
                continue;
            }
            let name = record.at("qualified_name")?.key()?;
            match prototypes.get(&name) {
                None => {
                    prototypes.insert(name, record);
                }
                Some(existing) if existing.at("type_id")? != record.at("type_id")? => {
                    return Err(Error::value(format!(
                        "prototype {} has differing type ids across TypeDB variants",
                        record.at("qualified_name")?
                    )));
                }
                Some(_) => {}
            }
        }
    }
    for list in ids.values_mut() {
        *list = sorted(distinct(std::mem::take(list))?.into_values().collect())?;
    }
    Ok(References {
        function_ids: ids,
        prototypes,
    })
}

fn load_reviews(root: &Path, spec: &Value, errors: &mut Vec<String>) -> Result<Vec<Value>> {
    let directory = join(root, spec.at("reviews")?.as_str()?);
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let schema = crate::json::parse(REVIEW_SCHEMA)?;
    let mut reviews = Vec::new();
    for (name, path) in list(&directory, "", ".toml") {
        let review = load_toml(&path)?;
        let schema_errors = schema::validate(&review, &schema, "$")?;
        if !schema_errors.is_empty() {
            errors.extend(
                schema_errors
                    .into_iter()
                    .map(|error| format!("{name}: schema: {error}")),
            );
            continue;
        }
        let review_id = review.at("review_id")?;
        if Value::str(stem(&name)) != *review_id {
            errors.push(format!(
                "{name}: file name must equal review_id {}",
                review_id.repr()
            ));
            continue;
        }
        if review.at("source")? != spec.at("source")? {
            errors.push(format!(
                "{name}: source must be {}",
                spec.at("source")?.repr()
            ));
            continue;
        }
        reviews.push(review);
    }
    Ok(reviews)
}

/// A file name without its last extension.
pub fn stem(name: &str) -> &str {
    Path::new(name)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(name)
}

fn build_record(
    name: &str,
    document: &Value,
    spec: &Value,
    license: &Value,
    references: &References,
    errors: &mut Vec<String>,
) -> Result<Option<Value>> {
    let symbol = document.at("symbol")?;
    if Value::str(stem(name)) != *symbol {
        errors.push(format!(
            "{name}: file name must equal symbol {}",
            symbol.repr()
        ));
        return Ok(None);
    }
    let library = spec.at("library")?;
    let sid = semantic_id(library, spec.at("library_version")?, symbol);
    let applicability = document.at("applicability")?;
    let authored = document.items_of("fact")?;
    let unresolved = document.get("unresolved")?;
    let matches = references
        .function_ids
        .get(&symbol.key()?)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut param_names = BTreeSet::new();
    let mut record_references = Map::new();
    let mut put = |key: &str, value: Value| {
        record_references.insert(key.to_owned(), value);
    };
    if !matches.is_empty() {
        if !unresolved.is_none() {
            errors.push(format!(
                "{name}: {symbol} declared unresolved but FunctionDB has {} function ids",
                matches.len()
            ));
            return Ok(None);
        }
        let Some(prototype) = references.prototypes.get(&symbol.key()?) else {
            errors.push(format!("{name}: {symbol} has no TypeDB prototype"));
            return Ok(None);
        };
        put("resolution", Value::str("resolved"));
        put("function_ids", Value::List(matches.to_vec()));
        put(
            "prototype_ids",
            Value::List(vec![prototype.at("type_id")?.clone()]),
        );
        for param in prototype.items_of("parameters")? {
            if param.get("name")?.truthy() {
                param_names.insert(param.at("name")?.key()?);
            }
        }
    } else {
        if unresolved.is_none() {
            errors.push(format!(
                "{name}: {symbol} has no FunctionDB match and no unresolved reason"
            ));
            return Ok(None);
        }
        let reason = unresolved.at("reason")?;
        put("resolution", Value::str("unresolved"));
        put("function_ids", Value::List(Vec::new()));
        put("prototype_ids", Value::List(Vec::new()));
        put("unresolved_reason", reason.clone());
        if reason.as_str().ok() == Some("macro") {
            let target = unresolved.get("macro_target")?;
            if !references.function_ids.contains_key(&target.key()?) {
                errors.push(format!(
                    "{name}: macro_target {} is not in FunctionDB",
                    target.repr()
                ));
                return Ok(None);
            }
            put("macro_target", target.clone());
        } else if unresolved.as_map()?.contains_key("macro_target") {
            errors.push(format!(
                "{name}: macro_target only allowed for reason 'macro'"
            ));
        }
        if reason.as_str().ok() == Some("platform_specific") {
            if !unresolved.get("platforms")?.truthy() {
                errors.push(format!("{name}: platform_specific needs platforms"));
                return Ok(None);
            }
            put(
                "platforms",
                Value::List(unresolved.at("platforms")?.items()?),
            );
        }
        if !authored.is_empty() {
            errors.push(format!("{name}: unresolved records must not carry facts"));
            return Ok(None);
        }
        for key in ["platforms", "architectures", "build_conditions"] {
            if applicability.at(key)?.truthy() {
                errors.push(format!(
                    "{name}: unresolved records must have empty applicability"
                ));
                return Ok(None);
            }
        }
    }

    let mut facts: BTreeMap<String, Value> = BTreeMap::new();
    for (index, authored) in authored.iter().enumerate() {
        let mut fact = authored.clone();
        let map = fact.as_map_mut()?;
        for key in ["value", "condition"] {
            map.entry(key.to_owned()).or_insert(Value::None);
        }
        let fact_errors = check_fact(&fact, Some(&param_names), library, applicability)?;
        if !fact_errors.is_empty() {
            errors.extend(
                fact_errors
                    .into_iter()
                    .map(|error| format!("{name}: fact[{index}]: {error}")),
            );
            continue;
        }
        let id = fact_id(&sid, &fact)?;
        fact.as_map_mut()?
            .insert("fact_id".to_owned(), Value::str(&id));
        if facts.contains_key(&id) {
            errors.push(format!("{name}: duplicate fact id {id}"));
            continue;
        }
        let digest = fact_sha256(&fact)?;
        fact.as_map_mut()?
            .insert("fact_sha256".to_owned(), Value::Str(digest));
        facts.insert(id, fact);
    }
    Ok(Some(Value::table([
        ("schema_version", Value::Int(SCHEMA_VERSION)),
        ("dataset", spec.at("id")?.clone()),
        ("semantic_id", Value::Str(sid)),
        (
            "library",
            Value::table([
                ("name", library.clone()),
                ("version", spec.at("library_version")?.clone()),
                ("license", license.clone()),
            ]),
        ),
        ("symbol", symbol.clone()),
        ("applicability", applicability.clone()),
        ("references", Value::Dict(record_references)),
        ("category", document.at("category")?.clone()),
        ("facts", Value::List(facts.into_values().collect())),
        ("provenance", spec.at("source")?.clone()),
    ])))
}

/// `part / whole` to six decimals, or 0.
fn rate(part: usize, whole: usize) -> Value {
    let rate = if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    };
    Value::Float(format!("{rate:.6}").parse().unwrap_or(rate))
}

fn count(value: usize) -> Value {
    Value::Int(value as i128)
}

/// How often each value of `keys` occurs in `items`.
fn counts(items: &[String], keys: &[&str]) -> Value {
    Value::Dict(
        keys.iter()
            .map(|&key| {
                let n = items.iter().filter(|item| *item == key).count();
                (key.to_owned(), count(n))
            })
            .collect(),
    )
}

struct FactSummary {
    predicate: String,
    certainty: String,
    status: String,
    analysis_use: String,
}

struct RecordSummary {
    resolved: bool,
    unresolved_reason: Option<String>,
    facts: Vec<FactSummary>,
    function_ids: usize,
    prototype_ids: usize,
}

fn summarize(record: &Value) -> Result<RecordSummary> {
    let references = record.at("references")?;
    let mut facts = Vec::new();
    for fact in record.at("facts")?.items()? {
        facts.push(FactSummary {
            predicate: fact.at("predicate")?.as_str()?.to_owned(),
            certainty: fact.at("certainty")?.as_str()?.to_owned(),
            status: fact.at("verification")?.at("status")?.as_str()?.to_owned(),
            analysis_use: fact.at("analysis_use")?.as_str()?.to_owned(),
        });
    }
    let resolved = references.at("resolution")?.as_str()? == "resolved";
    Ok(RecordSummary {
        resolved,
        unresolved_reason: if resolved {
            None
        } else {
            Some(references.at("unresolved_reason")?.to_string())
        },
        facts,
        function_ids: references.at("function_ids")?.length()?,
        prototype_ids: references.at("prototype_ids")?.length()?,
    })
}

fn stats(
    spec: &Value,
    records: &[Value],
    counters: Counters,
    reviews_total: usize,
) -> Result<Value> {
    let records = records.iter().map(summarize).collect::<Result<Vec<_>>>()?;
    let facts: Vec<&FactSummary> = records.iter().flat_map(|r| &r.facts).collect();
    let with_facts: Vec<&RecordSummary> = records.iter().filter(|r| !r.facts.is_empty()).collect();
    let unknown: usize = with_facts
        .iter()
        .map(|record| {
            CORE_PREDICATES
                .iter()
                .filter(|&&predicate| {
                    !record
                        .facts
                        .iter()
                        .any(|f| f.certainty != "unknown" && f.predicate == predicate)
                })
                .count()
        })
        .sum();
    let reasons: Vec<String> = records
        .iter()
        .filter_map(|r| r.unresolved_reason.clone())
        .collect();
    let mut domains: BTreeMap<&str, usize> = BTreeMap::new();
    for fact in &facts {
        let domain = fact.predicate.split('.').next().unwrap_or_default();
        *domains.entry(domain).or_default() += 1;
    }
    let collect = |field: fn(&FactSummary) -> &String| -> Vec<String> {
        facts.iter().map(|&f| field(f).clone()).collect()
    };
    let conflicting = facts.iter().filter(|f| f.status == "conflicting").count();
    let resolved = records.iter().filter(|r| r.resolved).count();
    let verified = |f: &&FactSummary| VERIFIED_STATUSES.contains(&f.status.as_str());
    let reviewed_records = records
        .iter()
        .filter(|r| r.facts.iter().any(|f| verified(&f)))
        .count();
    Ok(Value::table([
        ("schema_version", Value::Int(SCHEMA_VERSION)),
        ("dataset", spec.at("id")?.clone()),
        ("api_entries", count(records.len())),
        ("resolved", count(resolved)),
        ("unresolved", counts(&reasons, UNRESOLVED_REASONS)),
        ("records_with_facts", count(with_facts.len())),
        ("facts_total", count(facts.len())),
        (
            "facts_by_domain",
            Value::Dict(
                domains
                    .into_iter()
                    .map(|(domain, n)| (domain.to_owned(), count(n)))
                    .collect(),
            ),
        ),
        (
            "facts_by_certainty",
            counts(&collect(|f| &f.certainty), CERTAINTIES),
        ),
        ("facts_by_status", counts(&collect(|f| &f.status), STATUSES)),
        (
            "facts_by_analysis_use",
            counts(&collect(|f| &f.analysis_use), ANALYSIS_USES),
        ),
        (
            "unknown_rate",
            rate(unknown, with_facts.len() * CORE_PREDICATES.len()),
        ),
        ("conflict_rate", rate(conflicting, facts.len())),
        ("stale_reviews", count(counters.stale_reviews)),
        ("needs_change", count(counters.needs_change)),
        ("reviews_total", count(reviews_total)),
        (
            "cross_reference",
            Value::table([
                (
                    "function_ids",
                    count(records.iter().map(|r| r.function_ids).sum()),
                ),
                (
                    "prototype_ids",
                    count(records.iter().map(|r| r.prototype_ids).sum()),
                ),
            ]),
        ),
        (
            "coverage",
            Value::table([
                ("reference_resolution_rate", rate(resolved, records.len())),
                ("fact_authoring_rate", rate(with_facts.len(), records.len())),
                (
                    "reviewed_record_rate",
                    rate(reviewed_records, records.len()),
                ),
                (
                    "verified_fact_rate",
                    rate(facts.iter().filter(|&f| verified(f)).count(), facts.len()),
                ),
                (
                    "usable_fact_rate",
                    rate(
                        facts.iter().filter(|f| f.analysis_use != "blocked").count(),
                        facts.len(),
                    ),
                ),
            ]),
        ),
    ]))
}

/// A rebuilt dataset and what was wrong with its inputs.
#[derive(Debug)]
pub struct Dataset {
    pub records: Vec<Value>,
    pub stats: Value,
    pub errors: Vec<String>,
}

pub fn build_dataset(root: &Path, spec: &Value) -> Result<Dataset> {
    let mut errors = Vec::new();
    let mut provenance = BTreeMap::new();
    for record in load_toml(&root.join("catalog/provenance.toml"))?
        .at("provenance")?
        .items()?
    {
        provenance.insert(record.at("id")?.key()?, record);
    }
    let source = spec.at("source")?;
    let license = provenance
        .get(&source.key()?)
        .ok_or_else(|| Error::missing(source))?
        .at("license")?
        .clone();
    let references = load_reference_index(root, spec)?;
    let annotation_schema = crate::json::parse(ANNOTATION_SCHEMA)?;
    let mut records = Vec::new();
    let annotations = join(root, spec.at("annotations")?.as_str()?);
    for (name, path) in list(&annotations, "", ".toml") {
        let document = load_toml(&path)?;
        let schema_errors = schema::validate(&document, &annotation_schema, "$")?;
        if !schema_errors.is_empty() {
            errors.extend(
                schema_errors
                    .into_iter()
                    .map(|error| format!("{name}: schema: {error}")),
            );
            continue;
        }
        records.extend(build_record(
            &name,
            &document,
            spec,
            &license,
            &references,
            &mut errors,
        )?);
    }
    let mut keyed = Vec::new();
    for record in records {
        keyed.push((record.at("semantic_id")?.to_string(), record));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut records: Vec<Value> = keyed.into_iter().map(|(_, record)| record).collect();
    let mut symbols = Vec::new();
    for record in &records {
        symbols.push(record.at("symbol")?.clone());
    }
    let mut occurrences: BTreeMap<Key, usize> = BTreeMap::new();
    for symbol in &symbols {
        *occurrences.entry(symbol.key()?).or_default() += 1;
    }
    for (key, symbol) in distinct(symbols)? {
        if occurrences[&key] > 1 {
            errors.push(format!("duplicate annotation for {symbol}"));
        }
    }

    let reviews = load_reviews(root, spec, &mut errors)?;
    let all_facts = facts_by_id(&records)?;
    for review in &reviews {
        errors.extend(check_review(review, &all_facts)?.0);
    }
    let mut counters = Counters::default();
    for record in &mut records {
        let resolved = record.at("references")?.at("resolution")?.as_str()? == "resolved";
        let Some(Value::List(facts)) = record.as_map_mut()?.get_mut("facts") else {
            continue;
        };
        let result = derive_verification(facts, &reviews, resolved, &all_facts)?;
        counters.stale_reviews += result.stale_reviews;
        counters.needs_change += result.needs_change;
    }
    let stats = stats(spec, &records, counters, reviews.len())?;
    Ok(Dataset {
        records,
        stats,
        errors,
    })
}

/// Every fact of `records` by its id.
pub fn facts_by_id(records: &[Value]) -> Result<BTreeMap<Key, Value>> {
    let mut facts = BTreeMap::new();
    for record in records {
        for fact in record.at("facts")?.items()? {
            facts.insert(fact.at("fact_id")?.key()?, fact);
        }
    }
    Ok(facts)
}

/// The files a dataset is committed as, by name.
pub fn render_outputs(records: &[Value], stats: &Value) -> Result<[(&'static str, Vec<u8>); 3]> {
    let mut jsonl = String::new();
    let mut packed = Vec::new();
    for record in records {
        let line = canonical(record)?;
        packed.push(format!("{}|{line}", record.at("semantic_id")?));
        jsonl.push_str(&line);
        jsonl.push('\n');
    }
    Ok([
        ("semantics.jsonl", jsonl.into_bytes()),
        (
            "semantics.fpk",
            fpk::pack_records(&packed, SEMANTIC_FPK_KIND),
        ),
        (
            "semantics.stats.json",
            (indented(stats)? + "\n").into_bytes(),
        ),
    ])
}

/// The functions a review request says it covers.
pub fn review_request_functions(text: &str) -> Result<Option<Vec<String>>> {
    crate::pattern::with(
        r"(?m:^<!-- functions: ([A-Za-z0-9_,]+) -->(?:\n|\z))",
        |regex| {
            regex
                .captures(text)
                .map(|found| found[1].split(',').map(str::to_owned).collect())
        },
    )
}

fn cell(value: &Value) -> Result<String> {
    Ok(if value.is_none() {
        "–".to_owned()
    } else {
        format!("`{}`", canonical(value)?.replace('|', "\\|"))
    })
}

/// The text of `docs/reviews/semanticdb-<library>-<version>-<round>.md`, or
/// `None` when `functions` is empty or names a function without a record.
pub fn render_review_request(
    records: &[Value],
    functions: &[String],
    round: &str,
) -> Result<Option<String>> {
    let mut by_symbol = BTreeMap::new();
    for record in records {
        by_symbol.insert(record.at("symbol")?.key()?, record);
    }
    let Some(selected) = functions
        .iter()
        .map(|name| by_symbol.get(&Key::Str(name.clone())).copied())
        .collect::<Option<Vec<&Value>>>()
    else {
        return Ok(None);
    };
    let Some(first) = selected.first() else {
        return Ok(None);
    };
    let library = first.at("library")?.at("name")?;
    let version = first.at("library")?.at("version")?;
    let source = first.at("provenance")?;
    let mut lines: Vec<String> = vec![
        format!("# SemanticDB independent review request: {library} {version} ({round})"),
        String::new(),
        format!("<!-- functions: {} -->", functions.join(",")),
        String::new(),
        "Generated by `tools/build_semanticdb.py review-request`. Do not edit by hand;".to_owned(),
        "the validator rejects this file when it no longer matches the annotations.".to_owned(),
        String::new(),
        "## Instructions".to_owned(),
        String::new(),
        format!("- Review every fact below against the `{source}` sources pinned in"),
        "  `catalog/sources.toml`. Print the cited lines with".to_owned(),
        "  `python3 tools/build_semanticdb.py review-request ... --inputs upstream/inputs`"
            .to_owned(),
        "  or `python3 tools/build_semanticdb.py cite`.".to_owned(),
        "- The reviewer must be a human who did not author these facts. AI tools may assist"
            .to_owned(),
        "  with technical checks, but their output never counts as approval.".to_owned(),
        "- Record one decision per fact: `approve`, `reject` or `needs_change`, with a comment."
            .to_owned(),
        "  A decision binds to `fact_sha256`; if a fact changes later, the decision becomes"
            .to_owned(),
        "  stale and the fact returns to `unverified`. Any `needs_change` on the current"
            .to_owned(),
        "  content keeps the fact `unverified` even if another review approves it.".to_owned(),
        format!("- Save the completed record as `source/semantics/reviews/{library}/{version}/<review_id>.toml`."),
        String::new(),
        "## Checklist for each fact".to_owned(),
        String::new(),
        "- [ ] The claim follows from the cited lines alone.".to_owned(),
        "- [ ] The scope (inputs, platforms, build configuration) is not broader than the evidence."
            .to_owned(),
        "      `inputs = all` means every call within the baseline input domain of".to_owned(),
        "      `docs/SEMANTIC_MODEL.md` (NULL pointers and out-of-range values included)."
            .to_owned(),
        "- [ ] A documented value precondition the claim relies on is stated as a condition."
            .to_owned(),
        "- [ ] No condition under which the claim fails is missing.".to_owned(),
        "- [ ] The certainty is justified (`never` only if impossible on every path in scope;"
            .to_owned(),
        "      `must` only if it happens on every path in scope).".to_owned(),
        String::new(),
    ];
    let mut entries: Vec<String> = Vec::new();
    for (name, record) in functions.iter().zip(&selected) {
        lines.extend([
            format!("## `{name}`"),
            String::new(),
            format!("Semantic id: `{}`", record.at("semantic_id")?),
            String::new(),
        ]);
        let facts = record.at("facts")?.items()?;
        if facts.is_empty() {
            lines.extend(["No facts to review.".to_owned(), String::new()]);
            continue;
        }
        lines.extend([
            "| Fact id | fact_sha256 | Certainty | Value | Condition | Scope | Evidence |"
                .to_owned(),
            "|---|---|---|---|---|---|---|".to_owned(),
        ]);
        for fact in facts {
            let mut evidence = Vec::new();
            for item in fact.at("evidence")?.items()? {
                let digest: String = item.at("sha256")?.as_str()?.chars().take(12).collect();
                evidence.push(format!(
                    "{} `{}:{}-{}` `{digest}`",
                    item.at("kind")?,
                    item.at("file")?,
                    item.at("line_start")?,
                    item.at("line_end")?
                ));
            }
            let id = fact.at("fact_id")?.as_str()?;
            let digest = fact.at("fact_sha256")?;
            lines.push(format!(
                "| `{}` | `{digest}` | {} | {} | {} | {} | {} |",
                id.split_once('#').map_or(id, |(_, short)| short),
                fact.at("certainty")?,
                cell(fact.at("value")?)?,
                cell(fact.at("condition")?)?,
                cell(fact.at("scope")?)?,
                evidence.join("<br>")
            ));
            entries.extend([
                "[[entry]]".to_owned(),
                format!("fact_id = \"{id}\""),
                format!("fact_sha256 = \"{digest}\""),
                "decision = \"\"".to_owned(),
                "comment = \"\"".to_owned(),
                String::new(),
            ]);
        }
        lines.push(String::new());
    }
    lines.extend([
        "## Review record skeleton".to_owned(),
        String::new(),
        "```toml".to_owned(),
        "schema_version = 1".to_owned(),
        format!("review_id = \"{library}-{version}-{round}-<reviewer-slug>\""),
        "reviewer = { name = \"\", kind = \"human\", affiliation = \"\" }".to_owned(),
        "independence = { authored_reviewed_facts = false, statement = \"\" }".to_owned(),
        "date = \"\"".to_owned(),
        "method = \"source_review\"".to_owned(),
        format!("source = \"{source}\""),
        "annotation_commit = \"\"".to_owned(),
        String::new(),
    ]);
    lines.extend(entries);
    lines.extend(["```".to_owned(), String::new()]);
    Ok(Some(lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_api_includes_commented_macros() {
        let header = b"ZEXTERN int ZEXPORT deflate(z_streamp strm, int flush);\n\
/* ZEXTERN int ZEXPORT deflateInit(z_streamp strm, int level); */\n\
ZEXTERN int ZEXPORT deflate OF((z_streamp strm, int flush));\n";
        assert_eq!(
            extract_public_api(header).into_iter().collect::<Vec<_>>(),
            ["deflate", "deflateInit"]
        );
    }

    #[test]
    fn rates_round_to_six_places_with_ties_to_even() {
        assert_eq!(rate(1, 128), Value::Float(0.007812));
        assert_eq!(rate(2, 3), Value::Float(0.666667));
        assert_eq!(rate(1, 0), Value::Float(0.0));
    }

    #[test]
    fn review_requests_name_their_functions() {
        let text = "# x\n\n<!-- functions: a,b_1 -->\n";
        assert_eq!(
            review_request_functions(text).unwrap(),
            Some(vec!["a".to_owned(), "b_1".to_owned()])
        );
        assert_eq!(
            review_request_functions("<!-- functions: a --> x\n").unwrap(),
            None
        );
    }
}
