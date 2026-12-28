//! Validates the catalogs, native datasets and FPK tables of a repository.
//!
//! A release check additionally enforces the redistribution policy: every
//! shipped dataset must have verified provenance and a resolved license, the
//! full text of every shipped license must be included in `NOTICE`, the only
//! license-bearing archive member accepted by Fission's resource installer,
//! and the FKB datasets must keep the release rules of `kb::release`.
//!
//! Defects are collected and reported together. Input that the checks cannot
//! interpret at all (a missing required key, a value of the wrong type, an
//! unreadable catalog) stops the run; [`Report::aborted`] then says why.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use crate::catalog::{self, Table, SCHEMA_VERSION};
use crate::compilerdb::dataset;
use crate::detection::{dataset as detection, RULES};
use crate::error::{Error, Kind, Result};
use crate::fpk::{self, sha256_hex};
use crate::json::{self, canonical};
use crate::kb::artifacts::file_errors;
use crate::kb::generation::{ShardCache, Validators};
use crate::kb::ledger::check_committed_ledger_with;
use crate::kb::{committed, release};
use crate::pattern;
use crate::policy::check_review;
use crate::repr::repr_str;
use crate::schema::{self, validate_document};
use crate::semantic::{line_range_sha256, SEMANTIC_FPK_KIND, ZLIB_CONSTANTS};
use crate::semantic_build::{
    build_dataset, extract_public_api, facts_by_id, load_pinned_sources, render_outputs,
    render_review_request, review_request_functions, stem,
};
use crate::text::{
    decode, is_space, join, list, load_json, load_toml, read_bytes, read_text, relative_to,
    split_lines,
};
use crate::toolchains::{self, Pins};
use crate::typedb::compute_hashes;
use crate::value::{distinct, is_sorted_unique, repr_list, repr_tuple, sorted, Key, Map, Value};

const PROVENANCE_STATUSES: &[&str] = &["verified", "identified", "unknown"];
const LICENSE_STATUSES: &[&str] = &["verified", "unverified"];

/// What to check beyond the repository itself.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// Enforce the redistribution policy for release artifacts.
    pub release: bool,
    /// Pinned upstream inputs; enables the SemanticDB citation and public-API
    /// checks.
    pub inputs: Option<PathBuf>,
}

/// The outcome of a validation run.
#[derive(Debug, Default)]
pub struct Report {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    /// Why the run stopped before all checks were made.
    pub aborted: Option<String>,
    /// What was validated, when everything passed.
    pub summary: Vec<String>,
}

impl Report {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty() && self.aborted.is_none()
    }
}

/// Catalog records by id, in first-seen order.
type Records = IndexMap<Key, Value>;

/// Whether `value` is one of the strings of `set`; a list or table cannot be
/// looked up.
fn member(value: &Value, set: &[&str]) -> Result<bool> {
    value.key()?;
    Ok(value.as_str().is_ok_and(|text| set.contains(&text)))
}

/// `record[key]`, or `default` when the key is absent.
fn or(record: &Value, key: &str, default: Value) -> Result<Value> {
    Ok(record.entry(key)?.cloned().unwrap_or(default))
}

fn empty_table() -> Value {
    Value::Dict(Map::new())
}

fn empty_list() -> Value {
    Value::List(Vec::new())
}

fn zero() -> Value {
    Value::Int(0)
}

fn sum(values: impl IntoIterator<Item = Result<Value>>) -> Result<Value> {
    values
        .into_iter()
        .try_fold(zero(), |total, value| total.add(&value?))
}

/// The sum of `item[key]`, or 0 without the key, over the tables of `items`.
fn sum_of(items: &[Value], key: &str) -> Result<Value> {
    sum(items
        .iter()
        .filter(|item| matches!(item, Value::Dict(_)))
        .map(|item| or(item, key, zero())))
}

fn count(value: usize) -> Value {
    Value::Int(value as i128)
}

fn has_prefix_slash(source: &Value) -> Result<bool> {
    Ok(match source {
        Value::Dict(_) => or(source, "file", Value::str(""))?
            .to_string()
            .starts_with('/'),
        _ => false,
    })
}

fn is_hex_value(value: &Value, length: usize) -> Result<bool> {
    Ok(pattern::is_hex(value.as_str()?, length))
}

/// Whether two tuples are in non-increasing order.
fn tuple_le(a: &[Value], b: &[Value]) -> Result<bool> {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return x.lt(y);
        }
    }
    Ok(a.len() <= b.len())
}

fn builds_by_id(sources: &Value, table: &str) -> Result<Records> {
    let mut builds = Records::new();
    for spec in sources.items_of(table)? {
        builds.insert(spec.at("id")?.key()?, spec);
    }
    Ok(builds)
}

fn record_of(records: &Records, id: &Value) -> Result<Value> {
    Ok(records.get(&id.key()?).cloned().unwrap_or_else(empty_table))
}

/// The `[[function_build]]` or `[[type_build]]` ids without a dataset.
fn unmatched(builds: &Records, seen: &BTreeSet<Key>) -> Result<Vec<Value>> {
    let mut missing = Vec::new();
    for (key, spec) in builds {
        if !seen.contains(key) {
            missing.push(spec.at("id")?.clone());
        }
    }
    sorted(missing)
}

fn json_schema(root: &Path, name: &str) -> Result<Value> {
    load_json(&root.join("schemas").join(name))
}

/// The catalog fields that must describe an FPK file.
fn fpk_mismatches(
    dataset: &Value,
    info: &fpk::Info,
) -> Result<Vec<(&'static str, String, String)>> {
    let mut mismatches = Vec::new();
    for (field, expected) in catalog::fpk_metadata(info) {
        let found = dataset.get(field)?;
        if *found != expected {
            mismatches.push((field, found.repr(), expected.repr()));
        }
    }
    Ok(mismatches)
}

/// `<key>|<canonical JSON>` rows in key order, as an FPK must hold them.
fn expected_rows(records: &[Value], key: &str) -> Result<Vec<String>> {
    let mut rows = Vec::new();
    for record in records {
        rows.push(format!("{}|{}", record.get(key)?, canonical(record)?));
    }
    rows.sort_by(|a, b| fpk::key_of(a).cmp(fpk::key_of(b)));
    Ok(rows)
}

struct Validator<'a> {
    root: &'a Path,
    errors: Vec<String>,
    warnings: Vec<String>,
    /// What is being checked, for the message of an aborted run.
    context: String,
    /// The FKB shards that the checks of this run share.
    shards: ShardCache,
}

impl Validator<'_> {
    fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    fn enter(&mut self, context: impl Into<String>) {
        self.context = context.into();
    }

    /// The source catalog with the builds of `catalog/matrix.toml`, and what
    /// is wrong with the matrix. When the matrix cannot be expanded the other
    /// checks read the source catalog as it is, so that they report their own
    /// faults too.
    fn matrix_sources(&mut self) -> Result<Value> {
        self.enter("catalog/matrix.toml");
        match crate::matrix::expand(self.root) {
            Ok((matrix, errors)) => {
                for error in errors {
                    self.error(error);
                }
                match crate::matrix::sources_from(self.root, &matrix) {
                    Ok(sources) => Ok(sources),
                    Err(error) if error.kind == Kind::Os || error.is_value() => {
                        for line in error.message.lines() {
                            self.error(line.to_owned());
                        }
                        Ok(load_toml(&self.root.join("catalog/sources.toml"))
                            .unwrap_or_else(|_| Value::table([])))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                for line in error.message.lines() {
                    self.error(line.to_owned());
                }
                Ok(load_toml(&self.root.join("catalog/sources.toml"))
                    .unwrap_or_else(|_| Value::table([])))
            }
            Err(error) => Err(error),
        }
    }

    fn check_schema(&mut self, document_path: &str) -> Result<()> {
        match validate_document(self.root, document_path) {
            Ok(errors) => {
                for error in errors {
                    self.error(format!("{document_path}: schema: {error}"));
                }
            }
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!(
                    "{document_path}: schema validation failed: {error}"
                ));
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Loads a catalog after checking its schema and version.
    fn catalog(&mut self, path: &str) -> Result<Option<Value>> {
        self.enter(path);
        let file = self.root.join(path);
        if !file.exists() {
            self.error(format!("missing {path}"));
            return Ok(None);
        }
        self.check_schema(path)?;
        let document = load_toml(&file)?;
        if *document.get("schema_version")? != Value::Int(SCHEMA_VERSION) {
            self.error(format!("{path}: unsupported schema_version"));
        }
        Ok(Some(document))
    }

    fn licenses(&mut self) -> Result<Records> {
        const PATH: &str = "catalog/licenses.toml";
        let mut licenses = Records::new();
        let Some(document) = self.catalog(PATH)? else {
            return Ok(licenses);
        };
        for record in document.items_of("license")? {
            let license_id = record.get("id")?.clone();
            if !license_id.truthy() {
                self.error(format!("{PATH}: record without id"));
                continue;
            }
            self.enter(format!("{PATH}: {license_id}"));
            let key = license_id.key()?;
            if licenses.contains_key(&key) {
                self.error(format!("{PATH}: duplicate id {license_id}"));
            }
            licenses.insert(key, record.clone());
            let spdx = record.get("spdx")?;
            if *spdx != license_id {
                self.error(format!(
                    "{PATH}: {license_id}: spdx {} does not match id",
                    spdx.repr()
                ));
            }
            let status = record.get("status")?;
            if !member(status, LICENSE_STATUSES)? {
                self.error(format!(
                    "{PATH}: {license_id}: invalid status {}",
                    status.repr()
                ));
            }
            let text = record.get("text")?;
            if !text.is_none() && !join(self.root, text.as_str()?).is_file() {
                self.error(format!("{PATH}: {license_id}: missing license text {text}"));
            }
        }
        Ok(licenses)
    }

    fn provenance(&mut self, licenses: &Records) -> Result<Records> {
        const PATH: &str = "catalog/provenance.toml";
        let mut records = Records::new();
        let Some(document) = self.catalog(PATH)? else {
            return Ok(records);
        };
        for record in document.items_of("provenance")? {
            let id = record.get("id")?.clone();
            if !id.truthy() {
                self.error(format!("{PATH}: record without id"));
                continue;
            }
            self.enter(format!("{PATH}: {id}"));
            let key = id.key()?;
            if records.contains_key(&key) {
                self.error(format!("{PATH}: duplicate id {id}"));
            }
            records.insert(key, record.clone());
            let status = record.get("status")?;
            if !member(status, PROVENANCE_STATUSES)? {
                self.error(format!("{PATH}: {id}: invalid status {}", status.repr()));
            }
            let maintenance = record.get("maintenance")?;
            if !maintenance.is_none()
                && !maintenance
                    .as_str()
                    .is_ok_and(|text| matches!(text, "active" | "frozen"))
            {
                self.error(format!(
                    "{PATH}: {id}: invalid maintenance {}",
                    maintenance.repr()
                ));
            }
            let license = record.get("license")?;
            if !licenses.contains_key(&license.key()?) {
                self.error(format!("{PATH}: {id}: unknown license {}", license.repr()));
            }
            for source in record.items_of("source_files")? {
                if !join(self.root, source.as_str()?).is_file() {
                    self.error(format!("{PATH}: {id}: missing source file {source}"));
                }
            }
        }
        Ok(records)
    }

    fn sources(&mut self, provenance: &Records) -> Result<()> {
        const PATH: &str = "catalog/sources.toml";
        let Some(document) = self.catalog(PATH)? else {
            return Ok(());
        };
        let toolchain = or(&document, "toolchain", empty_table())?;
        for field in ["fission_repository", "rust_version"] {
            if !toolchain.get(field)?.truthy() {
                self.error(format!("{PATH}: missing toolchain.{field}"));
            }
        }
        let commit = or(
            &toolchain,
            "function_consumer_fission_commit",
            Value::str(""),
        )?;
        if !is_hex_value(&commit, 40)? {
            self.error(format!(
                "{PATH}: toolchain.function_consumer_fission_commit is not 40-hex"
            ));
        }
        let image = or(&toolchain, "function_toolchain_image", Value::str(""))?;
        let image = image.as_str()?;
        let digest = image.rsplit("@sha256:").next().unwrap_or(image);
        if !pattern::is_hex(digest, 64) || !image.contains("@sha256:") {
            self.error(format!(
                "{PATH}: toolchain.function_toolchain_image is not digest-pinned"
            ));
        }
        if toolchain.get("function_toolchain_platform")?.as_str().ok() != Some("linux/amd64") {
            self.error(format!(
                "{PATH}: toolchain.function_toolchain_platform must be linux/amd64"
            ));
        }

        let mut sources = BTreeSet::new();
        for source in document.items_of("source")? {
            let id = source.get("id")?.clone();
            if !id.truthy() {
                self.error(format!("{PATH}: source without id"));
                continue;
            }
            self.enter(format!("{PATH}: {id}"));
            let key = id.key()?;
            if sources.contains(&key) {
                self.error(format!("{PATH}: duplicate source id {id}"));
            }
            sources.insert(key.clone());
            if !provenance.contains_key(&key) {
                self.error(format!("{PATH}: {id}: no matching provenance record"));
            }
            for field in ["repository", "revision"] {
                if !source.get(field)?.truthy() {
                    self.error(format!("{PATH}: {id}: missing {field}"));
                }
            }
            if !is_hex_value(&or(&source, "commit", Value::str(""))?, 40)? {
                self.error(format!("{PATH}: {id}: commit is not 40-hex"));
            }
            let kind = source.get("kind")?;
            if kind.as_str().ok() != Some("source-archive") {
                self.error(format!("{PATH}: {id}: unsupported kind {}", kind.repr()));
                continue;
            }
            for field in ["archive_url", "archive_root"] {
                if !source.get(field)?.truthy() {
                    self.error(format!("{PATH}: {id}: missing {field}"));
                }
            }
            if !is_hex_value(&or(&source, "archive_sha256", Value::str(""))?, 64)? {
                self.error(format!("{PATH}: {id}: archive_sha256 is not 64-hex"));
            }
            let valid = match source.get("archive_bytes")? {
                Value::Int(bytes) => *bytes > 0,
                Value::Bool(flag) => *flag,
                _ => false,
            };
            if !valid {
                self.error(format!("{PATH}: {id}: invalid archive_bytes"));
            }
        }

        for (key, record) in provenance {
            if !sources.contains(key) {
                self.error(format!(
                    "{PATH}: missing source for provenance {}",
                    record.at("id")?
                ));
            }
        }
        Ok(())
    }

    /// Checks the catalog against the outputs it is rebuilt from.
    fn check_catalog(
        &mut self,
        document: &Value,
        path: &str,
        expected: Result<Value>,
        outdated: &str,
        cannot: &str,
    ) -> Result<()> {
        self.enter(path);
        match expected {
            Ok(expected) if *document != expected => self.error(outdated),
            Ok(_) => {}
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("{cannot}: {error}"));
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn functions(
        &mut self,
        provenance: &Records,
        provenance_map: &Map,
        sources: &Value,
    ) -> Result<Value> {
        const PATH: &str = "catalog/functions.toml";
        let Some(document) = self.catalog(PATH)? else {
            return Ok(empty_list());
        };
        let builds = builds_by_id(sources, "function_build")?;
        let function_schema = json_schema(self.root, "function.schema.json")?;
        let stats_schema = json_schema(self.root, "function-stats.schema.json")?;
        let datasets = or(&document, "dataset", empty_list())?;
        let mut seen = BTreeSet::new();

        for dataset in datasets.items()? {
            let id = or(&dataset, "id", Value::str("<missing id>"))?;
            self.enter(format!("{PATH}: {id}"));
            let key = id.key()?;
            if seen.contains(&key) {
                self.error(format!("{PATH}: duplicate dataset id {id}"));
            }
            seen.insert(key.clone());
            let Some(spec) = builds.get(&key) else {
                self.error(format!(
                    "{PATH}: {id}: no matching [[function_build]] in catalog/sources.toml"
                ));
                continue;
            };
            self.function_dataset(
                &id,
                &dataset,
                spec,
                provenance,
                &function_schema,
                &stats_schema,
            )?;
        }

        for id in unmatched(&builds, &seen)? {
            self.error(format!(
                "{PATH}: missing dataset for [[function_build]] {id}"
            ));
        }

        let expected = catalog::build(self.root, sources, provenance_map, Table::Functions);
        self.check_catalog(
            &document,
            PATH,
            expected,
            "catalog/functions.toml is out of date with FunctionDB outputs; \
             run `cargo xtask generate-catalog`",
            "cannot rebuild catalog/functions.toml",
        )?;
        Ok(datasets)
    }

    #[allow(clippy::too_many_arguments)]
    fn function_dataset(
        &mut self,
        id: &Value,
        dataset: &Value,
        spec: &Value,
        provenance: &Records,
        record_schema: &Value,
        stats_schema: &Value,
    ) -> Result<()> {
        const PATH: &str = "catalog/functions.toml";
        let provenance_id = spec.at("source")?;
        let provenance = record_of(provenance, provenance_id)?;
        let found = dataset.get("provenance")?;
        if found != provenance_id {
            self.error(format!(
                "{PATH}: {id}: provenance {} != {}",
                found.repr(),
                provenance_id.repr()
            ));
        }
        let license = provenance.get("license")?;
        let found = dataset.get("license")?;
        if found != license {
            self.error(format!(
                "{PATH}: {id}: license {} does not match provenance {}",
                found.repr(),
                license.repr()
            ));
        }
        for field in [
            "library",
            "library_version",
            "platform",
            "compiler",
            "compiler_version",
            "optimization",
            "flags",
            "toolchain_image",
        ] {
            if dataset.get(field)? != spec.get(field)? {
                let source = if field == "platform" {
                    "catalog/matrix.toml"
                } else {
                    "catalog/sources.toml"
                };
                self.error(format!("{PATH}: {id}: {field} does not match {source}"));
            }
        }
        if dataset.get("kind")?.as_str().ok() != Some("fission.function") {
            self.error(format!("{PATH}: {id}: unsupported kind"));
        }

        let jsonl_rel = spec.at("jsonl")?;
        let fpk_rel = spec.at("fpk")?;
        if dataset.get("jsonl_path")? != jsonl_rel {
            self.error(format!(
                "{PATH}: {id}: jsonl_path does not match sources.toml"
            ));
        }
        if dataset.get("fpk_path")? != fpk_rel {
            self.error(format!(
                "{PATH}: {id}: fpk_path does not match sources.toml"
            ));
        }
        let jsonl_path = join(self.root, jsonl_rel.as_str()?);
        let fpk_path = join(self.root, fpk_rel.as_str()?);
        if !jsonl_path.is_file() {
            self.error(format!("{id}: missing FunctionDB JSONL {jsonl_rel}"));
            return Ok(());
        }
        if !fpk_path.is_file() {
            self.error(format!("{id}: missing FunctionDB FPK {fpk_rel}"));
            return Ok(());
        }

        let jsonl = read_bytes(&jsonl_path)?;
        if !jsonl.is_empty() && !jsonl.ends_with(b"\n") {
            self.error(format!("{id}: functions.jsonl must end with a newline"));
        }
        let lines = split_lines(decode(&jsonl)?);
        let expected = dataset.get("jsonl_records")?;
        if count(lines.len()) != *expected {
            self.error(format!(
                "{PATH}: {id}: jsonl_records is {}, file has {}",
                expected.repr(),
                lines.len()
            ));
        }
        if count(jsonl.len()) != *dataset.get("jsonl_bytes")? {
            self.error(format!("{PATH}: {id}: jsonl_bytes mismatch"));
        }
        if Value::Str(sha256_hex(&jsonl)) != *dataset.get("jsonl_sha256")? {
            self.error(format!("{PATH}: {id}: jsonl_sha256 mismatch"));
        }

        let mut records = Vec::new();
        let mut seen_functions = BTreeSet::new();
        let mut seen_function_ids = BTreeSet::new();
        let mut previous: Option<[Value; 3]> = None;
        for (lineno, line) in (1..).zip(&lines) {
            self.enter(format!("{id}:{lineno}"));
            let record = match json::parse(line) {
                Ok(record) => record,
                Err(error) if error.kind == Kind::Json => {
                    self.error(format!("{id}:{lineno}: invalid JSON: {error}"));
                    continue;
                }
                Err(error) => return Err(error),
            };
            for error in schema::validate(&record, record_schema, &format!("line {lineno}"))? {
                self.error(format!("{id}: {error}"));
            }
            if !matches!(record, Value::Dict(_)) {
                continue;
            }
            records.push(record.clone());
            let at = format!("{id}:{lineno}");
            if canonical(&record)? != *line {
                self.error(format!(
                    "{at}: record is not canonical compact sorted-key JSON"
                ));
            }
            let found = record.get("dataset")?;
            if found != id {
                self.error(format!(
                    "{at}: record dataset {} does not match",
                    found.repr()
                ));
            }
            let expected = Value::Str(format!(
                "function:{}:{}:{}:{}:{}",
                spec.at("library")?,
                spec.at("library_version")?,
                spec.at("platform")?,
                record.get("object")?,
                record.get("symbol")?
            ));
            let function_id = record.get("function_id")?;
            if *function_id != expected {
                self.error(format!(
                    "{at}: function_id {} does not match {}",
                    function_id.repr(),
                    expected.repr()
                ));
            }
            if !seen_function_ids.insert(function_id.key()?) {
                self.error(format!(
                    "{at}: duplicate function_id {}",
                    function_id.repr()
                ));
            }
            let library = Value::table([
                ("name", spec.at("library")?.clone()),
                ("version", spec.at("library_version")?.clone()),
                ("license", license.clone()),
            ]);
            if *record.get("library")? != library {
                self.error(format!("{at}: library metadata does not match catalog"));
            }
            let build = build_metadata(spec)?;
            if *record.get("build")? != build {
                self.error(format!("{at}: build metadata does not match catalog"));
            }
            if record.get("target")? != spec.at("target")? {
                self.error(format!("{at}: target does not match catalog/matrix.toml"));
            }
            let (object, symbol) = (record.get("object")?, record.get("symbol")?);
            if !seen_functions.insert((object.key()?, symbol.key()?)) {
                self.error(format!(
                    "{at}: duplicate function {}",
                    repr_tuple(&[object, symbol])
                ));
            }
            let sort_key = [
                or(&record, "symbol", Value::str(""))?,
                or(&record, "object", Value::str(""))?,
                or(&record, "address", zero())?,
            ];
            if let Some(previous) = &previous {
                if tuple_le(&sort_key, previous)? {
                    self.error(format!(
                        "{at}: JSONL records are not strictly sorted by (symbol, object, address)"
                    ));
                }
            }
            previous = Some(sort_key);
            let source = record.get("source")?;
            if has_prefix_slash(source)? {
                self.error(format!(
                    "{at}: source file must be relative, got {}",
                    source.get("file")?.repr()
                ));
            }
            if let Value::List(relocations) = record.get("relocations")? {
                self.relocations(&at, &record, relocations)?;
            }
        }

        self.enter(format!("{PATH}: {id}"));
        if !records.is_empty() {
            let mut global = false;
            for record in &records {
                global = global || record.get("binding")?.as_str().ok() == Some("global");
            }
            if !global {
                self.error(format!("{id}: no global functions found"));
            }
        }

        let stats_path = jsonl_path.with_file_name("functions.stats.json");
        let stats_rel = relative_to(&stats_path, self.root)?;
        if *dataset.get("stats_path")? != Value::str(&stats_rel) {
            self.error(format!(
                "{PATH}: {id}: stats_path does not match {stats_rel}"
            ));
        }
        if !stats_path.is_file() {
            self.error(format!("{id}: missing FunctionDB stats {stats_rel}"));
        } else {
            let data = read_bytes(&stats_path)?;
            if count(data.len()) != *dataset.get("stats_bytes")? {
                self.error(format!("{PATH}: {id}: stats_bytes mismatch"));
            }
            if Value::Str(sha256_hex(&data)) != *dataset.get("stats_sha256")? {
                self.error(format!("{PATH}: {id}: stats_sha256 mismatch"));
            }
            match json::parse_bytes(&data) {
                Ok(stats) => self.function_stats(id, &stats, stats_schema, &records)?,
                Err(error) if error.kind == Kind::Json => {
                    self.error(format!("{id}: invalid functions.stats.json: {error}"));
                }
                Err(error) => return Err(error),
            }
        }

        let info = match fpk::inspect(&fpk_path) {
            Ok(info) => info,
            Err(error) if error.kind == Kind::Fpk => {
                self.error(format!("{id}: invalid FunctionDB FPK: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        for (field, found, expected) in fpk_mismatches(dataset, &info)? {
            self.error(format!(
                "{PATH}: {id}: {field} is {found}, expected {expected}"
            ));
        }
        let decoded = match fpk::read_zlib_row_records(&read_bytes(&fpk_path)?) {
            Ok(decoded) => decoded,
            Err(error) if matches!(error.kind, Kind::Fpk | Kind::Unicode) => {
                self.error(format!("{id}: cannot decode FunctionDB FPK: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let expected = expected_rows(&records, "symbol")?;
        if decoded != expected {
            self.error(format!(
                "{id}: FPK records do not match functions.jsonl ({} decoded vs {} expected)",
                decoded.len(),
                expected.len()
            ));
        }
        if decoded.len() != lines.len() {
            self.error(format!("{id}: FPK record count does not match JSONL"));
        }
        Ok(())
    }

    fn relocations(&mut self, at: &str, record: &Value, relocations: &[Value]) -> Result<()> {
        if count(relocations.len()) != *record.get("relocation_count")? {
            self.error(format!(
                "{at}: relocation_count does not match relocations length"
            ));
        }
        let tables = || {
            relocations
                .iter()
                .filter(|item| matches!(item, Value::Dict(_)))
        };
        let offsets = tables()
            .map(|item| item.get("offset").cloned())
            .collect::<Result<Vec<_>>>()?;
        let ordered = Value::List(sorted(offsets.clone())?);
        let unordered = Value::List(offsets.clone()) != ordered;
        if unordered || distinct(offsets.clone())?.len() != offsets.len() {
            self.error(format!(
                "{at}: relocations must have strictly increasing offsets"
            ));
        }
        let size = or(record, "size", zero())?;
        for item in tables() {
            let offset = or(item, "offset", zero())?;
            let width = or(item, "width", zero())?;
            if offset.lt(&zero())? || offset.add(&width)?.gt(&size)? {
                self.error(format!(
                    "{at}: relocation at {offset}+{width} exceeds function size {size}"
                ));
            }
        }
        Ok(())
    }

    fn function_stats(
        &mut self,
        id: &Value,
        stats: &Value,
        schema: &Value,
        records: &[Value],
    ) -> Result<()> {
        for error in schema::validate(stats, schema, "stats")? {
            self.error(format!("{id}: {error}"));
        }
        if !matches!(stats, Value::Dict(_)) {
            return Ok(());
        }
        let number = |key: &str| or(stats, key, zero());
        let found = stats.get("dataset")?;
        if found != id {
            self.error(format!(
                "{id}: stats dataset {} does not match",
                found.repr()
            ));
        }
        let emitted = stats.get("functions_emitted")?;
        if *emitted != count(records.len()) {
            self.error(format!(
                "{id}: stats functions_emitted {} != JSONL records {}",
                emitted.repr(),
                records.len()
            ));
        }
        let symbols =
            number("named_function_symbols")?.add(&number("unnamed_function_symbols")?)?;
        if *stats.get("function_symbols_total")? != symbols {
            self.error(format!(
                "{id}: stats function symbol breakdown is inconsistent"
            ));
        }
        let named = number("functions_emitted")?
            .add(&number("skipped_non_text")?)?
            .add(&number("skipped_zero_size")?)?;
        if *stats.get("named_function_symbols")? != named {
            self.error(format!(
                "{id}: stats named symbol breakdown is inconsistent"
            ));
        }
        for binding in ["global", "local", "weak"] {
            let mut actual = 0;
            for record in records {
                actual += usize::from(record.get("binding")?.as_str().ok() == Some(binding));
            }
            let field = format!("functions_{binding}");
            let found = stats.get(&field)?;
            if *found != count(actual) {
                self.error(format!(
                    "{id}: stats {field} is {}, JSONL has {actual}",
                    found.repr()
                ));
            }
        }
        if *stats.get("relocations_in_functions")? != sum_of(records, "relocation_count")? {
            self.error(format!(
                "{id}: stats relocations_in_functions does not match JSONL"
            ));
        }
        if number("covered_bytes")?.gt(&number("text_bytes")?)? {
            self.error(format!("{id}: stats covered_bytes exceeds text_bytes"));
        }
        let omissions = or(stats, "omissions", empty_list())?.length()?;
        let omitted = number("unnamed_function_symbols")?
            .add(&number("skipped_non_text")?)?
            .add(&number("skipped_zero_size")?)?;
        if count(omissions) != omitted {
            self.error(format!("{id}: stats omission list does not match counts"));
        }
        let by_object = or(stats, "by_object", empty_list())?;
        if count(by_object.length()?) != *stats.get("objects_total")? {
            self.error(format!(
                "{id}: stats objects_total does not match by_object"
            ));
        }
        let by_object = by_object.items()?;
        let mut with_functions = 0;
        for item in &by_object {
            if matches!(item, Value::Dict(_)) {
                with_functions += usize::from(or(item, "functions_emitted", zero())?.gt(&zero())?);
            }
        }
        if *stats.get("objects_with_functions")? != count(with_functions) {
            self.error(format!(
                "{id}: stats objects_with_functions is inconsistent"
            ));
        }
        for field in [
            "text_bytes",
            "covered_bytes",
            "function_symbols_total",
            "functions_emitted",
            "skipped_non_text",
            "skipped_zero_size",
            "relocations_total",
            "relocations_in_functions",
        ] {
            if *stats.get(field)? != sum_of(&by_object, field)? {
                self.error(format!("{id}: stats {field} does not equal by_object sum"));
            }
        }
        Ok(())
    }

    fn types(
        &mut self,
        provenance: &Records,
        provenance_map: &Map,
        sources: &Value,
    ) -> Result<Value> {
        const PATH: &str = "catalog/types.toml";
        let Some(document) = self.catalog(PATH)? else {
            return Ok(empty_list());
        };
        let builds = builds_by_id(sources, "type_build")?;
        let type_schema = json_schema(self.root, "type.schema.json")?;
        let stats_schema = json_schema(self.root, "type-stats.schema.json")?;
        let datasets = or(&document, "dataset", empty_list())?;
        let mut seen = BTreeSet::new();

        for dataset in datasets.items()? {
            let id = or(&dataset, "id", Value::str("<missing id>"))?;
            self.enter(format!("{PATH}: {id}"));
            let key = id.key()?;
            if seen.contains(&key) {
                self.error(format!("{PATH}: duplicate dataset id {id}"));
            }
            seen.insert(key.clone());
            let Some(spec) = builds.get(&key) else {
                self.error(format!("{PATH}: {id}: no matching [[type_build]]"));
                continue;
            };
            self.type_dataset(&id, &dataset, spec, provenance, &type_schema, &stats_schema)?;
        }

        for id in unmatched(&builds, &seen)? {
            self.error(format!("{PATH}: missing dataset for [[type_build]] {id}"));
        }
        let expected = catalog::build(self.root, sources, provenance_map, Table::Types);
        self.check_catalog(
            &document,
            PATH,
            expected,
            "catalog/types.toml is out of date with TypeDB outputs; \
             run `cargo xtask generate-catalog`",
            "cannot rebuild catalog/types.toml",
        )?;
        Ok(datasets)
    }

    /// The function ids of the FunctionDB dataset that a TypeDB build refers to.
    fn referenced_functions(&mut self, id: &Value, spec: &Value) -> Result<BTreeSet<Key>> {
        let dataset = spec.at("function_dataset")?.as_str()?;
        let dataset = dataset.strip_prefix("functions/").unwrap_or(dataset);
        let relative = format!("databases/functions/{dataset}/functions.jsonl");
        let path = join(self.root, &relative);
        let mut ids = BTreeSet::new();
        if !path.is_file() {
            self.error(format!(
                "catalog/types.toml: {id}: missing FunctionDB dataset {relative}"
            ));
            return Ok(ids);
        }
        for line in split_lines(&read_text(&path)?) {
            let function_id =
                json::parse(line).and_then(|record| record.at("function_id").cloned());
            match function_id {
                Ok(function_id) => {
                    ids.insert(function_id.key()?);
                }
                Err(error) if error.is_value() || error.kind == Kind::Key => {
                    self.error(format!(
                        "catalog/types.toml: {id}: malformed FunctionDB reference {relative}"
                    ));
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(ids)
    }

    #[allow(clippy::too_many_arguments)]
    fn type_dataset(
        &mut self,
        id: &Value,
        dataset: &Value,
        spec: &Value,
        provenance: &Records,
        record_schema: &Value,
        stats_schema: &Value,
    ) -> Result<()> {
        const PATH: &str = "catalog/types.toml";
        let provenance_id = spec.at("source")?;
        let provenance = record_of(provenance, provenance_id)?;
        if dataset.get("provenance")? != provenance_id {
            self.error(format!("{PATH}: {id}: provenance mismatch"));
        }
        let license = provenance.get("license")?;
        if dataset.get("license")? != license {
            self.error(format!("{PATH}: {id}: license mismatch"));
        }
        for field in [
            "library",
            "library_version",
            "platform",
            "compiler",
            "compiler_version",
            "optimization",
            "flags",
            "toolchain_image",
            "function_dataset",
        ] {
            if dataset.get(field)? != spec.get(field)? {
                let source = if field == "platform" {
                    "catalog/matrix.toml"
                } else {
                    "sources.toml"
                };
                self.error(format!("{PATH}: {id}: {field} does not match {source}"));
            }
        }
        let jsonl_rel = spec.at("jsonl")?;
        let fpk_rel = spec.at("fpk")?;
        if dataset.get("jsonl_path")? != jsonl_rel || dataset.get("fpk_path")? != fpk_rel {
            self.error(format!("{PATH}: {id}: output paths mismatch"));
        }
        let jsonl_path = join(self.root, jsonl_rel.as_str()?);
        let fpk_path = join(self.root, fpk_rel.as_str()?);
        if !jsonl_path.is_file() {
            self.error(format!("{id}: missing TypeDB JSONL {jsonl_rel}"));
            return Ok(());
        }
        if !fpk_path.is_file() {
            self.error(format!("{id}: missing TypeDB FPK {fpk_rel}"));
            return Ok(());
        }

        let function_ids = self.referenced_functions(id, spec)?;

        let jsonl = read_bytes(&jsonl_path)?;
        if !jsonl.is_empty() && !jsonl.ends_with(b"\n") {
            self.error(format!("{id}: types.jsonl must end with a newline"));
        }
        let lines = split_lines(decode(&jsonl)?);
        if count(lines.len()) != *dataset.get("jsonl_records")? {
            self.error(format!("{PATH}: {id}: jsonl_records mismatch"));
        }
        if count(jsonl.len()) != *dataset.get("jsonl_bytes")? {
            self.error(format!("{PATH}: {id}: jsonl_bytes mismatch"));
        }
        if Value::Str(sha256_hex(&jsonl)) != *dataset.get("jsonl_sha256")? {
            self.error(format!("{PATH}: {id}: jsonl_sha256 mismatch"));
        }

        let mut records = Vec::new();
        let mut seen_type_ids = BTreeSet::new();
        let mut previous = Value::None;
        for (lineno, line) in (1..).zip(&lines) {
            let at = format!("{id}:{lineno}");
            self.enter(at.clone());
            let record = match json::parse(line) {
                Ok(record) => record,
                Err(error) if error.kind == Kind::Json => {
                    self.error(format!("{at}: invalid JSON: {error}"));
                    continue;
                }
                Err(error) => return Err(error),
            };
            for error in schema::validate(&record, record_schema, &format!("line {lineno}"))? {
                self.error(format!("{id}: {error}"));
            }
            if !matches!(record, Value::Dict(_)) {
                continue;
            }
            records.push(record.clone());
            if canonical(&record)? != *line {
                self.error(format!("{at}: record is not canonical compact JSON"));
            }
            let type_id = or(&record, "type_id", Value::str(""))?;
            if !seen_type_ids.insert(type_id.key()?) {
                self.error(format!("{at}: duplicate type_id {type_id}"));
            }
            if !previous.is_none() && (type_id == previous || type_id.lt(&previous)?) {
                self.error(format!("{at}: JSONL is not strictly sorted by type_id"));
            }
            previous = type_id.clone();
            let expected = Value::Str(format!(
                "type:{}:{}:{}:{}:{}",
                spec.at("library")?,
                spec.at("library_version")?,
                spec.at("platform")?,
                record.get("kind")?,
                record.get("qualified_name")?
            ));
            if type_id != expected {
                self.error(format!(
                    "{at}: type_id {} != {}",
                    type_id.repr(),
                    expected.repr()
                ));
            }
            if record.get("dataset")? != id {
                self.error(format!("{at}: dataset field mismatch"));
            }
            let library = Value::table([
                ("name", spec.at("library")?.clone()),
                ("version", spec.at("library_version")?.clone()),
                ("license", license.clone()),
            ]);
            if *record.get("library")? != library {
                self.error(format!("{at}: library metadata mismatch"));
            }
            if *record.get("build")? != build_metadata(spec)? {
                self.error(format!("{at}: build metadata mismatch"));
            }
            if record.get("target")? != spec.at("target")? {
                self.error(format!("{at}: target does not match catalog/matrix.toml"));
            }
            if has_prefix_slash(&or(&record, "source", empty_table())?)? {
                self.error(format!("{at}: source file must be relative"));
            }
            if !is_sorted_unique(&or(&record, "objects", empty_list())?)? {
                self.error(format!("{at}: objects must be sorted unique"));
            }
            let associated = or(&record, "associated_function_ids", empty_list())?;
            if !is_sorted_unique(&associated)? {
                self.error(format!(
                    "{at}: associated_function_ids must be sorted unique"
                ));
            }
            let missing = sorted(
                distinct(associated.items()?)?
                    .into_iter()
                    .filter(|(key, _)| !function_ids.contains(key))
                    .map(|(_, value)| value)
                    .collect(),
            )?;
            if !missing.is_empty() {
                self.error(format!(
                    "{at}: unknown FunctionDB ids {}",
                    repr_list(&missing[..missing.len().min(3)])
                ));
            }
            if record.get("kind")?.as_str().ok() == Some("prototype") {
                if !associated.truthy() {
                    self.error(format!("{at}: prototype has no associated_function_ids"));
                }
                if !record.get("return_type")?.truthy() {
                    self.error(format!("{at}: prototype has no return_type"));
                }
            }
            let size = or(&or(&record, "layout", empty_table())?, "size", zero())?;
            for field in record.items_of("fields")? {
                if !matches!(field, Value::Dict(_)) {
                    continue;
                }
                let offset = or(&field, "offset", zero())?;
                let field_size = or(&field, "size", zero())?;
                if offset.add(&field_size)?.gt(&size)? {
                    self.error(format!(
                        "{at}: field {} exceeds layout size",
                        field.get("name")?.repr()
                    ));
                }
            }
            let (structural, layout) = compute_hashes(&record)?;
            if *record.get("structural_sha256")? != Value::Str(structural) {
                self.error(format!("{at}: structural_sha256 mismatch"));
            }
            if *record.get("layout_sha256")? != Value::Str(layout) {
                self.error(format!("{at}: layout_sha256 mismatch"));
            }
        }

        self.enter(format!("{PATH}: {id}"));
        let stats_path = jsonl_path.with_file_name("types.stats.json");
        let stats_rel = relative_to(&stats_path, self.root)?;
        if *dataset.get("stats_path")? != Value::str(&stats_rel) {
            self.error(format!("{PATH}: {id}: stats_path mismatch"));
        }
        if !stats_path.is_file() {
            self.error(format!("{id}: missing TypeDB stats {stats_rel}"));
        } else {
            let data = read_bytes(&stats_path)?;
            if count(data.len()) != *dataset.get("stats_bytes")? {
                self.error(format!("{PATH}: {id}: stats_bytes mismatch"));
            }
            if Value::Str(sha256_hex(&data)) != *dataset.get("stats_sha256")? {
                self.error(format!("{PATH}: {id}: stats_sha256 mismatch"));
            }
            match json::parse_bytes(&data) {
                Ok(stats) => self.type_stats(id, &stats, stats_schema, &records)?,
                Err(error) if error.kind == Kind::Json => {
                    self.error(format!("{id}: invalid types.stats.json: {error}"));
                }
                Err(error) => return Err(error),
            }
        }

        let info = match fpk::inspect(&fpk_path) {
            Ok(info) => info,
            Err(error) if error.kind == Kind::Fpk => {
                self.error(format!("{id}: invalid TypeDB FPK: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        for (field, found, expected) in fpk_mismatches(dataset, &info)? {
            self.error(format!(
                "{PATH}: {id}: {field} is {found}, expected {expected}"
            ));
        }
        let decoded = match fpk::read_zlib_row_records(&read_bytes(&fpk_path)?) {
            Ok(decoded) => decoded,
            Err(error) if matches!(error.kind, Kind::Fpk | Kind::Unicode) => {
                self.error(format!("{id}: cannot decode TypeDB FPK: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if decoded != expected_rows(&records, "type_id")? {
            self.error(format!("{id}: FPK records do not match types.jsonl"));
        }
        Ok(())
    }

    fn type_stats(
        &mut self,
        id: &Value,
        stats: &Value,
        schema: &Value,
        records: &[Value],
    ) -> Result<()> {
        for error in schema::validate(stats, schema, "stats")? {
            self.error(format!("{id}: {error}"));
        }
        if !matches!(stats, Value::Dict(_)) {
            return Ok(());
        }
        if stats.get("dataset")? != id {
            self.error(format!("{id}: stats dataset mismatch"));
        }
        if *stats.get("types_emitted")? != count(records.len()) {
            self.error(format!("{id}: stats types_emitted mismatch"));
        }
        let mut kinds = Vec::new();
        for record in records {
            kinds.push(record.get("kind")?.clone());
        }
        let mut by_kind = Map::new();
        let mut only_strings = true;
        for kind in sorted(distinct(kinds.clone())?.into_values().collect())? {
            let Value::Str(name) = &kind else {
                only_strings = false;
                continue;
            };
            let n = kinds.iter().filter(|other| **other == kind).count();
            by_kind.insert(name.clone(), count(n));
        }
        // A table read from JSON only has string keys.
        if !only_strings || *stats.get("by_kind")? != Value::Dict(by_kind) {
            self.error(format!("{id}: stats by_kind mismatch"));
        }
        let by_object = or(stats, "by_object", empty_list())?;
        if count(by_object.length()?) != *stats.get("objects_total")? {
            self.error(format!("{id}: stats objects_total mismatch"));
        }
        let by_object = by_object.items()?;
        for field in [
            "skipped_anonymous",
            "skipped_external_file",
            "skipped_missing_source",
            "skipped_forward_declaration",
            "skipped_non_library_subprogram",
            "unresolved_type_refs",
        ] {
            if *stats.get(field)? != sum_of(&by_object, field)? {
                self.error(format!("{id}: stats {field} sum mismatch"));
            }
        }
        Ok(())
    }

    fn semantic_sources(
        &mut self,
        spec: &Value,
        source: &Value,
        records: &[Value],
        inputs: &Path,
    ) -> Result<()> {
        let prefix = spec.at("id")?.to_string();
        let files = match load_pinned_sources(inputs, source) {
            Ok(files) => files,
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("{prefix}: cannot read pinned sources: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        for record in records {
            for fact in record.at("facts")?.items()? {
                for item in fact.at("evidence")?.items()? {
                    let cited = format!(
                        "{}:{}-{}",
                        item.at("file")?,
                        item.at("line_start")?,
                        item.at("line_end")?
                    );
                    let data = files.get(item.at("file")?.as_str()?);
                    let reason = if item.at("source")? != spec.at("source")? {
                        Some(format!(
                            "cites unknown source {}",
                            item.at("source")?.repr()
                        ))
                    } else if let Some(data) = data {
                        let (Value::Int(start), Value::Int(end)) =
                            (item.at("line_start")?, item.at("line_end")?)
                        else {
                            return Err(Error::type_error("line numbers must be integers"));
                        };
                        match line_range_sha256(data, *start, *end) {
                            Ok(digest) => (Value::Str(digest) != *item.at("sha256")?)
                                .then(|| "hash differs".to_owned()),
                            Err(error) => Some(error.message),
                        }
                    } else {
                        Some("file not in archive".to_owned())
                    };
                    if let Some(reason) = reason {
                        self.error(format!(
                            "{prefix}: {}: evidence {cited} does not match pinned source ({reason})",
                            fact.at("fact_id")?
                        ));
                    }
                }
            }
        }
        let header = match spec.at("library")?.as_str() {
            Ok("zlib") => files.get("zlib.h"),
            _ => None,
        };
        let Some(header) = header else {
            return Ok(());
        };
        let declared = extract_public_api(header);
        let mut annotated = BTreeSet::new();
        for record in records {
            annotated.insert(record.at("symbol")?.to_string());
        }
        if declared != annotated {
            let difference = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
                let names: Vec<String> = a.difference(b).map(|name| repr_str(name)).collect();
                format!("[{}]", names.join(", "))
            };
            self.error(format!(
                "{prefix}: public API differs from pinned zlib.h: missing annotations {}, not declared {}",
                difference(&declared, &annotated),
                difference(&annotated, &declared)
            ));
        }
        let text = String::from_utf8_lossy(header);
        for (name, value) in ZLIB_CONSTANTS {
            let definition =
                format!(r"(?m)^#define[\s\x1c-\x1f]+{name}[\s\x1c-\x1f]+\(?(-?\d+)\)?");
            let found = pattern::with(&definition, |regex| {
                regex
                    .captures(&text)
                    .and_then(|found| found[1].parse::<i128>().ok())
            })?;
            if found != Some(*value) {
                self.error(format!(
                    "{prefix}: named constant {name} does not match pinned zlib.h"
                ));
            }
        }
        Ok(())
    }

    fn semantics(&mut self, provenance_map: &Map, inputs: Option<&Path>) -> Result<Value> {
        const PATH: &str = "catalog/semantics.toml";
        self.enter(PATH);
        let sources = load_toml(&self.root.join("catalog/sources.toml"))?;
        let builds = or(&sources, "semantic_build", empty_list())?;
        let catalog_path = self.root.join(PATH);
        if !builds.truthy() {
            if catalog_path.exists() {
                self.error(
                    "catalog/semantics.toml exists but catalog/sources.toml has no semantic_build",
                );
            }
            return Ok(empty_list());
        }
        if !catalog_path.exists() {
            self.error("missing catalog/semantics.toml");
            return Ok(empty_list());
        }
        let document = load_toml(&catalog_path)?;
        let record_schema = json_schema(self.root, "semantic.schema.json")?;
        let stats_schema = json_schema(self.root, "semantic-stats.schema.json")?;
        let catalog_schema = json_schema(self.root, "semantics.schema.json")?;
        for error in schema::validate(&document, &catalog_schema, "$")? {
            self.error(format!("catalog/semantics.toml: schema: {error}"));
        }
        let sources_by_id = builds_by_id(&sources, "source")?;
        for spec in builds.items()? {
            let prefix = spec.at("id")?.to_string();
            self.enter(prefix.clone());
            let dataset = match build_dataset(self.root, &spec) {
                Ok(dataset) => dataset,
                Err(error)
                    if error.kind == Kind::Os || error.kind == Kind::Key || error.is_value() =>
                {
                    self.error(format!("{prefix}: build failed: {error}"));
                    continue;
                }
                Err(error) => return Err(error),
            };
            for error in &dataset.errors {
                self.error(format!("{prefix}: {error}"));
            }
            let records = &dataset.records;
            let out_dir = join(self.root, spec.at("out_dir")?.as_str()?);
            for (name, expected) in render_outputs(records, &dataset.stats)? {
                let path = out_dir.join(name);
                let relative = relative_to(&path, self.root)?;
                if !path.is_file() {
                    self.error(format!(
                        "{relative}: missing; run cargo xtask semantics build"
                    ));
                } else if read_bytes(&path)? != expected {
                    self.error(format!(
                        "{relative}: differs from rebuild; run cargo xtask semantics build"
                    ));
                }
            }
            let jsonl_path = out_dir.join("semantics.jsonl");
            if jsonl_path.is_file() {
                for (lineno, line) in (1..).zip(split_lines(&read_text(&jsonl_path)?)) {
                    let record = match json::parse(line) {
                        Ok(record) => record,
                        Err(error) if error.kind == Kind::Json => {
                            self.error(format!("{prefix}: semantics.jsonl line {lineno}: {error}"));
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    let path = format!("line {lineno}");
                    for error in schema::validate(&record, &record_schema, &path)? {
                        self.error(format!("{prefix}: semantics.jsonl: {error}"));
                    }
                }
            }
            for error in schema::validate(&dataset.stats, &stats_schema, "stats")? {
                self.error(format!("{prefix}: semantics.stats.json: {error}"));
            }
            let fpk_path = out_dir.join("semantics.fpk");
            if fpk_path.is_file() {
                match fpk::inspect(&fpk_path) {
                    Ok(info) if info.kind != SEMANTIC_FPK_KIND => {
                        self.error(format!(
                            "{prefix}: semantics.fpk must be FPK kind {SEMANTIC_FPK_KIND}"
                        ));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind == Kind::Fpk => {
                        self.error(format!("{prefix}: semantics.fpk: {error}"));
                    }
                    Err(error) => return Err(error),
                }
            }
            self.review_requests(&spec, records)?;
            let all_facts = facts_by_id(records)?;
            let reviews = join(self.root, spec.at("reviews")?.as_str()?);
            if reviews.is_dir() {
                for (_, path) in list(&reviews, "", ".toml") {
                    let (_, warnings) = check_review(&load_toml(&path)?, &all_facts)?;
                    for warning in warnings {
                        self.warnings.push(format!("{prefix}: {warning}"));
                    }
                }
            }
            if let Some(inputs) = inputs {
                let source = spec.at("source")?;
                match sources_by_id.get(&source.key()?) {
                    None => self.error(format!("{prefix}: unknown source {}", source.repr())),
                    Some(source) => self.semantic_sources(&spec, source, records, inputs)?,
                }
            }
        }
        let expected = catalog::build_semantic(self.root, &sources, provenance_map);
        self.check_catalog(
            &document,
            PATH,
            expected,
            "catalog/semantics.toml: differs from regenerated catalog; run cargo xtask generate-catalog",
            "catalog/semantics.toml: cannot regenerate",
        )?;
        or(&document, "dataset", empty_list())
    }

    /// Committed review requests must match what the annotations render to.
    fn review_requests(&mut self, spec: &Value, records: &[Value]) -> Result<()> {
        let prefix = format!(
            "semanticdb-{}-{}-",
            spec.at("library")?,
            spec.at("library_version")?
        );
        for (name, path) in list(&self.root.join("docs/reviews"), &prefix, ".md") {
            let text = read_text(&path)?;
            let functions = review_request_functions(&text)?;
            let round = stem(&name).get(prefix.len()..).unwrap_or_default();
            let expected = match &functions {
                Some(functions) => render_review_request(records, functions, round)?,
                None => None,
            };
            if expected.as_ref() != Some(&text) {
                self.error(format!(
                    "docs/reviews/{name}: stale review request; regenerate with cargo xtask semantics review-request"
                ));
            }
        }
        Ok(())
    }

    /// That `NOTICE` holds the text of every licence of the datasets and of
    /// `bound`, the licences of the knowledge base libraries.
    fn release_license_texts(
        &mut self,
        provenance: &Records,
        licenses: &Records,
        datasets: &[Value],
        bound: &BTreeSet<String>,
    ) -> Result<()> {
        self.enter("release policy");
        let notice_path = self.root.join("NOTICE");
        if !notice_path.is_file() {
            self.error("release policy: missing NOTICE (license-bearing archive member)");
            return Ok(());
        }
        let notice = read_text(&notice_path)?;
        let mut used: Vec<Value> = bound.iter().map(|id| Value::str(id.as_str())).collect();
        for dataset in datasets {
            let record = record_of(provenance, dataset.get("provenance")?)?;
            let license = record.get("license")?;
            if license.truthy() {
                used.push(license.clone());
            }
        }
        for license_id in sorted(distinct(used)?.into_values().collect())? {
            let record = record_of(licenses, &license_id)?;
            let text_rel = record.get("text")?;
            if !text_rel.truthy() {
                self.error(format!(
                    "release policy: license {license_id} has no text path for archive distribution"
                ));
                continue;
            }
            let path = join(self.root, text_rel.as_str()?);
            if !path.is_file() {
                continue;
            }
            let text = read_text(&path)?;
            let text = text.trim_matches(is_space);
            // Every NOTICE holds the empty text.
            if text.is_empty() {
                self.error(format!(
                    "release policy: license {license_id} has an empty text ({text_rel})"
                ));
            } else if !notice.contains(text) {
                self.error(format!(
                    "release policy: full text of license {license_id} ({text_rel}) \
                     is not included in NOTICE, which is the only license-bearing \
                     archive member accepted by Fission's installer"
                ));
            }
        }
        Ok(())
    }

    fn release(
        &mut self,
        provenance: &Records,
        licenses: &Records,
        datasets: &[Value],
    ) -> Result<()> {
        self.enter("release policy");
        let mut blocked = Vec::new();
        for dataset in datasets {
            let id = or(dataset, "id", Value::str("<unknown>"))?;
            let provenance = record_of(provenance, dataset.get("provenance")?)?;
            let license = record_of(licenses, provenance.get("license")?)?;
            if provenance.get("status")?.as_str().ok() != Some("verified")
                || license.get("status")?.as_str().ok() != Some("verified")
                || license.get("spdx")?.as_str().ok() == Some("NOASSERTION")
            {
                blocked.push(id);
            }
        }
        if !blocked.is_empty() {
            let n = blocked.len();
            let blocked = sorted(blocked)?;
            let sample: Result<Vec<&str>> = blocked.iter().take(3).map(Value::as_str).collect();
            self.error(format!(
                "release policy: {n} dataset(s) are not cleared for redistribution \
                 (verified provenance and license required); e.g. {}",
                sample?.join(", ")
            ));
        }
        let knowledge = self.release_of_the_knowledge_base(provenance, licenses)?;
        self.release_license_texts(provenance, licenses, datasets, &knowledge)
    }

    /// The release policy of the FKB datasets; returns the ids of the licences
    /// that their libraries bind.
    fn release_of_the_knowledge_base(
        &mut self,
        provenance: &Records,
        licenses: &Records,
    ) -> Result<BTreeSet<String>> {
        let values = |records: &Records| records.values().cloned().collect::<Vec<_>>();
        let findings = release::check(self.root, &values(licenses), &values(provenance))?;
        for error in &findings.errors {
            self.error(format!("release policy: {error}"));
        }
        for warning in &findings.warnings {
            self.warnings.push(format!("release policy: {warning}"));
        }
        Ok(findings.licenses)
    }

    /// The toolchain pins, and that every dataset uses them and no held-out
    /// version.
    fn toolchains(&mut self) -> Result<()> {
        if self.catalog(toolchains::PINS)?.is_none() {
            return Ok(());
        }
        let pins = Pins::load(self.root)?;
        for error in pins.check() {
            self.error(format!("{}: {error}", toolchains::PINS));
        }
        self.enter("toolchains of the datasets");
        for used in toolchains::dataset_uses(self.root)? {
            if let Some(error) = pins.check_use(&used) {
                self.error(error);
            }
        }
        Ok(())
    }

    /// That the FKB datasets and generations keep their rules and are what the
    /// builders write.
    fn knowledge_base(&mut self) -> Result<()> {
        self.enter(committed::DATASETS_ROOT);
        let errors = committed::check(self.root, &mut self.shards)?;
        for error in errors {
            self.error(error);
        }
        Ok(())
    }

    /// That every FKB dataset in `datasets/fkb` passes the shard checks,
    /// including the reference-edge policies.
    fn fkb_datasets(&mut self) -> Result<()> {
        let base = self.root.join("datasets/fkb");
        if !base.is_dir() {
            return Ok(());
        }
        let mut directories = vec![PathBuf::from("datasets/fkb")];
        let mut shards = Vec::new();
        while let Some(relative) = directories.pop() {
            let host = self.root.join(&relative);
            let entries = match std::fs::read_dir(&host) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(Error::os(&error, &host)),
            };
            for entry in entries {
                let entry = entry.map_err(|error| Error::os(&error, &host))?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let next = relative.join(entry.file_name());
                let manifest = path.join("dataset.json");
                if manifest.is_file() {
                    let is_fkb = std::fs::read_to_string(&manifest)
                        .ok()
                        .and_then(|text| crate::json::parse(&text).ok())
                        .is_some_and(|value| {
                            matches!(
                                value.get("schema").ok(),
                                Some(Value::Str(schema)) if schema.starts_with("fission-kb/")
                            ) && matches!(value.get("domains").ok(), Some(Value::Dict(_)))
                        });
                    if is_fkb {
                        shards.push(next.clone());
                    }
                }
                directories.push(next);
            }
        }
        shards.sort();
        if shards.is_empty() {
            return Ok(());
        }
        let validators = Validators::load(self.root)?;
        for directory in &shards {
            let shown = format!("{}/dataset.json", directory.display());
            self.enter(shown);
            match self.shards.load(&validators, &self.root.join(directory)) {
                Ok(_) => {}
                Err(error) if error.kind == Kind::Os || error.is_value() => {
                    self.error(format!("{}: {error}", directory.display()));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// That the files the knowledge base names are there with the digests
    /// stated for them.
    fn named_files(&mut self) -> Result<()> {
        /// The files that hold evidence and the records that name files.
        const TABLES: [&str; 4] = [
            "compilers.jsonl",
            "patterns.jsonl",
            "provenance.jsonl",
            "runtime.jsonl",
        ];
        let mut directories = vec![String::from("datasets/fkb")];
        let mut tables = Vec::new();
        while let Some(directory) = directories.pop() {
            let host = self.root.join(&directory);
            if !host.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&host).map_err(|error| Error::os(&error, &host))? {
                let entry = entry.map_err(|error| Error::os(&error, &host))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let relative = format!("{directory}/{name}");
                if entry.path().is_dir() {
                    directories.push(relative);
                } else if TABLES.contains(&name.as_str()) {
                    tables.push(relative);
                }
            }
        }
        tables.sort();
        for table in tables {
            self.enter(table.as_str());
            let text = read_text(&self.root.join(&table))?;
            for (index, line) in split_lines(&text).into_iter().enumerate() {
                if line.is_empty() {
                    continue;
                }
                let row = match crate::json::parse(line) {
                    Ok(row) => row,
                    Err(error) => {
                        self.error(format!("{table}:{}: {error}", index + 1));
                        continue;
                    }
                };
                for problem in file_errors(self.root, &row) {
                    self.error(format!("{table}:{}: {problem}", index + 1));
                }
            }
        }
        Ok(())
    }

    /// That the detection rules hold on their fixtures, and that the dataset
    /// and the embedded image are their rebuild.
    fn detection(&mut self) -> Result<()> {
        self.enter(RULES);
        if !self.root.join(RULES).exists() {
            self.error(format!("missing {RULES}"));
            return Ok(());
        }
        let shard = self.root.join(detection::DATASET_ROOT);
        let checked = detection::check(self.root).and_then(|differences| {
            if differences.is_empty() {
                self.shards.load(&Validators::load(self.root)?, &shard)?;
            }
            Ok(differences)
        });
        match checked {
            Ok(differences) => {
                for difference in differences {
                    self.error(difference);
                }
            }
            // A broken rule, case or fixture is reported, and the other
            // checks still run.
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("detection: {error}"));
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn release_descriptor(&mut self) -> Result<()> {
        const PATH: &str = "catalog/release.toml";
        self.enter(PATH);
        let file = self.root.join(PATH);
        if !file.exists() {
            self.error(format!("missing {PATH}"));
            return Ok(());
        }
        self.check_schema(PATH)?;
        match crate::kb::ledger::load_release_descriptor(self.root) {
            Ok(_) => {}
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("{PATH}: {error}"));
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn coverage_ledger(&mut self) -> Result<()> {
        const PATH: &str = "catalog/coverage.toml";
        self.enter(PATH);
        let file = self.root.join(PATH);
        if !file.exists() {
            self.error(format!("missing {PATH}"));
            return Ok(());
        }
        self.check_schema(PATH)?;
        let document = match load_toml(&file) {
            Ok(document) => document,
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("{PATH}: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        match crate::kb::ledger::validate_ledger_value(self.root, &document) {
            Ok(()) => {}
            Err(error) if error.kind == Kind::Os || error.is_value() => {
                self.error(format!("{PATH}: {error}"));
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        if self.root.join("datasets/fkb").is_dir() {
            match check_committed_ledger_with(self.root, &mut self.shards) {
                Ok(_) => {}
                Err(error) if error.kind == Kind::Os || error.is_value() => {
                    self.error(format!("{PATH}: {error}"));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn repository(&mut self, options: &Options) -> Result<()> {
        self.release_descriptor()?;
        self.coverage_ledger()?;
        let licenses = self.licenses()?;
        let provenance = self.provenance(&licenses)?;
        let sources = self.matrix_sources()?;
        self.sources(&provenance)?;
        self.knowledge_base()?;
        self.toolchains()?;
        self.detection()?;
        self.fkb_datasets()?;
        // That was the last check to read the shards.
        self.shards = ShardCache::default();
        self.named_files()?;
        // The catalog builders look provenance records up by name.
        let named = by_name(&provenance);
        let functions = self.functions(&provenance, &named, &sources)?;
        let types = self.types(&provenance, &named, &sources)?;
        let semantics = self.semantics(&named, options.inputs.as_deref())?;

        self.enter("datasets");
        let mut datasets = Vec::new();
        for table in [functions, types, semantics] {
            let Value::List(entries) = table else {
                return Err(Error::type_error("dataset must be a list"));
            };
            datasets.extend(entries);
        }
        if options.release {
            self.release(&provenance, &licenses, &datasets)?;
        }
        Ok(())
    }
}

/// The provenance records that have a name, by that name.
fn by_name(records: &Records) -> Map {
    records
        .iter()
        .filter_map(|(key, record)| match key {
            Key::Str(id) => Some((id.clone(), record.clone())),
            _ => None,
        })
        .collect()
}

fn build_metadata(spec: &Value) -> Result<Value> {
    Ok(Value::table([
        ("compiler", spec.at("compiler")?.clone()),
        ("compiler_version", spec.at("compiler_version")?.clone()),
        ("optimization", spec.at("optimization")?.clone()),
        ("flags", Value::List(spec.at("flags")?.items()?)),
    ]))
}

/// The counts that a successful run reports.
fn summary(root: &Path, options: &Options) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for (table, label) in [("functions", "FunctionDB"), ("types", "TypeDB")] {
        let catalog = load_toml(&root.join(format!("catalog/{table}.toml")))?;
        let datasets = catalog.at("dataset")?;
        let records = sum(datasets
            .items()?
            .iter()
            .map(|dataset| dataset.at("jsonl_records").cloned()))?;
        lines.push(format!(
            "ok: {} {label} datasets, {records} JSONL records validated",
            datasets.length()?
        ));
    }
    let path = root.join("catalog/semantics.toml");
    if path.exists() {
        let catalog = load_toml(&path)?;
        let datasets = catalog.at("dataset")?;
        let items = datasets.items()?;
        let records = sum(items
            .iter()
            .map(|dataset| dataset.at("jsonl_records").cloned()))?;
        let mut facts = zero();
        for dataset in &items {
            let stats = load_json(&join(root, dataset.at("stats_path")?.as_str()?))?;
            facts = facts.add(stats.at("facts_total")?)?;
        }
        let checked = if options.inputs.is_some() {
            " (citations checked)"
        } else {
            ""
        };
        lines.push(format!(
            "ok: {} SemanticDB dataset(s), {records} records, {facts} facts validated{checked}",
            datasets.length()?
        ));
    }
    let pins = Pins::load(root)?;
    lines.push(format!(
        "ok: {} toolchain pins, {} held-out version lines; datasets use pinned toolchains only",
        pins.toolchains.len(),
        pins.held_out.len()
    ));
    let manifest = load_json(&root.join(dataset::DATASET_ROOT).join("dataset.json"))?;
    let domains = manifest.at("domains")?;
    lines.push(format!(
        "ok: CompilerDB: {} compiler and build records of {} toolchains, \
         same as the rebuild of the observations",
        domains.at("compiler")?.at("record_count")?,
        manifest.at("toolchains")?.length()?
    ));
    let (datasets, generations) = committed::inventory(root)?;
    lines.push(format!(
        "ok: FKB: {datasets} datasets and {generations} generation under {}, \
         equal to what the builders write",
        committed::DATASETS_ROOT
    ));
    if options.release {
        lines.push(
            "ok: FKB release policy: licences, provenance, pinned sources, the NOTICE list \
             and the FreshBench guard"
                .to_owned(),
        );
        lines.push("ok: all datasets cleared for redistribution".to_owned());
    }
    Ok(lines)
}

pub(crate) fn describe(context: &str, error: &Error) -> String {
    match error.kind {
        Kind::Key => format!("{context}: missing key {error}"),
        _ => format!("{context}: {error}"),
    }
}

/// Runs `checks` and collects what they found.
fn run(root: &Path, checks: impl FnOnce(&mut Validator) -> Result<()>) -> Report {
    let mut validator = Validator {
        root,
        errors: Vec::new(),
        warnings: Vec::new(),
        context: String::new(),
        shards: ShardCache::default(),
    };
    let outcome = checks(&mut validator);
    Report {
        aborted: outcome
            .err()
            .map(|error| describe(&validator.context, &error)),
        errors: validator.errors,
        warnings: validator.warnings,
        summary: Vec::new(),
    }
}

/// Validates the repository at `root`.
pub fn validate(root: &Path, options: &Options) -> Report {
    let mut report = run(root, |validator| validator.repository(options));
    if report.is_ok() {
        match summary(root, options) {
            Ok(lines) => report.summary = lines,
            Err(error) => report.aborted = Some(describe("summary", &error)),
        }
    }
    report
}

/// Validates only the SemanticDB datasets of the repository at `root`, taking
/// its provenance records as they are.
pub fn validate_semantics(root: &Path, inputs: Option<&Path>) -> Report {
    run(root, |validator| {
        validator.enter("catalog/provenance.toml");
        let mut provenance = Records::new();
        for record in load_toml(&root.join("catalog/provenance.toml"))?.items_of("provenance")? {
            provenance.insert(record.at("id")?.key()?, record);
        }
        validator.semantics(&by_name(&provenance), inputs)?;
        Ok(())
    })
}
