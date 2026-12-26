//! What a release of the FKB datasets must satisfy beyond the rules that every
//! copy keeps (design sections 4, 7 and 11):
//!
//! - every library binds a licence of `catalog/licenses.toml` that is
//!   verified, has its text and is one that the dataset holds evidence of;
//! - every library comes from a source of verified provenance, every claim has
//!   a verified origin and every evidence record is of a pinned source;
//! - `NOTICE` lists the libraries as the datasets hold them;
//! - nothing of FreshBench, the evaluation corpus, is in the data of the
//!   repository or in the files that a release is made of.
//!
//! Dangling references need no rule here: the shard loader refuses them in
//! every run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::bytes::{Regex, RegexBuilder};

use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::kb::committed::{self, DATASETS_ROOT};
use crate::kb::generation::{load_raw_shard, Shard};
use crate::text::{join, load_toml, read_bytes, read_text};
use crate::toolchains::{Pins, Toolchain, PINS};
use crate::value::Value;

const LICENSES: &str = "catalog/licenses.toml";
const PROVENANCE: &str = "catalog/provenance.toml";
const SOURCES: &str = "catalog/sources.toml";
const NOTICE: &str = "NOTICE";

/// The heading of the section of `NOTICE` that lists the FKB libraries.
const LISTING: &str = "FKB libraries (datasets/fkb/)\n";
const RULE: &str =
    "------------------------------------------------------------------------------\n";

/// Where the data of the repository and the files of a release are.
const SCANNED_DIRECTORIES: [&str; 8] = [
    "catalog",
    "databases",
    "datasets",
    "docs",
    "fixtures",
    "licenses",
    "schemas",
    "source",
];
const SCANNED_FILES: [&str; 2] = ["LICENSE", NOTICE];

/// The name of the evaluation project.
const FRESHBENCH_NAME: &str = "freshbench";
/// The pattern of its corpus directory, with any separator and whatever
/// follows, but not a directory whose name only begins like it.
const FRESHBENCH_CORPUS: &str = r"corpus[/\\]+m1(?:[/\\]|(?-u:\b))";
/// The commit, dataset revision and manifest digest that Fission pins in
/// `scripts/ci/freshbench_corpus.py`.
const FRESHBENCH_PINS: [&str; 3] = [
    "31f3358c4d0de8a4c53162bc4546b4d8e0b63c78",
    "15b6f2c52c379cf9361f22edaa75886602e5e1ff",
    "d64f8af35369769b0fe0b49a3b15f7165bf800c2f1997d2f1e0eca7671318318",
];

/// What the release policy found. Each finding is stated once, however many
/// datasets hold what it is about.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    pub errors: BTreeSet<String>,
    /// Defects that do not stop a release.
    pub warnings: BTreeSet<String>,
    /// The ids in the catalog of the licences that libraries bind.
    pub licenses: BTreeSet<String>,
    /// The line of `NOTICE` of each library.
    libraries: BTreeSet<String>,
}

/// The text of `table[key]`, when it is there and is text.
fn member<'a>(table: &'a Value, key: &str) -> Option<&'a str> {
    table
        .entry(key)
        .ok()
        .flatten()
        .and_then(|value| value.as_str().ok())
}

/// `member`, or an empty string, which matches nothing that is pinned.
fn text<'a>(table: &'a Value, key: &str) -> &'a str {
    member(table, key).unwrap_or_default()
}

fn is_operator(token: &str) -> bool {
    matches!(token, "AND" | "OR" | "WITH")
}

fn is_identifier(token: &str) -> bool {
    let name = token.strip_suffix('+').unwrap_or(token);
    !name.is_empty()
        && !is_operator(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// The identifiers of an SPDX license expression: licences and, after `WITH`,
/// exceptions. `None` when `expression` is not one. Whether an identifier is in
/// the SPDX license list is not checked.
fn spdx_identifiers(expression: &str) -> Option<Vec<&str>> {
    let spaced: Vec<&str> = expression
        .split_inclusive(['(', ')'])
        .flat_map(|part| match part.find(['(', ')']) {
            Some(at) => {
                let (words, parenthesis) = part.split_at(at);
                words
                    .split_whitespace()
                    .chain(Some(parenthesis))
                    .collect::<Vec<_>>()
            }
            None => part.split_whitespace().collect(),
        })
        .collect();
    let mut identifiers = Vec::new();
    // Whether an operand, or else an operator or a closing parenthesis, comes
    // next.
    let mut operand = true;
    let mut depth = 0_usize;
    let mut with = false;
    let mut may_take_exception = false;
    for token in spaced {
        if operand {
            if token == "(" && !with {
                depth += 1;
                continue;
            }
            if !is_identifier(token) {
                return None;
            }
            identifiers.push(token);
            operand = false;
            may_take_exception = !with;
            with = false;
            continue;
        }
        match token {
            ")" => {
                depth = depth.checked_sub(1)?;
                may_take_exception = false;
            }
            "AND" | "OR" => operand = true,
            "WITH" if may_take_exception => {
                operand = true;
                with = true;
            }
            _ => return None,
        }
    }
    (!operand && depth == 0).then_some(identifiers)
}

struct Gate<'a> {
    root: &'a Path,
    licenses: &'a [Value],
    provenance: &'a [Value],
    sources: Vec<Value>,
    pins: Pins,
    /// The files below `fixtures/` by the digest of their content.
    fixtures: BTreeMap<String, BTreeSet<String>>,
    findings: Findings,
}

impl<'a> Gate<'a> {
    fn error(&mut self, message: impl Into<String>) {
        self.findings.errors.insert(message.into());
    }

    fn license(&self, spdx: &str) -> Option<&'a Value> {
        self.licenses
            .iter()
            .find(|license| member(license, "spdx") == Some(spdx))
    }

    /// Every licence of the catalog and of a toolchain is an SPDX expression.
    fn expressions(&mut self) {
        let licenses = self.licenses;
        for license in licenses {
            let spdx = text(license, "spdx");
            if spdx_identifiers(spdx) != Some(vec![spdx]) {
                self.error(format!("{LICENSES}: \"{spdx}\" is not an SPDX identifier"));
            }
        }
        let toolchains: Vec<(String, String)> = self
            .pins
            .toolchains
            .iter()
            .map(|toolchain| (toolchain.id.clone(), toolchain.license.clone()))
            .collect();
        for (id, license) in toolchains {
            self.expression(&format!("toolchain {id}"), &license);
        }
    }

    /// The identifiers of the licence that `subject` states, after checking
    /// that it asserts one.
    fn expression<'e>(&mut self, subject: &str, expression: &'e str) -> Vec<&'e str> {
        let Some(identifiers) = spdx_identifiers(expression) else {
            self.error(format!(
                "{subject}: \"{expression}\" is not an SPDX expression"
            ));
            return Vec::new();
        };
        // Identifiers are matched in any case.
        if identifiers
            .iter()
            .any(|id| id.eq_ignore_ascii_case("NOASSERTION") || id.eq_ignore_ascii_case("NONE"))
        {
            self.error(format!("{subject}: NOASSERTION asserts no licence"));
            return Vec::new();
        }
        identifiers
    }

    /// The licence, the source and the provenance of one library record, whose
    /// cited evidence is `cited`.
    fn library(&mut self, record: &Value, cited: &[&Value]) -> Result<()> {
        let payload = record.at("payload")?;
        let (name, version) = (text(payload, "name"), text(payload, "version"));
        let subject = format!("library {name} {version}");
        let license = member(payload, "license");
        let upstream = member(payload, "upstream");
        if let (Some(license), Some(upstream)) = (license, upstream) {
            self.findings
                .libraries
                .insert(format!("{name} {version}: {license} ({upstream})\n"));
        }
        match license {
            None => self.error(format!("{subject}: no licence is bound")),
            Some(expression) => {
                for id in self.expression(&subject, expression) {
                    self.bound_license(&subject, id, cited);
                }
            }
        }
        match upstream {
            None => self.error(format!("{subject}: names no upstream")),
            Some(upstream) => self.upstream(&subject, upstream, license, cited),
        }
        Ok(())
    }

    fn bound_license(&mut self, subject: &str, id: &str, cited: &[&Value]) {
        let Some(license) = self.license(id) else {
            self.error(format!("{subject}: licence {id} is not in {LICENSES}"));
            return;
        };
        let catalog_id = text(license, "id").to_owned();
        let verified = member(license, "status") == Some("verified");
        let has_text = member(license, "text").is_some();
        if !verified {
            self.error(format!("{subject}: licence {id} is not verified"));
        }
        if !has_text {
            self.error(format!("{subject}: licence {id} has no licence text"));
        }
        self.findings.licenses.insert(catalog_id);
        let held = cited.iter().any(|row| {
            member(row, "kind") == Some("license")
                && row
                    .get("payload")
                    .is_ok_and(|payload| member(payload, "spdx") == Some(id))
        });
        if !held {
            self.error(format!("{subject}: no licence evidence for {id}"));
        }
    }

    /// That the library comes from a source whose provenance is verified. What
    /// this repository holds itself is under its own licence.
    fn upstream(&mut self, subject: &str, upstream: &str, license: Option<&str>, cited: &[&Value]) {
        let sources: Vec<&Value> = cited
            .iter()
            .filter(|row| matches!(member(row, "kind"), Some("source" | "source-archive")))
            .filter_map(|row| row.get("payload").ok())
            .filter(|payload| member(payload, "repository") == Some(upstream))
            .collect();
        if sources.is_empty() {
            self.error(format!("{subject}: cites no source of {upstream}"));
        }
        let Some(license) = license else {
            return;
        };
        if upstream == env!("CARGO_PKG_REPOSITORY") {
            let own = env!("CARGO_PKG_LICENSE");
            if license != own {
                self.error(format!(
                    "{subject}: a library of this repository binds {own}, not {license}"
                ));
            }
            return;
        }
        let provenance = self.provenance;
        let records: Vec<&Value> = provenance
            .iter()
            .filter(|record| member(record, "upstream") == Some(upstream))
            .filter(|record| {
                sources
                    .iter()
                    .any(|source| member(source, "id") == member(record, "id"))
            })
            .collect();
        if records.is_empty() {
            self.error(format!(
                "{subject}: no record of {PROVENANCE} has the upstream {upstream} and the id of \
                 a source that it cites"
            ));
        }
        for record in records {
            let id = text(record, "id");
            let status = text(record, "status");
            if status != "verified" {
                self.error(format!(
                    "{subject}: provenance {id} is {status}, not verified"
                ));
            }
            let bound = text(record, "license");
            if bound != license {
                self.error(format!(
                    "{subject}: provenance {id} binds {bound}, not {license}"
                ));
            }
        }
    }

    /// The library that `dataset.json` names is one that a record binds.
    fn dataset_library(&mut self, directory: &str, shard: &Shard) -> Result<()> {
        let Some(named) = shard.manifest.entry("library")? else {
            self.error(format!("{directory}: dataset.json names no library"));
            return Ok(());
        };
        let keys = ["name", "version", "license"];
        let mut bound = false;
        for record in &shard.records {
            if member(record, "domain") == Some("library") {
                let payload = record.at("payload")?;
                bound |= keys
                    .iter()
                    .all(|key| member(payload, key) == member(named, key));
            }
        }
        if !bound {
            let [name, version, license] = keys.map(|key| text(named, key));
            self.error(format!(
                "{directory}: dataset.json names {name} {version} ({license}), which no library \
                 record binds"
            ));
        }
        Ok(())
    }

    /// No claim of an origin that was not verified.
    fn origin(&mut self, record: &Value) -> Result<()> {
        let id = text(record, "record_id");
        let facts = if member(record, "domain") == Some("semantic") {
            record.at("payload")?.items_of("facts")?
        } else {
            Vec::new()
        };
        for claim in std::iter::once(record).chain(&facts) {
            let origin = member(claim.get("trust")?, "origin").unwrap_or("not stated");
            if origin != "source_verified" {
                self.error(format!("{id}: origin is {origin}, not source_verified"));
            }
        }
        Ok(())
    }

    fn dataset(&mut self, directory: &str) -> Result<()> {
        let shard = load_raw_shard(&self.root.join(directory))?;
        let evidence: BTreeMap<&str, &Value> = shard
            .evidence
            .iter()
            .filter_map(|row| Some((member(row, "id")?, row)))
            .filter(|(id, _)| id.starts_with("evidence:"))
            .collect();
        let is_detection =
            member(&shard.manifest, "schema") == Some("fission-kb/detection-dataset/1");
        for record in &shard.records {
            self.origin(record)?;
            if member(record, "domain") != Some("library") {
                continue;
            }
            if is_detection && member(record, "record_id") == Some("library:native:glibc:any") {
                continue;
            }
            let cited: Vec<&Value> = record
                .items_of("evidence_refs")?
                .iter()
                .filter_map(|reference| evidence.get(reference.as_str().ok()?).copied())
                .collect();
            self.library(record, &cited)?;
        }
        if !is_detection {
            self.dataset_library(directory, &shard)?;
        }
        for (id, row) in evidence {
            self.evidence(id, row)?;
        }
        Ok(())
    }

    /// Whether a file of the repository has the digest.
    fn has_digest(&self, file: &str, digest: &str) -> bool {
        read_bytes(&join(self.root, file)).is_ok_and(|data| sha256_hex(&data) == digest)
    }

    /// A file below `fixtures/` that the evidence names and pins.
    fn fixture(&mut self, id: &str, payload: &Value, key: &str) {
        let (named, digest) = (text(payload, key), text(payload, "sha256"));
        let Some(files) = self.fixtures.get(digest) else {
            self.error(format!(
                "evidence {id}: no file under fixtures/ has the digest {digest}"
            ));
            return;
        };
        if !files.contains(named) {
            let files: Vec<&str> = files.iter().map(String::as_str).collect();
            self.findings.warnings.insert(format!(
                "{named} does not name the file it pins, {}",
                files.join(", ")
            ));
        }
    }

    /// That one evidence record is of a pinned source.
    fn evidence(&mut self, id: &str, row: &Value) -> Result<()> {
        let payload = row.get("payload")?;
        match text(row, "kind") {
            "license" => self.license_evidence(id, payload),
            "source-archive" => {
                let pinned = self.sources.iter().any(|source| {
                    ["id", "repository", "commit", "archive_sha256"]
                        .iter()
                        .all(|key| member(source, key) == member(payload, key))
                        && source.get("archive_bytes").ok() == payload.get("archive_bytes").ok()
                });
                if !pinned {
                    self.error(format!(
                        "evidence {id}: source archive {} is not a [[source]] of {SOURCES}",
                        text(payload, "id")
                    ));
                }
            }
            "source-citation" => {
                let cited = text(payload, "source");
                if !self
                    .sources
                    .iter()
                    .any(|source| member(source, "id") == Some(cited))
                {
                    self.error(format!(
                        "a source citation cites {cited}, which is not a [[source]] of {SOURCES}"
                    ));
                }
            }
            "source" => self.own_source(id, payload)?,
            "measurement" => self.fixture(id, payload, "observation"),
            "runtime-raw-observation" => self.fixture(id, payload, "path"),
            "pattern-fixture" => {
                self.fixture(id, payload, "path");
                if let Some(digest) = member(payload, "fixture_sha256") {
                    if !self.fixtures.contains_key(digest) {
                        self.error(format!(
                            "evidence {id}: no file under fixtures/ has the digest {digest}"
                        ));
                    }
                }
            }
            "toolchain" => self.toolchain_evidence(id, payload)?,
            "test-result" => self.test_result_evidence(id, payload)?,
            "detection-fixtures" => self.detection_fixtures_evidence(id, payload)?,
            "detection-matrix" => self.detection_matrix_evidence(id, payload),
            kind => self.error(format!(
                "evidence {id}: evidence of kind {kind} has no pinned-source rule"
            )),
        }
        Ok(())
    }

    /// Check results must pin every input file they were derived from.
    fn test_result_evidence(&mut self, id: &str, payload: &Value) -> Result<()> {
        let inputs = payload.items_of("inputs")?;
        if inputs.is_empty() {
            self.error(format!("evidence {id}: test-result cites no input file"));
            return Ok(());
        }
        for input in &inputs {
            let (path, digest) = (text(input, "path"), text(input, "sha256"));
            if path.is_empty() || digest.is_empty() || !self.has_digest(path, digest) {
                self.error(format!(
                    "evidence {id}: input {path} does not have the digest {digest}"
                ));
            }
        }
        Ok(())
    }

    /// Detection fixture manifests must match every file on disk by digest.
    fn detection_fixtures_evidence(&mut self, id: &str, payload: &Value) -> Result<()> {
        let directory = text(payload, "directory");
        let files = payload.at("files")?.as_map()?;
        if directory.is_empty() || files.is_empty() {
            self.error(format!("evidence {id}: detection-fixtures names no files"));
            return Ok(());
        }
        for (name, digest) in files {
            let path = format!("{directory}/{name}.json");
            let digest = digest.as_str().unwrap_or_default();
            if !self.has_digest(&path, digest) {
                self.error(format!(
                    "evidence {id}: fixture {path} does not have the digest {digest}"
                ));
            }
        }
        Ok(())
    }

    /// Detection matrix summaries are derived from a rule over the pinned
    /// detection fixtures.
    fn detection_matrix_evidence(&mut self, id: &str, payload: &Value) {
        if text(payload, "rule").is_empty() {
            self.error(format!("evidence {id}: detection-matrix names no rule"));
        }
    }

    fn license_evidence(&mut self, id: &str, payload: &Value) {
        let (spdx, file) = (text(payload, "spdx"), text(payload, "text_file"));
        let Some(license) = self.license(spdx) else {
            self.error(format!(
                "evidence {id}: licence {spdx} is not in {LICENSES}"
            ));
            return;
        };
        if member(license, "text") != Some(file) {
            self.error(format!(
                "evidence {id}: {file} is not the text of licence {spdx}"
            ));
            return;
        }
        let digest = text(payload, "sha256");
        if !self.has_digest(file, digest) {
            self.error(format!(
                "evidence {id}: {file} no longer has the digest {digest}"
            ));
        }
    }

    /// The sources that this repository holds itself.
    fn own_source(&mut self, id: &str, payload: &Value) -> Result<()> {
        let repository = text(payload, "repository");
        if repository != env!("CARGO_PKG_REPOSITORY") {
            self.error(format!(
                "evidence {id}: {repository} is not a pinned source"
            ));
        }
        let files = payload.at("files")?.as_map()?;
        if files.is_empty() {
            self.error(format!(
                "evidence {id}: a source of this repository names no file"
            ));
        }
        for (name, digest) in files {
            let digest = digest.as_str().unwrap_or_default();
            let held_rel = (name.starts_with("fixtures/") || name.starts_with("catalog/"))
                && self.has_digest(name, digest);
            let held = held_rel
                || self.fixtures.get(digest).is_some_and(|files| {
                    files
                        .iter()
                        .any(|file| file.rsplit('/').next() == Some(name.as_str()))
                });
            if !held {
                self.error(format!(
                    "evidence {id}: no file under fixtures/ is {name} with the digest {digest}"
                ));
            }
        }
        Ok(())
    }

    /// The images that a toolchain runs in, each as repository and digest.
    fn images(&self, toolchain: &Toolchain) -> Vec<String> {
        let container = match &toolchain.environment {
            Some(environment) => self.pins.toolchain(environment).ok(),
            None => Some(toolchain),
        };
        let Some(container) = container else {
            return Vec::new();
        };
        container
            .image
            .iter()
            .filter_map(|image| untagged(image))
            .chain(
                container
                    .platforms
                    .iter()
                    .filter_map(|platform| self.pins.manifest_image(toolchain, &platform.platform)),
            )
            .collect()
    }

    fn toolchain_evidence(&mut self, id: &str, payload: &Value) -> Result<()> {
        // The toolchain that the evidence names, or else any.
        let named = member(payload, "toolchain_id");
        let toolchains: Vec<&Toolchain> = self
            .pins
            .toolchains
            .iter()
            .filter(|toolchain| named.is_none_or(|named| toolchain.id == named))
            .collect();
        let image = text(payload, "image");
        let wanted = untagged(image);
        let pinned_image = wanted.is_some_and(|wanted| {
            toolchains
                .iter()
                .any(|toolchain| self.images(toolchain).contains(&wanted))
        });
        let archives: BTreeSet<&str> = toolchains
            .iter()
            .flat_map(|toolchain| &toolchain.platforms)
            .flat_map(|platform| &platform.archives)
            .map(|archive| archive.sha256.as_str())
            .collect();
        let mut unpinned = Vec::new();
        if !pinned_image {
            unpinned.push(format!("image {image}"));
        }
        for archive in payload.items_of("archives")? {
            let digest = text(&archive, "sha256");
            if !archives.contains(digest) {
                unpinned.push(format!("archive {digest}"));
            }
        }
        for what in unpinned {
            self.error(format!("evidence {id}: {what} is not pinned in {PINS}"));
        }
        if let Some(license) = member(payload, "license") {
            self.expression(&format!("evidence {id}"), license);
        }
        Ok(())
    }

    /// `NOTICE` lists the libraries as the datasets hold them.
    fn notice(&mut self) -> Result<()> {
        let path = self.root.join(NOTICE);
        // That it is missing is reported with the licence texts.
        if !path.is_file() {
            return Ok(());
        }
        let notice = read_text(&path)?;
        let section: String = [LISTING, RULE]
            .into_iter()
            .chain(self.findings.libraries.iter().map(String::as_str))
            .collect();
        let listed = if self.findings.libraries.is_empty() {
            !notice.contains(LISTING)
        } else {
            notice.matches(LISTING).count() == 1 && notice.contains(&format!("{section}\n"))
        };
        if !listed {
            self.error(format!(
                "{NOTICE} does not list the FKB libraries as the datasets hold them; it needs \
                 this section, followed by an empty line:\n{section}"
            ));
        }
        Ok(())
    }

    /// Nothing of FreshBench in the data and the release files. Documentation
    /// may name the project, to say that it stays out, but not its data.
    fn freshbench(&mut self) -> Result<()> {
        let mut patterns = vec![FRESHBENCH_CORPUS.to_owned()];
        patterns.extend(FRESHBENCH_PINS.map(regex::escape));
        let data = identifiers(&patterns)?;
        patterns.push(regex::escape(FRESHBENCH_NAME));
        let any = identifiers(&patterns)?;
        let mut files: BTreeSet<String> = SCANNED_FILES
            .iter()
            .filter(|file| self.root.join(file).is_file())
            .map(|&file| file.to_owned())
            .collect();
        let mut links = Vec::new();
        // The archives of a release would hold a link, not what it leads to.
        for name in SCANNED_DIRECTORIES.iter().chain(&SCANNED_FILES) {
            links.extend(committed::linked(self.root, name)?);
        }
        for directory in SCANNED_DIRECTORIES {
            committed::walk(self.root, directory, &mut files, &mut links)?;
        }
        for link in links {
            self.error(format!("{link} is a symbolic link"));
        }
        for file in files {
            let of_path = if file.starts_with("docs/") {
                &data
            } else {
                &any
            };
            let of_content = if file.ends_with(".md") { &data } else { &any };
            if let Some(found) = of_path.find(file.as_bytes()) {
                let found = String::from_utf8_lossy(found.as_bytes()).into_owned();
                self.error(format!(
                    "{file}: the path holds the FreshBench identifier \"{found}\""
                ));
            }
            let content = read_bytes(&self.root.join(&file))?;
            if let Some(found) = of_content.find(&content) {
                let found = String::from_utf8_lossy(found.as_bytes()).into_owned();
                self.error(format!(
                    "{file}: holds the FreshBench identifier \"{found}\""
                ));
            }
        }
        Ok(())
    }
}

/// A container image without its tag, when it is named by a digest.
fn untagged(image: &str) -> Option<String> {
    let (name, digest) = image.split_once('@')?;
    let last = name.rfind('/').map_or(0, |at| at + 1);
    let repository = name[last..].find(':').map_or(name, |at| &name[..last + at]);
    Some(format!("{repository}@{digest}"))
}

/// What finds any of `patterns`, in any case.
fn identifiers(patterns: &[String]) -> Result<Regex> {
    RegexBuilder::new(&patterns.join("|"))
        .case_insensitive(true)
        .build()
        .map_err(|error| Error::value(error.to_string()))
}

/// What the release policy finds in the repository at `root`, against the
/// records of its licence and provenance catalogs.
pub(crate) fn check(root: &Path, licenses: &[Value], provenance: &[Value]) -> Result<Findings> {
    let mut files = BTreeSet::new();
    committed::walk(root, "fixtures", &mut files, &mut Vec::new())?;
    let mut fixtures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        let digest = sha256_hex(&read_bytes(&root.join(&file))?);
        fixtures.entry(digest).or_default().insert(file);
    }
    let mut gate = Gate {
        root,
        licenses,
        provenance,
        sources: load_toml(&root.join(SOURCES))?.items_of("source")?,
        pins: Pins::load(root)?,
        fixtures,
        findings: Findings::default(),
    };
    gate.expressions();
    let mut datasets = BTreeSet::new();
    committed::walk(root, DATASETS_ROOT, &mut datasets, &mut Vec::new())?;
    for directory in committed::directories_with(&datasets, "dataset.json") {
        // A dataset that cannot be loaded is reported by the other checks; a
        // release must not leave it unexamined.
        if let Err(error) = gate.dataset(directory) {
            gate.error(format!("{directory}: not examined: {error}"));
        }
    }
    gate.notice()?;
    gate.freshbench()?;
    Ok(gate.findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spdx_expressions_are_read() {
        for (expression, identifiers) in [
            ("Zlib", &["Zlib"][..]),
            ("GPL-2.0+", &["GPL-2.0+"]),
            ("MIT OR Apache-2.0", &["MIT", "Apache-2.0"]),
            (
                "(MIT OR Apache-2.0) AND LicenseRef-build-tool",
                &["MIT", "Apache-2.0", "LicenseRef-build-tool"],
            ),
            (
                "GPL-3.0-or-later WITH GCC-exception-3.1 AND ZPL-2.1",
                &["GPL-3.0-or-later", "GCC-exception-3.1", "ZPL-2.1"],
            ),
        ] {
            assert_eq!(
                spdx_identifiers(expression).as_deref(),
                Some(identifiers),
                "{expression}"
            );
        }
    }

    #[test]
    fn what_is_not_an_spdx_expression_is_refused() {
        for expression in [
            "",
            " ",
            "+",
            "()",
            "MIT/Apache-2.0",
            "GPL v3",
            "MIT OR",
            "OR MIT",
            "mit or apache",
            "(MIT",
            "MIT)",
            "MIT (Apache-2.0)",
            "MIT WITH",
            "(MIT) WITH Classpath-exception-2.0",
            "MIT WITH (Classpath-exception-2.0)",
            "MIT WITH one WITH two",
        ] {
            assert_eq!(spdx_identifiers(expression), None, "{expression:?}");
        }
    }

    #[test]
    fn an_image_is_compared_without_its_tag() {
        assert_eq!(
            untagged("docker.io/library/gcc:13.3.0@sha256:ab").as_deref(),
            Some("docker.io/library/gcc@sha256:ab")
        );
        assert_eq!(
            untagged("localhost:5000/gcc@sha256:ab").as_deref(),
            Some("localhost:5000/gcc@sha256:ab")
        );
        assert_eq!(untagged("docker.io/library/gcc:13.3.0"), None);
    }
}
