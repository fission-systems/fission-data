//! The FKB datasets and generations committed below `datasets/fkb`.
//!
//! Every dataset must keep the rules that a builder and a consumer read it
//! with, and `datasets/fkb` must hold exactly what the builders write from the
//! committed inputs. The rules say why a change is wrong; the rebuild is what
//! rejects a change that keeps all of them, such as a hand-written approval.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use fission_kb::generation::{ShardReader, VerifiedGeneration};

use crate::compilerdb::dataset;
use crate::detection::dataset as detection;
use crate::error::{Error, Result};
use crate::kb::common::{invalid, subscript, text_at};
use crate::kb::generation::{generation_files, Shard, ShardCache, ValidatedShard, Validators};
use crate::kb::packs;
use crate::kb::provenance::{verify_attestations, Verification};
use crate::kb::zlib;
use crate::schema;
use crate::text::{load_json, read_bytes};
use crate::validate::describe;
use crate::value::{Map, Value};

/// The directory of the committed datasets, below the repository root.
pub const DATASETS_ROOT: &str = "datasets/fkb";
/// The schema of the records of every domain but provenance.
pub const RECORD_SCHEMA: &str = "schemas/common/envelope-v2.schema.json";

const DATASET_MANIFEST: &str = "dataset.json";
const GENERATION_MANIFEST: &str = "generation.json";

/// A file that a builder writes.
struct Written {
    /// `None` when a broken input leaves the content unknown.
    content: Option<Vec<u8>>,
    /// What the committed file must be equal to.
    source: &'static str,
}

const REBUILD: &str = "rebuild of its inputs";
const ASSEMBLY: &str = "assembly of its shards";

/// The files that the builders write, and the directories whose other files are
/// not judged here: that of CompilerDB, which has its own comparison, and those
/// of builders that failed.
#[derive(Default)]
struct Expected {
    files: BTreeMap<String, Written>,
    elsewhere: Vec<String>,
}

impl Expected {
    fn add(&mut self, file: String, content: Option<Vec<u8>>, source: &'static str) {
        self.files.insert(file, Written { content, source });
    }
}

/// The directories among `files` that hold a file called `name`.
pub(crate) fn directories_with<'a>(
    files: &'a BTreeSet<String>,
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    files.iter().filter_map(move |file| {
        let (directory, file_name) = file.rsplit_once('/')?;
        (file_name == name).then_some(directory)
    })
}

/// The files below `directory` of the repository at `root`, and the symbolic
/// links, which nothing may follow.
pub(crate) fn walk(
    root: &Path,
    directory: &str,
    files: &mut BTreeSet<String>,
    links: &mut Vec<String>,
) -> Result<()> {
    let path = root.join(directory);
    let entries = match std::fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(Error::os(&error, &path)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| Error::os(&error, &path))?;
        let relative = format!("{directory}/{}", entry.file_name().to_string_lossy());
        let kind = entry
            .file_type()
            .map_err(|error| Error::os(&error, &entry.path()))?;
        if kind.is_symlink() {
            links.push(relative);
        } else if kind.is_dir() {
            walk(root, &relative, files, links)?;
        } else {
            files.insert(relative);
        }
    }
    Ok(())
}

/// The first part of the way to `relative` below `root` that is a symbolic
/// link. [`walk`] follows the directory that it starts at.
pub(crate) fn linked(root: &Path, relative: &str) -> Result<Option<String>> {
    let mut way = String::new();
    for part in relative.split('/') {
        if !way.is_empty() {
            way.push('/');
        }
        way.push_str(part);
        let path = root.join(&way);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_symlink() => return Ok(Some(way)),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(Error::os(&error, &path)),
        }
    }
    Ok(None)
}

/// How many datasets and generations are committed.
pub(crate) fn inventory(root: &Path) -> Result<(usize, usize)> {
    let mut files = BTreeSet::new();
    walk(root, DATASETS_ROOT, &mut files, &mut Vec::new())?;
    Ok((
        directories_with(&files, DATASET_MANIFEST).count(),
        directories_with(&files, GENERATION_MANIFEST).count(),
    ))
}

struct Checker<'a> {
    root: &'a Path,
    validators: Validators,
    cache: &'a mut ShardCache,
    record_schema: Value,
    errors: Vec<String>,
}

impl Checker<'_> {
    fn report(&mut self, place: &str, error: &Error) {
        self.errors.push(describe(place, error));
    }

    /// The rules of the shard loader and of the reader, and those that only a
    /// whole dataset shows.
    fn dataset(&mut self, directory: &str) -> Result<Rc<ValidatedShard>> {
        let path = self.root.join(directory);
        let validated = self.cache.load(&self.validators, &path)?;
        ShardReader::load(&path)
            .map_err(|error| invalid(format!("the reader rejects it: {error}")))?;
        for error in self.table_errors(validated.shard())? {
            self.errors.push(format!("{directory}: {error}"));
        }
        self.every_attestation(validated.shard())?;
        Ok(validated)
    }

    /// Each table holds the records of its domain and of this dataset, in the
    /// envelope of the schema.
    fn table_errors(&self, shard: &Shard) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        for (domain, info) in shard.manifest.at("domains")?.as_map()? {
            let kind = subscript(info, "kind")?;
            let registered = self
                .validators
                .registry
                .values()
                .find(|spec| Value::Int(i128::from(spec.id)) == *kind)
                .map_or("no domain", |spec| spec.domain.as_str());
            if registered != domain {
                errors.push(format!(
                    "{domain} table kind {kind} is registered for {registered}"
                ));
            }
        }
        for (domain, rows) in &shard.rows_by_domain {
            if domain == "provenance" {
                continue;
            }
            for record in rows {
                let id = text_at(record, "record_id")?;
                let stated = text_at(record, "domain")?;
                if stated != domain {
                    errors.push(format!("{id}: {stated} record in the {domain} table"));
                }
                let dataset_id = text_at(record, "dataset_id")?;
                if dataset_id != shard.dataset_id {
                    errors.push(format!(
                        "{id}: dataset_id {dataset_id} is not that of its dataset"
                    ));
                }
                for violation in schema::validate(record, &self.record_schema, "$")? {
                    errors.push(format!("{id}: {violation}"));
                }
            }
        }
        Ok(errors)
    }

    /// Verifies every attestation of the dataset, so that none may approve
    /// nothing, and excludes the authors of semantic facts from approving
    /// them.
    fn every_attestation(&self, shard: &Shard) -> Result<()> {
        let mut claims = Vec::new();
        let mut authors = Map::new();
        for record in &shard.records {
            let claim = record.at("claim_sha256")?;
            claims.push(claim.clone());
            if *record.at("domain")? != Value::str("semantic") {
                continue;
            }
            let mut of_record = Vec::new();
            for fact in record.at("payload")?.items_of("facts")? {
                let fact_claim = fact.at("claim_sha256")?;
                claims.push(fact_claim.clone());
                let Some(author) = fact.entry("author")? else {
                    continue;
                };
                let name = author.at("name")?.clone();
                authors.insert(
                    fact_claim.as_str()?.to_owned(),
                    Value::List(vec![name.clone()]),
                );
                of_record.push(name);
            }
            authors.insert(claim.as_str()?.to_owned(), Value::List(of_record));
        }

        let mut evidence = Vec::new();
        let mut attestations = Vec::new();
        for row in &shard.evidence {
            if text_at(row, "id")?.starts_with("attestation:") {
                attestations.push(row.clone());
            } else {
                evidence.push(row.clone());
            }
        }
        if attestations.is_empty() {
            return Ok(());
        }
        verify_attestations(
            &attestations,
            &Verification {
                evidence_records: &evidence,
                claim_sha256s: &claims,
                rulesets: shard.manifest.at("rulesets")?,
                claim_authors: Some(&Value::Dict(authors)),
                authority_registry: &self.validators.authority,
            },
        )?;
        Ok(())
    }

    /// What the builders write from the committed inputs. The generation is
    /// assembled from the committed shards, which must themselves be the
    /// rebuilt ones.
    fn expected(&mut self, shards: &BTreeMap<String, Rc<ValidatedShard>>) -> Result<Expected> {
        let mut expected = Expected::default();
        let manifest = format!("{}/{DATASET_MANIFEST}", dataset::DATASET_ROOT);
        if !self.root.join(&manifest).exists() {
            self.errors.push(format!("missing {manifest}"));
        } else {
            match dataset::check(self.root) {
                Ok(differences) => self.errors.extend(differences),
                Err(error) => self.report(dataset::DATASET_ROOT, &error),
            }
        }
        expected
            .elsewhere
            .push(format!("{}/", dataset::DATASET_ROOT));
        expected
            .elsewhere
            .push(format!("{}/", detection::DATASET_ROOT));
        match packs::check(self.root) {
            Ok(differences) => self.errors.extend(differences),
            Err(error) => self.report(packs::PACKS_ROOT, &error),
        }
        expected.elsewhere.push(format!("{}/", packs::PACKS_ROOT));

        let out = tempfile::tempdir().map_err(|error| Error::os(&error, &std::env::temp_dir()))?;
        let mut members = Vec::new();
        for variant in zlib::VARIANTS {
            let directory = format!("{}/{variant}", zlib::VERSION_ROOT);
            members.extend(shards.get(&directory).cloned());
            let built = out.path().join(variant);
            if let Err(error) = zlib::build_zlib(self.root, &built, variant) {
                self.report(&directory, &error);
                expected.elsewhere.push(format!("{directory}/"));
                continue;
            }
            let entries = std::fs::read_dir(&built).map_err(|error| Error::os(&error, &built))?;
            for entry in entries {
                let entry = entry.map_err(|error| Error::os(&error, &built))?;
                let file = format!("{directory}/{}", entry.file_name().to_string_lossy());
                expected.add(file, Some(read_bytes(&entry.path())?), REBUILD);
            }
        }

        let mut generated = BTreeMap::new();
        if members.len() == zlib::VARIANTS.len() {
            let files = self
                .validators
                .assemble_generation(&members, zlib::GENERATION_ID, true)
                .and_then(|generation| generation_files(&generation));
            match files {
                Ok((_, files)) => generated.extend(files),
                Err(error) => self.report(zlib::VERSION_ROOT, &error),
            }
        }
        for name in [
            GENERATION_MANIFEST,
            "generation-entities.jsonl",
            "generation-aliases.jsonl",
        ] {
            let file = format!("{}/{name}", zlib::VERSION_ROOT);
            expected.add(file, generated.remove(name), ASSEMBLY);
        }
        Ok(expected)
    }

    /// `datasets/fkb` holds what the builders write and nothing else.
    fn compare(&mut self, files: &BTreeSet<String>, expected: &Expected) -> Result<()> {
        for (file, written) in &expected.files {
            if !files.contains(file) {
                self.errors.push(format!("{file} is missing"));
            } else if let Some(content) = &written.content {
                if read_bytes(&self.root.join(file))? != *content {
                    self.errors
                        .push(format!("{file} differs from the {}", written.source));
                }
            }
        }
        for file in files {
            let judged_elsewhere = expected
                .elsewhere
                .iter()
                .any(|directory| file.starts_with(directory));
            if !expected.files.contains_key(file) && !judged_elsewhere {
                self.errors
                    .push(format!("{file} is not written by any builder"));
            }
        }
        Ok(())
    }
}

/// What is wrong below `datasets/fkb` of the repository at `root`.
pub(crate) fn check(root: &Path, cache: &mut ShardCache) -> Result<Vec<String>> {
    let mut checker = Checker {
        root,
        validators: Validators::load(root)?,
        cache,
        record_schema: load_json(&root.join(RECORD_SCHEMA))?,
        errors: Vec::new(),
    };
    let mut files = BTreeSet::new();
    let mut links: Vec<String> = linked(root, DATASETS_ROOT)?.into_iter().collect();
    walk(root, DATASETS_ROOT, &mut files, &mut links)?;
    links.sort();
    for link in links {
        checker.errors.push(format!("{link} is a symbolic link"));
    }

    let mut shards = BTreeMap::new();
    for directory in directories_with(&files, DATASET_MANIFEST) {
        match checker.dataset(directory) {
            Ok(shard) => {
                shards.insert(directory.to_owned(), shard);
            }
            Err(error) => checker.report(directory, &error),
        }
    }
    for directory in directories_with(&files, GENERATION_MANIFEST) {
        if let Err(error) = VerifiedGeneration::load(&root.join(directory)) {
            checker.errors.push(format!("{directory}: {error}"));
        }
    }
    let expected = checker.expected(&shards)?;
    checker.compare(&files, &expected)?;
    Ok(checker.errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::ledger::check_committed_ledger_with;

    /// The ledger names its shards through the generation manifest, not by
    /// walking `datasets/fkb`: both must come to the same directories, or the
    /// shards would silently be checked twice.
    #[test]
    fn the_ledger_reuses_the_shards_that_the_dataset_check_read() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut cache = ShardCache::default();

        assert_eq!(check(&root, &mut cache).unwrap(), Vec::<String>::new());
        let read = cache.len();
        check_committed_ledger_with(&root, &mut cache).unwrap();

        assert!(read > 0);
        assert_eq!(cache.len(), read);
    }
}
