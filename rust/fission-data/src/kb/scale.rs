//! A deterministic synthetic generation for the read-path benchmarks.
//!
//! The committed zlib generation has a few hundred function implementations,
//! too few to show how reading FPK2 tables and generations scales. This module
//! copies the records of its shards into replicas and assembles one generation
//! from them:
//!
//! - replica 0 is the committed records, byte for byte;
//! - replica `k >= 1` rewrites every function, type, symbol and semantic
//!   record as `fission_kb::synthetic` describes, gives each implementation
//!   code bytes of its own and seals the record again;
//! - library, compiler, runtime, pattern and evidence rows are shared by all
//!   replicas and stay unchanged.
//!
//! Each replica is assembled on its own and the sorted outputs are merged into
//! the shard tables and the generation index, so memory holds only one chunk of
//! replicas and one table at a time. `bench-probes.json`, which no manifest
//! refers to, has the bytes of a sample of the implementations.
//!
//! The output is test data that must never be committed.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use fission_kb::fpk2::ResourceLimits;
use fission_kb::synthetic::{self, hex, Replica, REPLICATED_DOMAINS};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::json::quoted;
use crate::kb::common::{
    canonical_json, from_json, invalid, sha256_hex, subscript, text_at, to_json,
};
use crate::kb::extractors::extractors_for_kind;
use crate::kb::fpk2::{pack_fpk2, MIN_BLOCK_TARGET};
use crate::kb::generation::{
    shard_entry, Shard, ValidatedShard, Validators, GENERATION_SCHEMA, PROJECTION_SCHEMA,
};
use crate::kb::registry::{index_row, validate_fpk2_semantics};
use crate::kb::semantic::fact_claim_sha256;
use crate::kb::zlib::{
    alias_row, table_entry, write_manifest, Sealer, BLOCK_TARGET, COMPATIBILITY_FILE,
    COMPATIBILITY_KIND, DOMAIN_TABLES, VERSION_ROOT,
};
use crate::text::decode;
use crate::value::{Map, Value};

/// The fields that sealing gives a record.
const DERIVED_FIELDS: [&str; 4] = ["trust", "attestation_refs", "claim_sha256", "record_sha256"];
/// About how many implementations `bench-probes.json` samples.
const PROBE_TARGET: u64 = 1024;
const PROBE_SCHEMA: &str = "fission-kb/scale-bench-probes/1";
/// How much of a sorted run one refill of the merge reads.
const RUN_BUFFER: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct Options {
    /// The least number of function implementations.
    pub impls: i64,
    pub seed: i64,
    /// The directory of the shards to copy.
    pub source_root: PathBuf,
    /// The output directory; [`default_out`] if `None`.
    pub out: Option<PathBuf>,
    pub jobs: usize,
    pub block_target: i64,
    /// `None` or zero chooses from the number of replicas and jobs.
    pub replicas_per_chunk: Option<usize>,
    /// Check every output shard and assemble the generation a second time.
    pub validate: bool,
    /// Replace an existing output directory.
    pub force: bool,
}

impl Options {
    /// The options of a run over the committed shards of the repository.
    #[must_use]
    pub fn new(root: &Path, impls: i64) -> Self {
        Self {
            impls,
            seed: 1,
            source_root: root.join(VERSION_ROOT),
            out: None,
            jobs: std::thread::available_parallelism().map_or(1, usize::from),
            block_target: i64::from(BLOCK_TARGET),
            replicas_per_chunk: None,
            validate: false,
            force: false,
        }
    }
}

/// The output directory of a run that names none.
#[must_use]
pub fn default_out(root: &Path, options: &Options) -> PathBuf {
    root.join("target/fkb-scale").join(format!(
        "impls-{}-seed-{}-block-{}",
        options.impls, options.seed, options.block_target
    ))
}

fn name_of(directory: &Path) -> String {
    directory
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

fn create_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|error| Error::os(&error, path))
}

fn remove_dir(path: &Path) -> Result<()> {
    std::fs::remove_dir_all(path).map_err(|error| Error::os(&error, path))
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).map_err(|error| Error::os(&error, path))
}

fn load_sources(validators: &Validators, source_root: &Path) -> Result<Vec<Shard>> {
    let mut directories: Vec<PathBuf> = std::fs::read_dir(source_root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.join("dataset.json").exists())
                .collect()
        })
        .unwrap_or_default();
    directories.sort();
    if directories.is_empty() {
        return Err(invalid(format!(
            "no shards under {}",
            source_root.display()
        )));
    }
    directories
        .iter()
        .map(|directory| validators.load_raw_shard(directory))
        .collect()
}

fn is_replicated(record: &Value) -> Result<bool> {
    Ok(match record.entry("domain")? {
        Some(Value::Str(domain)) => REPLICATED_DOMAINS.contains(&domain.as_str()),
        _ => false,
    })
}

fn is_implementation(record: &Value) -> Result<bool> {
    Ok(record.entry("domain")? == Some(&Value::str("function"))
        && record.entry("record_kind")? == Some(&Value::str("implementation")))
}

/// The identifiers that replicas rename: those of the names in the replicated
/// records.
fn vocabulary(sources: &[Shard]) -> Result<HashSet<String>> {
    let mut vocabulary = HashSet::new();
    let empty = Value::Dict(Map::new());
    for record in sources.iter().flat_map(|source| &source.records) {
        if !is_replicated(record)? {
            continue;
        }
        let payload = record.entry("payload")?.unwrap_or(&empty);
        let mut names = match payload.entry("names")? {
            Some(names) => names.items()?,
            None => Vec::new(),
        };
        for key in ["qualified_name", "canonical_name", "mangled", "symbol"] {
            names.extend(payload.entry(key)?.cloned());
        }
        for name in &names {
            if let Value::Str(name) = name {
                synthetic::add_to_vocabulary(&mut vocabulary, name);
            }
        }
    }
    Ok(vocabulary)
}

fn rewrite(replica: &mut Replica<'_>, value: &Value) -> Result<Value> {
    Ok(from_json(replica.value(&to_json(value)?, true)))
}

/// The code of one implementation, as a line of `probes.tsv` keyed by entity.
struct Probe {
    entity_id: String,
    line: String,
}

/// Gives an implementation code of its own, records the digests in its payload
/// and returns its probe, if a lookup by its bytes can name it.
fn replace_code(draft: &mut Value, original: &Value, seed: i64) -> Result<Option<Probe>> {
    let entity_id = text_at(draft, "entity_id")?.to_owned();
    let dataset_id = text_at(draft, "dataset_id")?.to_owned();
    let payload = subscript(draft, "payload")?;
    let size = match payload.entry("size")? {
        Some(Value::Int(size)) if *size > 0 => *size,
        _ => return Ok(None),
    };
    let (Ok(length), Ok(size)) = (usize::try_from(size), u64::try_from(size)) else {
        return Err(invalid(format!("{entity_id}: size {size} is too large")));
    };
    let ranges = synthetic::relocation_ranges(&to_json(payload)?);
    let code = synthetic::code(seed, &entity_id, length);
    let normalized = synthetic::zeroed(&code, &ranges);
    let original = subscript(original, "payload")?;
    let object_bytes =
        original.entry("code_sha256")? == original.entry("normalized_code_sha256")?;
    // The linker has not filled in the fields of object-file bytes.
    let raw = if object_bytes { &normalized } else { &code };
    let digests = [
        ("code_sha256", sha256_hex(raw)),
        ("normalized_code_sha256", sha256_hex(&normalized)),
        (
            "normalized_code_sample",
            synthetic::sample_hex(raw, &ranges),
        ),
    ];
    if let Some(Value::Dict(payload)) = draft.as_map_mut()?.get_mut("payload") {
        for (field, value) in digests {
            if let Some(slot) = payload.get_mut(field) {
                *slot = Value::Str(value);
            }
        }
    }
    if !synthetic::identifiable(size, &ranges) {
        return Ok(None);
    }
    let line = format!(
        "{{\"dataset_id\": {}, \"entity_id\": {}, \"has_relocations\": {}, \
         \"linked_hex\": \"{}\", \"raw_hex\": \"{}\", \"size\": {size}}}",
        quoted(&dataset_id),
        quoted(&entity_id),
        !ranges.is_empty(),
        hex(&synthetic::linked(&normalized, &ranges)),
        hex(raw),
    );
    Ok(Some(Probe { entity_id, line }))
}

/// Recomputes the claim and the trust of every fact of a semantic record.
fn reseal_facts(validators: &Validators, draft: &mut Value) -> Result<()> {
    let entity_id = subscript(draft, "entity_id")?.clone();
    let applicability = subscript(draft, "applicability")?.clone();
    let Some(Value::Dict(payload)) = draft.as_map_mut()?.get_mut("payload") else {
        return Ok(());
    };
    let Some(Value::List(facts)) = payload.get_mut("facts") else {
        return Ok(());
    };
    for fact in facts {
        let derivation = match fact.entry("trust")? {
            Some(trust) => trust.entry("derivation")?.cloned(),
            None => None,
        }
        .unwrap_or_else(|| Value::str("ai_assisted"));
        let fields = fact.as_map_mut()?;
        fields.shift_remove("trust");
        fields.shift_remove("claim_sha256");
        let claim = fact_claim_sha256(fact, &entity_id, &applicability)?;
        let trust = Sealer::empty_trust(validators, &claim, derivation.as_str()?, &applicability)?;
        let fields = fact.as_map_mut()?;
        fields.insert("trust".to_owned(), trust);
        fields.insert("claim_sha256".to_owned(), Value::Str(claim));
    }
    Ok(())
}

/// Rewrites one sealed record for a replica and seals it again.
fn replicate_record(
    validators: &Validators,
    record: &Value,
    replica: &mut Replica<'_>,
    sealer: &mut Sealer,
    seed: i64,
) -> Result<(Value, Option<Probe>)> {
    let evidence_refs = match record.entry("evidence_refs")? {
        Some(refs) => refs
            .items()?
            .iter()
            .map(|reference| reference.as_str().map(str::to_owned))
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    let mut draft = Map::new();
    for (key, value) in record.as_map()? {
        let key_name = key.as_str();
        if DERIVED_FIELDS.contains(&key_name) || key_name == "evidence_refs" {
            continue;
        }
        let value = match key_name {
            "payload" | "legacy_ids" => rewrite(replica, value)?,
            "entity_id" | "record_id" => Value::Str(replica.string(value.as_str()?, true)),
            _ => value.clone(),
        };
        draft.insert(key.clone(), value);
    }
    let mut draft = Value::Dict(draft);
    let probe = if is_implementation(&draft)? {
        replace_code(&mut draft, record, seed)?
    } else {
        None
    };
    if *subscript(&draft, "domain")? == Value::str("semantic") {
        reseal_facts(validators, &mut draft)?;
    }
    let sealed = sealer.seal(validators, draft, &evidence_refs, None)?;
    Ok((sealed, probe))
}

fn compatibility_rows(records: &[Value], dataset_id: &str) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    for record in records {
        let Some(legacy_ids) = record.entry("legacy_ids")? else {
            continue;
        };
        for legacy_id in legacy_ids.items()? {
            let legacy_id = legacy_id.as_str()?.to_owned();
            let row = alias_row(&legacy_id, text_at(record, "entity_id")?, dataset_id);
            rows.push((legacy_id, row));
        }
    }
    rows.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

/// Lines of `key\tjson`, to be written in key order.
type Rows = Vec<(String, String)>;

fn write_run(path: &Path, rows: &mut Rows) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_dir(parent)?;
    }
    rows.sort_unstable();
    let failed = |error| Error::os(&error, path);
    let mut out = std::io::BufWriter::new(std::fs::File::create(path).map_err(failed)?);
    for (key, line) in rows {
        writeln!(out, "{key}\t{line}").map_err(failed)?;
    }
    out.flush().map_err(failed)
}

/// What every chunk of replicas is built from.
struct Run<'a> {
    validators: &'a Validators,
    sources: &'a [Shard],
    vocabulary: HashSet<String>,
    seed: i64,
    generation_id: String,
    probe_threshold: u64,
    scratch: PathBuf,
}

/// The counts of the assembled groups of a chunk.
type Counts = BTreeMap<String, i128>;

fn add_counts(total: &mut Counts, counts: &Counts) {
    for (name, count) in counts {
        *total.entry(name.clone()).or_default() += count;
    }
}

#[derive(Default)]
struct Chunk {
    domains: BTreeMap<(String, String), Rows>,
    entities: Rows,
    aliases: Rows,
    probes: Rows,
    counts: Counts,
}

impl Run<'_> {
    fn chunk_directory(&self, index: usize) -> PathBuf {
        self.scratch.join(format!("c{index:05}"))
    }

    fn probe_selected(&self, entity_id: &str) -> bool {
        let digest = Sha256::digest(format!("fkb-scale-probe:{}:{entity_id}", self.seed));
        let number = digest[..4]
            .iter()
            .fold(0_u64, |number, byte| (number << 8) | u64::from(*byte));
        number < self.probe_threshold
    }

    /// The records and provenance rows that one group takes from a shard.
    /// `None` is the group of everything the replicas share.
    fn group_of(
        &self,
        source: &Shard,
        replica: Option<usize>,
        chunk: &mut Chunk,
    ) -> Result<(Vec<Value>, Vec<Value>)> {
        let mut records = Vec::new();
        let Some(number) = replica else {
            for record in &source.records {
                if !is_replicated(record)? {
                    records.push(record.clone());
                }
            }
            return Ok((records, source.evidence.clone()));
        };
        if number == 0 {
            for record in &source.records {
                if is_replicated(record)? {
                    records.push(record.clone());
                }
            }
            return Ok((records, Vec::new()));
        }
        let number = u32::try_from(number).map_err(|_| invalid("too many replicas"))?;
        let mut rewriter = Replica::new(&self.vocabulary, self.seed, number);
        let mut evidence = Vec::new();
        for row in &source.evidence {
            if text_at(row, "id")?.starts_with("evidence:") {
                evidence.push(row.clone());
            }
        }
        let mut sealer = Sealer::with_evidence(evidence)?;
        for record in &source.records {
            if !is_replicated(record)? {
                continue;
            }
            let (sealed, probe) = replicate_record(
                self.validators,
                record,
                &mut rewriter,
                &mut sealer,
                self.seed,
            )?;
            records.push(sealed);
            if let Some(probe) = probe {
                if self.probe_selected(&probe.entity_id) {
                    chunk.probes.push((probe.entity_id, probe.line));
                }
            }
        }
        Ok((records, sealer.attestations().cloned().collect()))
    }

    /// Adds one replica, or the shared records, to a chunk.
    fn add_group(&self, replica: Option<usize>, chunk: &mut Chunk) -> Result<()> {
        let mut shards = Vec::new();
        for source in self.sources {
            let (records, provenance) = self.group_of(source, replica, chunk)?;
            let compatibility = compatibility_rows(&records, &source.dataset_id)?;
            let shard_name = name_of(&source.directory);
            let mut add = |domain: &str, key: &str, row: &Value| -> Result<()> {
                chunk
                    .domains
                    .entry((shard_name.clone(), domain.to_owned()))
                    .or_default()
                    .push((key.to_owned(), canonical_json(row)?));
                Ok(())
            };
            for record in &records {
                let domain = text_at(record, "domain")?;
                add(domain, text_at(record, "entity_id")?, record)?;
            }
            for row in &provenance {
                add("provenance", text_at(row, "id")?, row)?;
            }
            for row in &compatibility {
                add(COMPATIBILITY_FILE, text_at(row, "legacy_id")?, row)?;
            }
            shards.push(ValidatedShard::assume_validated(Shard {
                dataset_id: source.dataset_id.clone(),
                directory: source.directory.clone(),
                manifest: source.manifest.clone(),
                manifest_sha256: source.manifest_sha256.clone(),
                records,
                evidence: Vec::new(),
                compatibility_rows: compatibility,
                rows_by_domain: BTreeMap::new(),
            }));
        }
        let generation = self
            .validators
            .assemble_generation(&shards, &self.generation_id, true)?;
        for (entity_id, entry) in &generation.entities {
            chunk
                .entities
                .push((entity_id.clone(), canonical_json(entry)?));
        }
        for ((dataset_id, legacy_id), target_ref) in &generation.aliases {
            let entry = Value::table([
                ("dataset_id", Value::str(dataset_id.as_str())),
                ("legacy_id", Value::str(legacy_id.as_str())),
                ("target_ref", Value::str(target_ref.as_str())),
            ]);
            chunk.aliases.push((
                format!("{dataset_id}\t{legacy_id}"),
                canonical_json(&entry)?,
            ));
        }
        for (name, count) in subscript(&generation.manifest, "counts")?.as_map()? {
            if let (false, Value::Int(count)) = (name == "shards", count) {
                *chunk.counts.entry(name.clone()).or_default() += count;
            }
        }
        Ok(())
    }

    /// Builds chunk `index`: the replicas `replicas`, or the shared records if
    /// there are none. Writes its sorted runs and returns its counts.
    fn build_chunk(&self, index: usize, replicas: &std::ops::Range<usize>) -> Result<Counts> {
        let mut chunk = Chunk::default();
        if replicas.is_empty() {
            self.add_group(None, &mut chunk)?;
        }
        for replica in replicas.clone() {
            self.add_group(Some(replica), &mut chunk)?;
        }
        let out = self.chunk_directory(index);
        for ((shard_name, domain), rows) in &mut chunk.domains {
            write_run(&out.join(shard_name).join(format!("{domain}.tsv")), rows)?;
        }
        write_run(&out.join("entities.tsv"), &mut chunk.entities)?;
        write_run(&out.join("aliases.tsv"), &mut chunk.aliases)?;
        write_run(&out.join("probes.tsv"), &mut chunk.probes)?;
        Ok(chunk.counts)
    }
}

/// One sorted file of a merge. It is opened only while it is read, so that a
/// merge of many files needs one file descriptor.
struct Source {
    path: PathBuf,
    offset: u64,
    buffer: Vec<u8>,
    at: usize,
}

impl Source {
    /// The next line with its newline, if any.
    fn line(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let rest = &self.buffer[self.at..];
            if let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
                let line = rest[..=end].to_vec();
                self.at += end + 1;
                return Ok(Some(line));
            }
            self.buffer.drain(..self.at);
            self.at = 0;
            let failed = |error| Error::os(&error, &self.path);
            let mut file = std::fs::File::open(&self.path).map_err(failed)?;
            file.seek(SeekFrom::Start(self.offset)).map_err(failed)?;
            let read = file
                .take(RUN_BUFFER)
                .read_to_end(&mut self.buffer)
                .map_err(failed)?;
            if read == 0 {
                return Ok(None);
            }
            self.offset += read as u64;
        }
    }
}

/// Calls `each` with the key and text of every line of the sorted files, in key
/// order. A missing file is an empty one.
fn merge(paths: &[PathBuf], mut each: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
    let mut sources: Vec<Source> = paths
        .iter()
        .filter(|path| path.exists())
        .map(|path| Source {
            path: path.clone(),
            offset: 0,
            buffer: Vec::new(),
            at: 0,
        })
        .collect();
    let mut heap = BinaryHeap::new();
    for (index, source) in sources.iter_mut().enumerate() {
        if let Some(line) = source.line()? {
            heap.push(Reverse((line, index)));
        }
    }
    while let Some(Reverse((line, index))) = heap.pop() {
        let text = decode(&line)?.trim_end_matches('\n');
        let (key, text) = text.rsplit_once('\t').unwrap_or(("", text));
        each(key, text)?;
        if let Some(line) = sources[index].line()? {
            heap.push(Reverse((line, index)));
        }
    }
    Ok(())
}

/// One table of an output shard.
struct Table {
    directory: PathBuf,
    kind: u16,
    file: &'static str,
    /// The domain, or `compatibility`.
    domain: &'static str,
    runs: Vec<PathBuf>,
}

struct Packed {
    section_count: u32,
    fpk_bytes: usize,
    record_count: usize,
    jsonl_sha256: String,
    fpk_sha256: String,
}

/// Writes the JSONL and FPK2 files of a table from its sorted runs.
fn pack_table(
    validators: &Validators,
    table: &Table,
    block_target: u32,
    validate: bool,
) -> Result<Packed> {
    let shown = format!("{}/{}", table.directory.display(), table.file);
    let spec = validators
        .registry
        .get(&table.kind)
        .ok_or_else(|| Error::missing(&Value::Int(i128::from(table.kind))))?;
    let extractors = extractors_for_kind(i128::from(table.kind))?;
    let path = table.directory.join(format!("{}.jsonl", table.file));
    let failed = |error| Error::os(&error, &path);
    let mut jsonl = std::io::BufWriter::new(std::fs::File::create(&path).map_err(failed)?);
    let mut digest = Sha256::new();
    let mut records = Vec::new();
    let mut previous: Option<String> = None;
    merge(&table.runs, |key, text| {
        if previous.as_deref() == Some(key) {
            return Err(invalid(format!("{shown}: duplicate key {key}")));
        }
        previous = Some(key.to_owned());
        let line = format!("{text}\n");
        jsonl.write_all(line.as_bytes()).map_err(failed)?;
        digest.update(line.as_bytes());
        records.push(index_row(&extractors, text.to_owned())?);
        Ok(())
    })?;
    jsonl.flush().map_err(failed)?;
    let record_count = records.len();
    let data = pack_fpk2(table.kind, &records, &spec.index_specs(), block_target)?;
    drop(records);
    if validate {
        validate_fpk2_semantics(&data, table.kind, &extractors, &validators.registry)?;
    }
    write_file(&table.directory.join(format!("{}.fpk", table.file)), &data)?;
    let section_count = data
        .get(24..28)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| invalid(format!("{shown}: FPK2 header is too short")))?;
    Ok(Packed {
        section_count,
        fpk_bytes: data.len(),
        record_count,
        jsonl_sha256: hex(&digest.finalize()),
        fpk_sha256: sha256_hex(&data),
    })
}

/// A generation index file and its two digests.
struct Index {
    name: &'static str,
    record_count: usize,
    sha256: String,
    jcs_sha256: String,
}

impl Index {
    fn file_entry(&self) -> Value {
        Value::table([
            ("path", Value::str(self.name)),
            ("record_count", Value::Int(self.record_count as i128)),
            ("sha256", Value::str(self.sha256.as_str())),
        ])
    }
}

/// Writes a generation index file without holding it.
fn write_index(out: &Path, name: &'static str, runs: &[PathBuf]) -> Result<Index> {
    let path = out.join(name);
    let failed = |error| Error::os(&error, &path);
    let mut file = std::io::BufWriter::new(std::fs::File::create(&path).map_err(failed)?);
    let mut file_digest = Sha256::new();
    let mut jcs_digest = Sha256::new();
    jcs_digest.update(b"[");
    let mut record_count = 0;
    let mut previous: Option<String> = None;
    merge(runs, |key, text| {
        if previous.as_deref() == Some(key) {
            return Err(invalid(format!("{name}: duplicate key {key}")));
        }
        previous = Some(key.to_owned());
        let line = format!("{text}\n");
        file.write_all(line.as_bytes()).map_err(failed)?;
        file_digest.update(line.as_bytes());
        if record_count > 0 {
            jcs_digest.update(b",");
        }
        jcs_digest.update(text.as_bytes());
        record_count += 1;
        Ok(())
    })?;
    file.flush().map_err(failed)?;
    jcs_digest.update(b"]");
    Ok(Index {
        name,
        record_count,
        sha256: hex(&file_digest.finalize()),
        jcs_sha256: hex(&jcs_digest.finalize()),
    })
}

/// Runs `work` for `0..count` on `jobs` threads. `each` sees the results in
/// index order, and the first failure in that order is returned.
fn parallel<T: Send>(
    jobs: usize,
    count: usize,
    work: impl Fn(usize) -> Result<T> + Sync,
    mut each: impl FnMut(usize, T),
) -> Result<()> {
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        for _ in 0..jobs.min(count) {
            let sender = sender.clone();
            let (next, failed, work) = (&next, &failed, &work);
            scope.spawn(move || {
                while !failed.load(Ordering::Relaxed) {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= count {
                        break;
                    }
                    let result = work(index);
                    if result.is_err() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    if sender.send((index, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sender);
        let mut waiting = BTreeMap::new();
        let mut ready = 0;
        // Draining after a failure lets the workers finish.
        let mut first_error = None;
        for (index, result) in receiver {
            waiting.insert(index, result);
            while let Some(result) = waiting.remove(&ready) {
                match result {
                    Ok(value) if first_error.is_none() => each(ready, value),
                    Ok(_) => {}
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
                ready += 1;
            }
        }
        first_error.map_or(Ok(()), Err)
    })
}

/// The manifest of an output shard: the source manifest with its own tables.
fn shard_manifest(source: &Shard, tables: &BTreeMap<&str, &Packed>) -> Result<Value> {
    let entry = |domain: &str, kind: u16, file: &str| -> Result<Value> {
        let packed = tables
            .get(domain)
            .ok_or_else(|| invalid(format!("table {domain} was not built")))?;
        Ok(table_entry(
            kind,
            file,
            packed.record_count,
            &packed.jsonl_sha256,
            &packed.fpk_sha256,
        ))
    };
    let mut domains = Map::new();
    for (domain, kind, file) in DOMAIN_TABLES {
        domains.insert(domain.to_owned(), entry(domain, kind, file)?);
    }
    let mut manifest = source.manifest.clone();
    let fields = manifest.as_map_mut()?;
    fields.insert("domains".to_owned(), Value::Dict(domains));
    fields.insert(
        "compatibility".to_owned(),
        entry(COMPATIBILITY_FILE, COMPATIBILITY_KIND, COMPATIBILITY_FILE)?,
    );
    Ok(manifest)
}

/// Checks every output shard and that assembling them in one pass gives the
/// index of the streamed generation.
fn validate_output(
    run: &Run<'_>,
    out: &Path,
    manifest: &Value,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    let mut shards = Vec::new();
    for source in run.sources {
        let started = Instant::now();
        let name = name_of(&source.directory);
        shards.push(run.validators.load_shard(&out.join(&name))?);
        report(&format!(
            "  validated shard {name} in {:.1}s",
            started.elapsed().as_secs_f64()
        ));
    }
    let generation = run
        .validators
        .assemble_generation(&shards, &run.generation_id, true)?;
    for (field, what) in [
        ("entity_index_sha256", "entity index digest differs"),
        ("alias_index_sha256", "alias index digest differs"),
        ("shards", "shard metadata differs"),
    ] {
        if subscript(&generation.manifest, field)? != subscript(manifest, field)? {
            return Err(invalid(format!(
                "validation failed: {what} from one-pass assembly"
            )));
        }
    }
    report("  one-pass assemble_generation digests match the streamed generation");
    Ok(())
}

/// Builds a synthetic generation with the rules of the repository at `root`.
/// `report` receives the progress and the summary line by line.
pub fn build_scale_generation(
    root: &Path,
    options: &Options,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    if options.impls <= 0 {
        return Err(invalid("--impls must be positive"));
    }
    if options.jobs == 0 {
        return Err(invalid("max_workers must be greater than 0"));
    }
    if options.block_target < i64::from(MIN_BLOCK_TARGET) {
        return Err(invalid(format!(
            "block_target must be an integer >= {MIN_BLOCK_TARGET}"
        )));
    }
    // No row block can hold more than a table may.
    let block_target = u32::try_from(options.block_target).unwrap_or(u32::MAX);

    let started = Instant::now();
    let validators = Validators::load(root)?;
    let sources = load_sources(&validators, &options.source_root)?;
    let mut implementations = 0_u64;
    for record in sources.iter().flat_map(|source| &source.records) {
        implementations += u64::from(is_implementation(record)?);
    }
    if implementations == 0 {
        return Err(invalid("the shards have no function implementations"));
    }
    let replicas = options
        .impls
        .unsigned_abs()
        .div_ceil(implementations)
        .max(1);
    let generation_id = format!("synthetic/fkb-scale/zlib-x{replicas}/seed-{}", options.seed);
    let out = options
        .out
        .clone()
        .unwrap_or_else(|| default_out(root, options));
    if out.exists() {
        if !options.force {
            return Err(invalid(format!(
                "{} exists; pass --force to replace it",
                out.display()
            )));
        }
        remove_dir(&out)?;
    }
    let scratch = out.with_file_name(format!(".{}.tmp", name_of(&out)));
    if scratch.exists() {
        remove_dir(&scratch)?;
    }
    create_dir(&scratch)?;
    create_dir(&out)?;
    report(&format!(
        "replicas={replicas} impls/replica={implementations} target_impls={} out={}",
        replicas * implementations,
        out.display()
    ));

    let others = (replicas - 1).saturating_mul(implementations).max(1);
    let fraction = (PROBE_TARGET as f64 / others as f64).min(1.0);
    let replicas = usize::try_from(replicas).map_err(|_| invalid("too many replicas"))?;
    let per_chunk = options
        .replicas_per_chunk
        .filter(|per_chunk| *per_chunk > 0)
        .unwrap_or_else(|| replicas.div_ceil(options.jobs).clamp(1, 8));
    let run = Run {
        validators: &validators,
        sources: &sources,
        vocabulary: vocabulary(&sources)?,
        seed: options.seed,
        generation_id,
        probe_threshold: (fraction * f64::from(u32::MAX)) as u64,
        scratch,
    };
    // The first chunk is the shared records.
    let chunks: Vec<std::ops::Range<usize>> = std::iter::once(0..0)
        .chain(
            (0..replicas)
                .step_by(per_chunk)
                .map(|start| start..replicas.min(start.saturating_add(per_chunk))),
        )
        .collect();
    let mut counts = Counts::new();
    let every = (chunks.len() / 10).max(1);
    parallel(
        options.jobs,
        chunks.len(),
        |index| run.build_chunk(index, &chunks[index]),
        |index, chunk_counts| {
            add_counts(&mut counts, &chunk_counts);
            let done = index + 1;
            if done % every == 0 || done == chunks.len() {
                report(&format!(
                    "  chunks {done}/{} ({:.0}s)",
                    chunks.len(),
                    started.elapsed().as_secs_f64()
                ));
            }
        },
    )?;
    let replicate_seconds = started.elapsed().as_secs_f64();

    let chunk_directories: Vec<PathBuf> = (0..chunks.len())
        .map(|index| run.chunk_directory(index))
        .collect();
    let runs = |name: &str| -> Vec<PathBuf> {
        chunk_directories
            .iter()
            .map(|chunk| chunk.join(name))
            .collect()
    };
    let mut tables = Vec::new();
    for source in &sources {
        let shard_name = name_of(&source.directory);
        let directory = out.join(&shard_name);
        create_dir(&directory)?;
        let compatibility = (COMPATIBILITY_FILE, COMPATIBILITY_KIND, COMPATIBILITY_FILE);
        for (domain, kind, file) in DOMAIN_TABLES.into_iter().chain([compatibility]) {
            tables.push(Table {
                directory: directory.clone(),
                kind,
                file,
                domain,
                runs: runs(&format!("{shard_name}/{domain}.tsv")),
            });
        }
    }
    // The largest tables first, for the threads to finish together.
    tables.sort_by_cached_key(|table| {
        Reverse(
            table
                .runs
                .iter()
                .filter_map(|run| run.metadata().ok())
                .map(|metadata| metadata.len())
                .sum::<u64>(),
        )
    });
    let mut packed = Vec::with_capacity(tables.len());
    parallel(
        options.jobs,
        tables.len(),
        |index| pack_table(&validators, &tables[index], block_target, options.validate),
        |_, result| packed.push(result),
    )?;
    let pack_seconds = started.elapsed().as_secs_f64() - replicate_seconds;

    let mut by_name: BTreeMap<(&Path, &str), (&Table, &Packed)> = BTreeMap::new();
    for (table, result) in tables.iter().zip(&packed) {
        by_name.insert((table.directory.as_path(), table.domain), (table, result));
    }
    let limits = ResourceLimits::default();
    for (table, result) in by_name.values() {
        if result.section_count > limits.max_section_count
            || result.fpk_bytes > limits.max_file_bytes
        {
            report(&format!(
                "  warning: {}/{}.fpk has {} sections and {} bytes; the reference reader's \
                 default ResourceLimits will reject it",
                name_of(&table.directory),
                table.file,
                result.section_count,
                result.fpk_bytes
            ));
        }
    }
    // The first of the largest, shard by shard in the order the tables were
    // packed.
    let mut directories: Vec<&Path> = Vec::new();
    for table in &tables {
        if !directories.contains(&table.directory.as_path()) {
            directories.push(&table.directory);
        }
    }
    let mut largest: Option<(&Table, &Packed)> = None;
    for directory in directories {
        for (table, result) in tables.iter().zip(&packed) {
            if table.directory == directory
                && largest.is_none_or(|(_, best)| result.section_count > best.section_count)
            {
                largest = Some((table, result));
            }
        }
    }
    if let Some((table, result)) = largest {
        report(&format!(
            "  largest table: {}/{}.fpk sections={} bytes={}",
            name_of(&table.directory),
            table.file,
            result.section_count,
            result.fpk_bytes
        ));
    }

    let mut ordered: Vec<&Shard> = sources.iter().collect();
    ordered.sort_by(|left, right| left.dataset_id.cmp(&right.dataset_id));
    let mut shard_metadata = Vec::new();
    for source in ordered {
        let directory = out.join(name_of(&source.directory));
        let shard_tables: BTreeMap<&str, &Packed> = by_name
            .iter()
            .filter(|((shard, _), _)| *shard == directory)
            .map(|((_, domain), (_, result))| (*domain, *result))
            .collect();
        let manifest = shard_manifest(source, &shard_tables)?;
        let bytes = write_manifest(&directory.join("dataset.json"), &manifest)?;
        shard_metadata.push(shard_entry(&Shard {
            dataset_id: source.dataset_id.clone(),
            directory,
            manifest,
            manifest_sha256: sha256_hex(&bytes),
            records: Vec::new(),
            evidence: Vec::new(),
            compatibility_rows: Vec::new(),
            rows_by_domain: BTreeMap::new(),
        })?);
    }

    let entities = write_index(&out, "generation-entities.jsonl", &runs("entities.tsv"))?;
    let aliases = write_index(&out, "generation-aliases.jsonl", &runs("aliases.tsv"))?;
    counts.insert("shards".to_owned(), sources.len() as i128);
    counts.insert("entities_total".to_owned(), entities.record_count as i128);
    counts.insert("aliases_total".to_owned(), aliases.record_count as i128);
    let build_scoped = counts.get("entities_build_scoped").copied().unwrap_or(0);
    let manifest = Value::table([
        ("schema", Value::str(GENERATION_SCHEMA)),
        ("generation_id", Value::str(run.generation_id.as_str())),
        ("projection_schema", Value::str(PROJECTION_SCHEMA)),
        ("shards", Value::List(shard_metadata)),
        (
            "counts",
            Value::Dict(
                counts
                    .into_iter()
                    .map(|(name, count)| (name, Value::Int(count)))
                    .collect(),
            ),
        ),
        ("conflicts", Value::List(Vec::new())),
        (
            "entity_index_sha256",
            Value::str(entities.jcs_sha256.as_str()),
        ),
        (
            "alias_index_sha256",
            Value::str(aliases.jcs_sha256.as_str()),
        ),
        (
            "files",
            Value::table([
                ("entities", entities.file_entry()),
                ("aliases", aliases.file_entry()),
            ]),
        ),
    ]);
    write_manifest(&out.join("generation.json"), &manifest)?;

    let mut probes = Vec::new();
    merge(&runs("probes.tsv"), |_, text| {
        probes.push(text.to_owned());
        Ok(())
    })?;
    let document = format!(
        "{{\"function_bytes\": [{}], \"replicas\": {replicas}, \"schema\": {}, \"seed\": {}}}\n",
        probes.join(", "),
        quoted(PROBE_SCHEMA),
        options.seed
    );
    write_file(&out.join("bench-probes.json"), document.as_bytes())?;
    remove_dir(&run.scratch)?;
    report(&format!(
        "generation {}: entities={} aliases={} probes={} build_scoped={build_scoped} \
         replicate={replicate_seconds:.1}s pack={pack_seconds:.1}s total={:.1}s",
        run.generation_id,
        entities.record_count,
        aliases.record_count,
        probes.len(),
        started.elapsed().as_secs_f64()
    ));
    if options.validate {
        validate_output(&run, &out, &manifest, report)?;
    }
    Ok(())
}
