//! Builds a synthetic FPK3 image of any size for FKB-PERF-08.
//!
//! ```sh
//! cargo run --release --features writer --example scale_image -- \
//!   --replicas 2387 --out 1m.fpk3 --probes 1m.json
//! ```
//!
//! `tools/build_scale_generation.py` writes a whole generation: at a million
//! implementations that is about 75 GB, and verifying it takes far more
//! memory than a laptop has. This tool applies the same rules to the merged
//! entities of the committed zlib generation and feeds the records straight
//! to [`ImageBuilder`]. The images it makes differ from the ones built from
//! such a generation in one way only: digests of whole records (content,
//! claims, records and attestations) are derived from the original digest
//! instead of being recomputed. No query checks them.
//!
//! `--relocations scattered` also moves the relocations of every copy, so
//! that relocation masks are not shared between copies. That is the worst
//! case for the lookup by bytes; the default, `cloned`, is the best case.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::sync_channel;

use fission_kb::canonical::sha256_hex;
use fission_kb::fpk3::writer::{
    ImageBuilder, ImageSource, PreparedRecord, ScratchSpace, ShardSource, WriterOptions,
};
use fission_kb::resolver::identifies_by_bytes;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "usage: scale_image --replicas N --out IMAGE --probes FILE [--seed N] \
                     [--relocations cloned|scattered] [--threads N]";
const REPLICATED_DOMAINS: [&str; 4] = ["function", "type", "symbol", "semantic"];
const ENTITY_PREFIXES: [&str; 6] = [
    "fndef:",
    "fnimpl:",
    "fninst:",
    "symbol:",
    "typedef:",
    "typelayout:",
];
/// References to objects that every copy shares keep their text.
const SHARED_PREFIXES: [&str; 9] = [
    "evidence:",
    "attestation:",
    "build:",
    "library:",
    "compiler:",
    "abi:",
    "runtime:",
    "observation:",
    "pattern:",
];
/// Digests of whole records, which differ between copies.
const RECORD_DIGESTS: [&str; 3] = ["claim_sha256", "record_sha256", "content_sha256"];
/// Queries of each kind in the probe file.
const PROBES: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Relocations {
    Cloned,
    Scattered,
}

struct Options {
    replicas: u32,
    seed: u64,
    relocations: Relocations,
    threads: usize,
}

/// The committed generation, split into what is copied and what is not.
struct Source {
    generation_id: String,
    shards: Vec<ShardSource>,
    replicated: Vec<Value>,
    shared: Vec<String>,
    /// `(dataset, legacy id, target)`.
    aliases: Vec<[String; 3]>,
    /// Identifiers that a copy renames.
    vocabulary: HashSet<String>,
    target: Value,
}

fn text(value: &Value) -> Result<String> {
    Ok(value.as_str().ok_or("a string is missing")?.to_owned())
}

fn is_word(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

/// C identifiers in `text`, as byte ranges.
fn tokens(text: &str) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let bytes = text.as_bytes();
    let mut next = 0;
    std::iter::from_fn(move || {
        while next < bytes.len() && (!is_word(bytes[next]) || bytes[next].is_ascii_digit()) {
            next += 1;
        }
        let start = next;
        while next < bytes.len() && is_word(bytes[next]) {
            next += 1;
        }
        (start < next).then_some(start..next)
    })
}

impl Source {
    fn load(directory: &Path) -> Result<Self> {
        let read = |name: &str| std::fs::read_to_string(directory.join(name));
        let manifest: Value = serde_json::from_str(&read("generation.json")?)?;
        let shards = manifest["shards"]
            .as_array()
            .ok_or("the generation has no shards")?
            .iter()
            .map(|shard| {
                Ok(ShardSource {
                    dataset_id: text(&shard["dataset_id"])?,
                    manifest_sha256: text(&shard["manifest_sha256"])?,
                    locator: shard["locator"].clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut source = Self {
            generation_id: text(&manifest["generation_id"])?,
            shards,
            replicated: Vec::new(),
            shared: Vec::new(),
            aliases: Vec::new(),
            vocabulary: HashSet::new(),
            target: Value::Null,
        };
        for line in read("generation-entities.jsonl")?.lines() {
            let record: Value = serde_json::from_str(line)?;
            let domain = record["domain"].as_str().unwrap_or_default();
            if !REPLICATED_DOMAINS.contains(&domain) {
                source.shared.push(line.to_owned());
                continue;
            }
            let payload = &record["payload"];
            let names = payload["names"].as_array().into_iter().flatten();
            let fields = ["qualified_name", "canonical_name", "mangled", "symbol"];
            for name in names.chain(fields.iter().map(|field| &payload[field])) {
                let name = name.as_str().unwrap_or_default();
                let names = tokens(name).filter(|token| token.len() >= 3);
                source
                    .vocabulary
                    .extend(names.map(|token| name[token].to_owned()));
            }
            if is_implementation(&record) {
                source.target = record["applicability"]["targets"][0].clone();
            }
            source.replicated.push(record);
        }
        for line in read("generation-aliases.jsonl")?.lines() {
            let alias: Value = serde_json::from_str(line)?;
            source.aliases.push([
                text(&alias["dataset_id"])?,
                text(&alias["legacy_id"])?,
                text(&alias["target_ref"])?,
            ]);
        }
        Ok(source)
    }
}

fn is_implementation(record: &Value) -> bool {
    record["domain"] == "function" && record["record_kind"] == "implementation"
}

/// Rewrites records for one copy. Copy 0 is the original.
struct Rewriter<'a> {
    vocabulary: &'a HashSet<String>,
    seed: u64,
    replica: u32,
    memo: HashMap<(String, bool), String>,
}

impl<'a> Rewriter<'a> {
    fn new(vocabulary: &'a HashSet<String>, seed: u64, replica: u32) -> Self {
        Self {
            vocabulary,
            seed,
            replica,
            memo: HashMap::new(),
        }
    }

    fn hex(&self, old: &str) -> String {
        sha256_hex(format!("fkb-scale:{}:{}:{old}", self.seed, self.replica).as_bytes())
    }

    fn rename(&self, text: &str) -> String {
        let mut renamed = String::with_capacity(text.len() + 8);
        let mut copied = 0;
        for token in tokens(text) {
            if self.vocabulary.contains(&text[token.clone()]) {
                renamed.push_str(&text[copied..token.end]);
                renamed.push_str("_r");
                renamed.push_str(&self.replica.to_string());
                copied = token.end;
            }
        }
        renamed.push_str(&text[copied..]);
        renamed
    }

    fn string(&mut self, text: &str, rename: bool) -> String {
        let key = (text.to_owned(), rename);
        if let Some(known) = self.memo.get(&key) {
            return known.clone();
        }
        let owned = |prefixes: &[&str]| prefixes.iter().any(|prefix| text.starts_with(prefix));
        let result = match text.rsplit_once(":sha256:") {
            Some((name, old))
                if old.len() == 64
                    && (owned(&ENTITY_PREFIXES) || text.starts_with("attestation:")) =>
            {
                format!("{name}:sha256:{}", self.hex(old))
            }
            _ if text.starts_with("semantic:") || (rename && !owned(&SHARED_PREFIXES)) => {
                self.rename(text)
            }
            _ => text.to_owned(),
        };
        self.memo.insert(key, result.clone());
        result
    }

    fn value(&mut self, value: &Value, rename: bool) -> Value {
        match value {
            Value::String(text) => Value::String(self.string(text, rename)),
            Value::Array(items) => {
                let sorted = items
                    .windows(2)
                    .all(|pair| matches!((pair[0].as_str(), pair[1].as_str()), (Some(a), Some(b)) if a < b));
                let mut items: Vec<Value> =
                    items.iter().map(|item| self.value(item, rename)).collect();
                if sorted {
                    items.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
                }
                Value::Array(items)
            }
            Value::Object(fields) => Value::Object(self.fields(fields, rename)),
            other => other.clone(),
        }
    }

    fn fields(&mut self, fields: &Map<String, Value>, rename: bool) -> Map<String, Value> {
        fields
            .iter()
            .map(|(key, value)| {
                let value = match value {
                    Value::String(old) if RECORD_DIGESTS.contains(&key.as_str()) => {
                        Value::String(self.hex(old))
                    }
                    // Citations and source locations keep their text.
                    value => {
                        let rename = rename && !matches!(key.as_str(), "evidence" | "source");
                        self.value(value, rename)
                    }
                };
                // Semantic claims key their attestations by fact reference.
                let key = if key.starts_with("semantic:") {
                    self.string(key, false)
                } else {
                    key.clone()
                };
                (key, value)
            })
            .collect()
    }

    /// A copy of `record` and, for an implementation, its code.
    fn record(&mut self, record: &Value, relocations: Relocations) -> (Value, Option<Code>) {
        let mut copy = Map::new();
        for (key, value) in record.as_object().into_iter().flatten() {
            let value = match value {
                Value::String(old) if RECORD_DIGESTS.contains(&key.as_str()) => {
                    Value::String(self.hex(old))
                }
                value => self.value(value, matches!(key.as_str(), "payload" | "legacy_ids")),
            };
            copy.insert(key.clone(), value);
        }
        let mut copy = Value::Object(copy);
        let code = is_implementation(record)
            .then(|| Code::attach(&mut copy, record, self.seed, relocations))
            .flatten();
        (copy, code)
    }
}

/// The synthetic code of one implementation.
struct Code {
    raw: Vec<u8>,
    linked: Vec<u8>,
    has_relocations: bool,
}

fn pseudo_random(label: &str, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 32);
    for counter in 0.. {
        if bytes.len() >= len {
            break;
        }
        bytes.extend_from_slice(&Sha256::digest(format!("{label}{counter}")));
    }
    bytes.truncate(len);
    bytes
}

fn relocation_ranges(payload: &Value) -> Vec<std::ops::Range<usize>> {
    let field = |relocation: &Value, name: &str| relocation[name].as_u64().map(|n| n as usize);
    payload["relocations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|relocation| {
            let start = field(relocation, "offset")?;
            Some(start..start + field(relocation, "width")?)
        })
        .collect()
}

impl Code {
    /// Give `copy` code bytes of its own and record their digests.
    fn attach(
        copy: &mut Value,
        original: &Value,
        seed: u64,
        relocations: Relocations,
    ) -> Option<Self> {
        let entity_id = copy["entity_id"].as_str()?.to_owned();
        let payload = &mut copy["payload"];
        let size = payload["size"].as_u64().filter(|size| *size > 0)? as usize;
        if relocations == Relocations::Scattered {
            scatter(
                payload,
                size,
                &format!("fkb-scale-reloc:{seed}:{entity_id}:"),
            );
        }
        let ranges = relocation_ranges(payload);
        let mut raw = pseudo_random(&format!("fkb-scale-code:{seed}:{entity_id}:"), size);
        let mut normalized = raw.clone();
        for range in &ranges {
            normalized[range.clone()].fill(0);
        }
        let mut linked = normalized.clone();
        for range in &ranges {
            for (index, byte) in linked[range.clone()].iter_mut().enumerate() {
                *byte = 0xa5_u8.wrapping_add(index as u8);
            }
        }
        let digests = &original["payload"];
        if digests["code_sha256"] == digests["normalized_code_sha256"] {
            // Bytes of an object file: the linker has not filled them in yet.
            raw.clone_from(&normalized);
        }
        for (field, bytes) in [
            ("code_sha256", &raw),
            ("normalized_code_sha256", &normalized),
        ] {
            if payload.get(field).is_some() {
                payload[field] = Value::String(sha256_hex(bytes));
            }
        }
        if payload.get("normalized_code_sample").is_some() {
            payload["normalized_code_sample"] = json!(sample(&raw, &ranges));
        }
        Some(Self {
            raw,
            linked,
            has_relocations: !ranges.is_empty(),
        })
    }
}

/// `normalized_code_sample` of `code` (`tools/build_functiondb.py`).
fn sample(code: &[u8], relocated: &[std::ops::Range<usize>]) -> String {
    let mut kept = Vec::with_capacity(code.len());
    let mut position = 0;
    for (start, end) in mask(relocated.to_vec()) {
        kept.extend_from_slice(&code[position..start as usize]);
        position = end as usize;
    }
    kept.extend_from_slice(&code[position..]);
    if kept.len() > 8 {
        kept = (0..8)
            .map(|index| kept[(2 * index + 1) * kept.len() / 16])
            .collect();
    }
    kept.resize(8, 0);
    hex(&kept)
}

/// Move every relocation to a pseudo-random offset.
fn scatter(payload: &mut Value, size: usize, label: &str) {
    let Some(relocations) = payload["relocations"].as_array_mut() else {
        return;
    };
    let random = pseudo_random(label, relocations.len() * 8);
    for (relocation, random) in relocations.iter_mut().zip(random.chunks_exact(8)) {
        let width = relocation["width"].as_u64().unwrap_or(0);
        let random = random
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        relocation["offset"] = json!(random % (size as u64 + 1 - width));
    }
    relocations.sort_by_key(|relocation| relocation["offset"].as_u64());
}

/// Which `(copy, record)` pairs end up in the probe file.
fn pick_probes(records: &[usize], options: &Options, label: &str) -> HashSet<(u32, usize)> {
    // Copy 0 has no known code bytes, so probes come from the others.
    let first = u32::from(options.replicas > 1);
    let copies = u64::from(options.replicas - first);
    let population = copies * records.len() as u64;
    let mut picked = HashSet::new();
    let wanted = population.min(PROBES as u64) as usize;
    for counter in 0_u64.. {
        if picked.len() >= wanted {
            break;
        }
        let digest = Sha256::digest(format!(
            "fkb-scale-probe:{label}:{}:{counter}",
            options.seed
        ));
        let random = digest[..8]
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        let index = random % population;
        let record = records[(index % records.len() as u64) as usize];
        picked.insert((first + (index / records.len() as u64) as u32, record));
    }
    picked
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Everything one copy contributes.
#[derive(Default)]
struct Copy {
    records: Vec<PreparedRecord>,
    aliases: Vec<[String; 3]>,
    probes: Vec<(&'static str, Value)>,
    /// Size and relocations of each implementation.
    masks: Vec<(u64, Vec<(u32, u32)>)>,
}

struct Plan<'a> {
    source: &'a Source,
    options: &'a Options,
    samples: BTreeMap<&'static str, HashSet<(u32, usize)>>,
}

/// The kind of query a record can answer, if any.
fn probe_kind(record: &Value) -> Option<&'static str> {
    if is_implementation(record) {
        // A lookup of too little code could not hit.
        let payload = &record["payload"];
        let size = payload["size"].as_u64()?;
        let masked = mask(relocation_ranges(payload))
            .iter()
            .map(|(start, end)| u64::from(end - start))
            .sum();
        return identifies_by_bytes(size, masked).then_some("functions");
    }
    if record["domain"] != "type" || record["record_kind"] != "structural" {
        return None;
    }
    record["payload"]["qualified_name"].as_str()?;
    Some(if record["payload"]["kind"] == "prototype" {
        "prototypes"
    } else {
        "types"
    })
}

impl<'a> Plan<'a> {
    fn new(source: &'a Source, options: &'a Options) -> Self {
        let mut kinds: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
        for (index, record) in source.replicated.iter().enumerate() {
            if let Some(kind) = probe_kind(record) {
                kinds.entry(kind).or_default().push(index);
            }
        }
        let samples = kinds
            .into_iter()
            .map(|(kind, records)| (kind, pick_probes(&records, options, kind)))
            .collect();
        Self {
            source,
            options,
            samples,
        }
    }

    fn copy(&self, replica: u32) -> Result<Copy> {
        let mut copy = Copy::default();
        let mut rewriter = Rewriter::new(&self.source.vocabulary, self.options.seed, replica);
        for (index, original) in self.source.replicated.iter().enumerate() {
            let (record, code) = if replica == 0 {
                (original.clone(), None)
            } else {
                rewriter.record(original, self.options.relocations)
            };
            copy.records.push(PreparedRecord::new(&record)?);
            let payload = &record["payload"];
            if is_implementation(&record) {
                copy.masks.push((
                    payload["size"].as_u64().unwrap_or(0),
                    mask(relocation_ranges(payload)),
                ));
            }
            let kind =
                probe_kind(&record).filter(|kind| self.samples[kind].contains(&(replica, index)));
            if let Some(kind) = kind {
                let probe = if kind == "functions" {
                    json!({
                        "entity_id": record["entity_id"],
                        "code_sha256": payload["code_sha256"],
                        "normalized_code_sha256": payload["normalized_code_sha256"],
                        "size": payload["size"],
                        "raw_hex": code.as_ref().map(|code| hex(&code.raw)),
                        "linked_hex": code
                            .as_ref()
                            .filter(|code| code.has_relocations)
                            .map(|code| hex(&code.linked)),
                    })
                } else {
                    payload["qualified_name"].clone()
                };
                copy.probes.push((kind, probe));
            }
        }
        for [dataset, legacy_id, target] in &self.source.aliases {
            copy.aliases.push(if replica == 0 {
                [dataset.clone(), legacy_id.clone(), target.clone()]
            } else {
                [
                    dataset.clone(),
                    rewriter.string(legacy_id, true),
                    rewriter.string(target, true),
                ]
            });
        }
        Ok(copy)
    }
}

/// Merged `(start, end)` ranges.
fn mask(mut ranges: Vec<std::ops::Range<usize>>) -> Vec<(u32, u32)> {
    ranges.sort_by_key(|range| (range.start, range.end));
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for range in ranges {
        let (start, end) = (range.start as u32, range.end as u32);
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Implementations and distinct masks of each function size.
type MasksBySize = BTreeMap<u64, (u64, BTreeSet<Vec<(u32, u32)>>)>;

/// How many candidates and distinct non-empty masks an implementation's size
/// has: what a lookup by bytes faces.
fn mask_report(masks: &MasksBySize) -> Value {
    let mut per_implementation: Vec<(u64, u64)> = masks
        .values()
        .map(|(count, masks)| {
            let distinct = masks.iter().filter(|mask| !mask.is_empty()).count();
            (distinct as u64, *count)
        })
        .collect();
    per_implementation.sort_unstable();
    let total: u64 = per_implementation.iter().map(|(_, count)| count).sum();
    let quantile = |q: f64| {
        let rank = (total.saturating_sub(1) as f64 * q).round() as u64;
        let mut seen = 0;
        per_implementation
            .iter()
            .find(|(_, count)| {
                seen += count;
                seen > rank
            })
            .map_or(0, |(distinct, _)| *distinct)
    };
    let mean = |value: &dyn Fn(u64, u64) -> u64| {
        let sum: u64 = per_implementation
            .iter()
            .map(|(distinct, count)| value(*distinct, *count) * count)
            .sum();
        sum as f64 / total.max(1) as f64
    };
    json!({
        "implementations": total,
        "sizes": masks.len(),
        "candidates_mean": mean(&|_, count| count),
        "candidates_max": masks.values().map(|(count, _)| count).max(),
        "masks_mean": mean(&|distinct, _| distinct),
        "masks_p50": quantile(0.5),
        "masks_p90": quantile(0.9),
        "masks_p99": quantile(0.99),
        "masks_max": quantile(1.0),
    })
}

/// Build the image; returns the probes and a report.
fn build<W: std::io::Write + std::io::Seek>(
    source: &Source,
    options: &Options,
    scratch: &ScratchSpace,
    out: &mut W,
) -> Result<(Value, Value)> {
    let plan = Plan::new(source, options);
    let mut builder = ImageBuilder::new(&WriterOptions::default(), scratch)?;
    for line in &source.shared {
        builder.add(PreparedRecord::new(&serde_json::from_str(line)?)?)?;
    }
    let mut probes: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut masks = MasksBySize::new();
    let next = AtomicU32::new(0);
    std::thread::scope(|scope| -> Result<()> {
        let (sender, receiver) = sync_channel(options.threads);
        for _ in 0..options.threads {
            let (sender, plan, next) = (sender.clone(), &plan, &next);
            scope.spawn(move || loop {
                let replica = next.fetch_add(1, Ordering::Relaxed);
                // Sending fails once the builder has given up.
                if replica >= options.replicas || sender.send(plan.copy(replica)).is_err() {
                    break;
                }
            });
        }
        drop(sender);
        for copy in receiver {
            let copy = copy?;
            for record in copy.records {
                builder.add(record)?;
            }
            for [dataset, legacy_id, target] in &copy.aliases {
                builder.alias(dataset, legacy_id, target)?;
            }
            for (kind, probe) in copy.probes {
                probes.entry(kind).or_default().push(probe);
            }
            for (size, mask) in copy.masks {
                let entry = masks.entry(size).or_default();
                entry.0 += 1;
                entry.1.insert(mask);
            }
        }
        Ok(())
    })?;
    // Copies arrive in any order.
    for (kind, probes) in &mut probes {
        probes.sort_by_cached_key(|probe| sha256_hex(format!("{kind}:{probe}").as_bytes()));
    }
    let relocations = match options.relocations {
        Relocations::Cloned => "cloned",
        Relocations::Scattered => "scattered",
    };
    let generation_id = format!(
        "synthetic/fkb-scale/{}/x{}/seed-{}/{relocations}",
        source.generation_id, options.replicas, options.seed
    );
    // There is no generation on disk; these only have to be digests.
    let digest = |name: &str| sha256_hex(format!("{generation_id}:{name}").as_bytes());
    let root = builder.finish(
        &ImageSource {
            generation_manifest_sha256: digest("manifest"),
            entity_index_sha256: digest("entities"),
            alias_index_sha256: digest("aliases"),
            shards: source.shards.clone(),
            generation_id,
        },
        out,
    )?;
    let sizes: Vec<u64> = masks.keys().copied().collect();
    let probes = json!({
        "target": source.target,
        "functions": probes.remove("functions"),
        "types": probes.remove("types"),
        "prototypes": probes.remove("prototypes"),
        "sizes": sizes,
    });
    let report = json!({
        "root_sha256": hex(&root),
        "replicas": options.replicas,
        "relocations": relocations,
        "masks": mask_report(&masks),
    });
    Ok((probes, report))
}

fn committed_generation() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn main() -> Result<()> {
    let mut options = Options {
        replicas: 0,
        seed: 1,
        relocations: Relocations::Cloned,
        threads: std::thread::available_parallelism()?.get().min(8),
    };
    let (mut image, mut probes) = (None, None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match (flag.as_str(), value.as_str()) {
            ("--replicas", value) => options.replicas = value.parse()?,
            ("--seed", value) => options.seed = value.parse()?,
            ("--threads", value) => options.threads = value.parse::<usize>()?.max(1),
            ("--relocations", "cloned") => options.relocations = Relocations::Cloned,
            ("--relocations", "scattered") => options.relocations = Relocations::Scattered,
            ("--out", value) => image = Some(PathBuf::from(value)),
            ("--probes", value) => probes = Some(PathBuf::from(value)),
            _ => return Err(USAGE.into()),
        }
    }
    let (Some(image), Some(probes_path)) = (image, probes) else {
        return Err(USAGE.into());
    };
    if options.replicas == 0 {
        return Err(USAGE.into());
    }
    let directory = image.parent().filter(|path| !path.as_os_str().is_empty());
    let scratch = ScratchSpace::Directory(directory.unwrap_or(Path::new(".")).to_owned());
    let source = Source::load(&committed_generation())?;
    let mut out = std::fs::File::create(&image)?;
    let (probes, mut report) = build(&source, &options, &scratch, &mut out)?;
    report["bytes"] = json!(out.metadata()?.len());
    std::fs::write(&probes_path, format!("{probes}\n"))?;
    println!("{report}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_kb::fpk3::deep::{validate_deep, Limits};
    use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
    use fission_kb::resolver::KnowledgeResolver;
    use fission_kb::target::{ConsumerContext, TargetContext};

    #[test]
    fn only_known_identifiers_are_renamed() {
        let vocabulary = HashSet::from(["deflate".to_owned()]);
        let mut rewriter = Rewriter::new(&vocabulary, 1, 7);
        for (old, new) in [
            ("deflate", "deflate_r7"),
            (
                "int (deflate *, deflateInit)",
                "int (deflate_r7 *, deflateInit)",
            ),
            ("library:deflate", "library:deflate"),
        ] {
            assert_eq!(rewriter.string(old, true), new);
        }
        assert_eq!(rewriter.string("deflate", false), "deflate");
        assert_eq!(
            rewriter.string("semantic:deflate", false),
            "semantic:deflate_r7"
        );
        let id = format!("fndef:zlib:sha256:{}", "ab".repeat(32));
        let expected = sha256_hex(format!("fkb-scale:1:7:{}", "ab".repeat(32)).as_bytes());
        assert_eq!(
            rewriter.string(&id, false),
            format!("fndef:zlib:sha256:{expected}")
        );
    }

    #[test]
    fn entity_ids_in_object_keys_are_renamed() {
        let vocabulary = HashSet::from(["deflate".to_owned()]);
        let mut rewriter = Rewriter::new(&vocabulary, 1, 7);
        let refs = json!({"semantic:deflate#effects.free": [], "deflate": []});
        assert_eq!(
            rewriter.value(&refs, true),
            json!({"semantic:deflate_r7#effects.free": [], "deflate": []})
        );
    }

    #[test]
    fn a_scaled_image_is_valid_and_answers_its_probes() {
        let source = Source::load(&committed_generation()).unwrap();
        for relocations in [Relocations::Cloned, Relocations::Scattered] {
            let options = Options {
                replicas: 3,
                seed: 1,
                relocations,
                threads: 2,
            };
            let mut image = std::io::Cursor::new(Vec::new());
            let (probes, report) =
                build(&source, &options, &ScratchSpace::Memory, &mut image).unwrap();
            let image = image.into_inner();
            let deep = validate_deep(&image, &Limits::default()).unwrap();
            assert_eq!(
                deep.entity_count,
                (source.shared.len() + 3 * source.replicated.len()) as u64
            );
            assert_eq!(report["masks"]["implementations"], 3 * 419);

            let root = OpenOptions::with_expected_root_hex(&deep.root_sha256_hex()).unwrap();
            let reader = Fpk3Reader::from_bytes(image, &root).unwrap();
            let resolver = KnowledgeResolver::from_fpk3(reader);
            let target = TargetContext::from_value(&probes["target"]).unwrap();
            let context = ConsumerContext::new("c", target);
            let bytes = |value: &Value| -> Vec<u8> {
                let text = value.as_str().unwrap();
                (0..text.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                    .collect()
            };
            let functions = probes["functions"].as_array().unwrap();
            let identifiable = source
                .replicated
                .iter()
                .filter(|record| probe_kind(record) == Some("functions"))
                .count();
            assert!(identifiable < 419);
            assert_eq!(functions.len(), 2 * identifiable);
            for probe in functions.iter().step_by(20) {
                for code in ["raw_hex", "linked_hex"] {
                    if probe[code].is_null() {
                        continue;
                    }
                    let found = resolver
                        .identify_function_bytes(&bytes(&probe[code]), &context)
                        .unwrap();
                    assert!(found
                        .iter()
                        .any(|found| probe["entity_id"] == found.entity_id));
                }
            }
            for name in probes["prototypes"].as_array().unwrap().iter().step_by(20) {
                let name = name.as_str().unwrap();
                assert!(resolver
                    .resolve_prototype(name, &context)
                    .unwrap()
                    .is_some());
            }
        }
    }
}
