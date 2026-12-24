//! Read-path baseline benchmark for FPK2 shards and logical generations.
//!
//! A plain `harness = false` binary so that each measurement can run in its
//! own process. Retained RSS is sampled from inside, from `/proc` on Linux
//! and with `ps -o rss=` on macOS, where live heap bytes also come from
//! `heap <pid>` (no allocator hooks; the crate forbids `unsafe`). Peak RSS is
//! read from `/proc` on Linux and from outside on macOS, for example with
//! `/usr/bin/time -l`.
//!
//! The driver is `cargo xtask bench`; direct use:
//!
//! ```sh
//! cargo bench -p fission-kb --bench read_path -- open <generation-dir>
//! ```
//!
//! Modes (each prints one JSON object on stdout):
//!
//! - `noop`: process baseline.
//! - `open DIR`: `KnowledgeResolver::open` once.
//! - `generation DIR`: `GenerationReader::load` only.
//! - `shards DIR`: `ShardReader::load` for every shard, kept alive.
//! - `shards-jsonl-only DIR`: the JSONL half of every shard load (read,
//!   SHA-256, canonical parse, entity map), without the FPK2 half.
//! - `verified DIR`: `VerifiedGeneration::load`.
//! - `phases DIR [--repeat N]`: in-process time breakdown of the open path.
//! - `queries DIR [--budget-ms N] [--fpk3 IMAGE | --fpk3-bytes IMAGE]`: warm
//!   query latency after one open. With `--fpk3`, the queries sampled from
//!   `DIR` run against the FPK3 image of the same generation instead, as a
//!   `PagedFile` source with the default page cache; with `--fpk3-bytes`, as
//!   a `Bytes` source. `--page-cache-mib N` sets the `PagedFile` cache.
//! - `image-queries IMAGE PROBES [--budget-ms N] [--page-cache-mib N]`: the
//!   same queries on an image without its generation. The `scale_image`
//!   example writes both files.
//! - `cold-probes DIR` prints query inputs, and `cold IMAGE PROBES SCENARIO`
//!   opens the image in this process and runs them once each. Scenarios:
//!   `open`, `functions`, `misses`, `types`, `prototypes`, `aggregates` and
//!   `session`.
//! - `open-fpk3 IMAGE`: open an FPK3 image as a `PagedFile` source.
//! - `open-fpk3-bytes IMAGE`: read an FPK3 image into memory and open it as a
//!   `Bytes` source.
//!
//! FPK3 images are opened `Lazy` with their root pinned, as a consumer does
//! with the root from a verified release manifest; the bench takes the root
//! from the image's own header.
//!
//! Memory modes accept `--heap` to also report live malloc bytes after the
//! load, read with the macOS `heap` tool. Without a mode (plain
//! `cargo bench`), a short phase and query run uses the committed zlib
//! generation.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use fission_kb::canonical::{canonical_json, parse_canonical_json, sha256_hex};
use fission_kb::fpk2::Fpk2Reader;
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::generation::{
    GenerationManifest, GenerationReader, ShardReader, VerifiedGeneration,
};
use fission_kb::resolver::{FunctionFingerprint, KnowledgeResolver};
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_kb::trust::validate_trust_projection;
use serde_json::{json, Map, Value};

type BenchResult<T> = Result<T, Box<dyn std::error::Error>>;

const SAMPLE_SIZE: usize = 512;
const MAX_CALLS_PER_QUERY: usize = 200_000;

/// An FPK3 image opened `Lazy` with the root of its own header pinned.
fn open_fpk3(
    image: &Path,
    in_memory: bool,
    cache_mib: Option<u64>,
) -> BenchResult<KnowledgeResolver> {
    let header = {
        use std::io::Read as _;
        let mut header = [0; 128];
        std::fs::File::open(image)?.read_exact(&mut header)?;
        header
    };
    let mut options = OpenOptions::with_expected_root_hex(&sha256_hex(&header))?;
    if let Some(mib) = cache_mib {
        options.page_cache_bytes = mib * 1024 * 1024;
    }
    let reader = if in_memory {
        Fpk3Reader::from_bytes(std::fs::read(image)?, &options)?
    } else {
        Fpk3Reader::open_file(image, &options)?
    };
    Ok(KnowledgeResolver::from_fpk3(reader))
}

/// A `kB` value of `/proc/self/status`, on Linux.
fn status_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Resident set size of this process in KiB: `VmRSS` on Linux, where `ps` may
/// not be installed, and sampled with `ps` elsewhere.
fn rss_kib() -> Option<u64> {
    if let Some(kib) = status_kib("VmRSS:") {
        return Some(kib);
    }
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// Deterministic xorshift64* generator (no external RNG dependency).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        // Bound is small; modulo bias is irrelevant for benchmark sampling.
        (self.next() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 56) as u8).collect()
    }
}

fn sample<T: Clone>(items: &[T], count: usize, rng: &mut Rng) -> Vec<T> {
    if items.is_empty() {
        return Vec::new();
    }
    (0..count)
        .map(|_| items[rng.below(items.len())].clone())
        .collect()
}

fn shard_directories(directory: &Path) -> BenchResult<Vec<PathBuf>> {
    let manifest: GenerationManifest =
        serde_json::from_slice(&std::fs::read(directory.join("generation.json"))?)?;
    Ok(manifest
        .shards
        .iter()
        .map(|shard| directory.join(&shard.locator.path))
        .collect())
}

/// Live malloc bytes and allocation count of this process, read with the
/// macOS `heap` tool (`All zones: N nodes (B bytes)`). `None` elsewhere.
fn live_heap() -> Option<(u64, u64)> {
    let output = Command::new("heap")
        .arg(std::process::id().to_string())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.starts_with("All zones:") && line.ends_with("bytes)"))?;
    let mut numbers = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(str::parse::<u64>);
    let nodes = numbers.next()?.ok()?;
    let bytes = numbers.next()?.ok()?;
    Some((nodes, bytes))
}

fn memory_mode(mode: &str, directory: &Path, with_heap: bool) -> BenchResult<Value> {
    let rss_before = rss_kib();
    let started = Instant::now();
    let mut report = Map::new();
    // Keep the loaded structure alive until RSS has been sampled.
    let keep: Box<dyn std::any::Any> = match mode {
        "noop" => Box::new(()),
        "open" => {
            let resolver = KnowledgeResolver::open(directory)?;
            report.insert(
                "entities".into(),
                json!(resolver
                    .generation()
                    .map_or(0, |generation| generation.generation().entities().count())),
            );
            Box::new(resolver)
        }
        "open-fpk3" | "open-fpk3-bytes" => {
            let resolver = open_fpk3(directory, mode == "open-fpk3-bytes", None)?;
            let reader = resolver.fpk3().ok_or("an FPK3 resolver")?;
            report.insert("entities".into(), json!(reader.entity_count()));
            report.insert(
                "page_verifications".into(),
                json!(reader.page_verifications()),
            );
            Box::new(resolver)
        }
        "generation" => Box::new(GenerationReader::load(directory)?),
        "verified" => Box::new(VerifiedGeneration::load(directory)?),
        "shards" => {
            let mut shards = Vec::new();
            for shard_dir in shard_directories(directory)? {
                shards.push(ShardReader::load(&shard_dir)?);
            }
            Box::new(shards)
        }
        "shards-jsonl-only" => {
            let mut shards = Vec::new();
            for shard_dir in shard_directories(directory)? {
                shards.push(load_shard_jsonl_only(&shard_dir)?);
            }
            Box::new(shards)
        }
        other => return Err(format!("unknown mode {other:?}").into()),
    };
    let elapsed = started.elapsed();
    let rss_after = rss_kib();
    if with_heap {
        let heap = live_heap();
        report.insert(
            "live_heap_bytes".into(),
            json!(heap.map(|(_, bytes)| bytes)),
        );
        report.insert(
            "live_heap_allocations".into(),
            json!(heap.map(|(nodes, _)| nodes)),
        );
    }
    drop(keep);
    report.insert("mode".into(), json!(mode));
    report.insert("elapsed_ms".into(), json!(ms(elapsed)));
    report.insert("rss_before_kib".into(), json!(rss_before));
    report.insert("rss_after_kib".into(), json!(rss_after));
    Ok(Value::Object(report))
}

/// Canonical JSONL parse mirroring `generation.rs` (line copy + `Value`).
fn canonical_jsonl_rows(bytes: &[u8]) -> BenchResult<Vec<(String, Value)>> {
    let text = std::str::from_utf8(bytes)?;
    let mut rows = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        rows.push((line.to_owned(), parse_canonical_json(line.as_bytes())?));
    }
    Ok(rows)
}

/// Canonical JSONL parse mirroring `GenerationReader::load` (values only).
fn canonical_lines(bytes: &[u8]) -> BenchResult<Vec<Value>> {
    let text = std::str::from_utf8(bytes)?;
    let mut values = Vec::new();
    for line in text.split('\n') {
        if !line.is_empty() {
            values.push(parse_canonical_json(line.as_bytes())?);
        }
    }
    Ok(values)
}

/// The JSONL half of `ShardReader::load`: no FPK2 read, decode or compare.
fn load_shard_jsonl_only(directory: &Path) -> BenchResult<BTreeMap<String, Value>> {
    let manifest: Value = serde_json::from_slice(&std::fs::read(directory.join("dataset.json"))?)?;
    let mut records = BTreeMap::new();
    let domains = manifest["domains"]
        .as_object()
        .ok_or("dataset.json domains missing")?;
    for (domain, info) in domains {
        let jsonl = info["jsonl"].as_str().ok_or("domain jsonl missing")?;
        let bytes = std::fs::read(directory.join(jsonl))?;
        if sha256_hex(&bytes) != info["jsonl_sha256"].as_str().unwrap_or_default() {
            return Err(format!("{jsonl}: digest mismatch").into());
        }
        let rows = canonical_jsonl_rows(&bytes)?;
        if domain == "provenance" {
            continue;
        }
        for (_, value) in rows {
            let entity_id = value["entity_id"]
                .as_str()
                .ok_or("record missing entity_id")?
                .to_owned();
            records.insert(entity_id, value);
        }
    }
    Ok(records)
}

/// Accumulates named phase timings over repeats and reports medians.
#[derive(Default)]
struct Phases {
    samples: BTreeMap<String, Vec<f64>>,
}

impl Phases {
    fn add(&mut self, name: &str, duration: Duration) {
        self.samples
            .entry(name.to_owned())
            .or_default()
            .push(ms(duration));
    }

    fn time<T>(&mut self, name: &str, run: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let value = run();
        self.add(name, started.elapsed());
        value
    }

    fn medians(&self) -> Value {
        let mut out = Map::new();
        for (name, values) in &self.samples {
            // Per-table shard samples are reported summed per open instead.
            if name.starts_with("shards.") || name == "total.shard_reader_load_one" {
                continue;
            }
            let mut sorted = values.clone();
            sorted.sort_by(f64::total_cmp);
            out.insert(name.clone(), json!(sorted[sorted.len() / 2]));
        }
        Value::Object(out)
    }
}

/// One repeat of the open-path breakdown using the crate's public API.
fn phase_breakdown(directory: &Path, phases: &mut Phases) -> BenchResult<()> {
    // Logical generation: manifest, entity and alias index.
    let manifest_bytes = phases.time("generation.manifest_read", || {
        std::fs::read(directory.join("generation.json"))
    })?;
    let manifest: GenerationManifest = phases.time("generation.manifest_parse_sha256", || {
        black_box(sha256_hex(&manifest_bytes));
        serde_json::from_slice(&manifest_bytes)
    })?;
    for (label, file) in [
        ("entities", &manifest.files.entities.path),
        ("aliases", &manifest.files.aliases.path),
    ] {
        let bytes = phases.time(&format!("generation.{label}_read"), || {
            std::fs::read(directory.join(file))
        })?;
        phases.time(&format!("generation.{label}_sha256"), || {
            black_box(sha256_hex(&bytes))
        });
        let values = phases.time(&format!("generation.{label}_parse"), || {
            canonical_lines(&bytes)
        })?;
        let array = phases.time(&format!("generation.{label}_clone_for_jcs"), || {
            Value::Array(values.clone())
        });
        // `jcs_sha256` = canonical serialization followed by SHA-256.
        let canonical = phases.time(&format!("generation.{label}_jcs_serialize"), || {
            canonical_json(&array)
        })?;
        phases.time(&format!("generation.{label}_jcs_hash"), || {
            black_box(sha256_hex(canonical.as_bytes()))
        });
        drop(canonical);
        drop(array);
        if label == "entities" {
            phases.time("generation.entities_trust_projection", || {
                values.iter().try_for_each(validate_trust_projection)
            })?;
            // Return the map so it is dropped after the timer stops:
            // `GenerationReader::load` keeps it, so its drop is not part of load.
            let map = phases.time("generation.entities_map_clone_insert", || {
                let map: BTreeMap<String, Value> = values
                    .iter()
                    .map(|value| {
                        (
                            value["entity_id"].as_str().unwrap_or_default().to_owned(),
                            value.clone(),
                        )
                    })
                    .collect();
                black_box(map)
            });
            drop(map);
        }
    }
    let generation = phases.time("total.generation_reader_load", || {
        GenerationReader::load(directory)
    })?;
    drop(generation);

    // Physical shards: the same steps `ShardReader::load` performs per table.
    let mut shards = Vec::new();
    for shard_dir in shard_directories(directory)? {
        let dataset: Value =
            serde_json::from_slice(&std::fs::read(shard_dir.join("dataset.json"))?)?;
        let mut tables: Vec<Value> = dataset["domains"]
            .as_object()
            .map(|domains| domains.values().cloned().collect())
            .unwrap_or_default();
        if let Some(compatibility) = dataset.get("compatibility") {
            tables.push(compatibility.clone());
        }
        for info in &tables {
            let jsonl = info["jsonl"].as_str().ok_or("jsonl missing")?;
            let fpk = info["fpk"].as_str().ok_or("fpk missing")?;
            let jsonl_bytes =
                phases.time("shards.jsonl_read", || std::fs::read(shard_dir.join(jsonl)))?;
            phases.time("shards.jsonl_sha256", || {
                black_box(sha256_hex(&jsonl_bytes))
            });
            let rows = phases.time("shards.jsonl_parse", || canonical_jsonl_rows(&jsonl_bytes))?;
            let fpk_bytes =
                phases.time("shards.fpk_read", || std::fs::read(shard_dir.join(fpk)))?;
            phases.time("shards.fpk_sha256", || black_box(sha256_hex(&fpk_bytes)));
            let mut reader = phases.time("shards.fpk_open", || Fpk2Reader::open(&fpk_bytes))?;
            phases.time("shards.fpk_validate_deep", || reader.validate_deep())?;
            let decoded = phases.time("shards.fpk_collect_rows", || reader.collect_rows())?;
            phases.time("shards.fpk_rows_compare", || {
                black_box(
                    decoded.len() == rows.len()
                        && decoded
                            .iter()
                            .zip(&rows)
                            .all(|(left, (right, _))| left == right),
                )
            });
        }
    }
    for shard_dir in shard_directories(directory)? {
        let started = Instant::now();
        shards.push(ShardReader::load(&shard_dir)?);
        phases.add("total.shard_reader_load_one", started.elapsed());
    }
    drop(shards);

    let verified = phases.time("total.verified_generation_load", || {
        VerifiedGeneration::load(directory)
    })?;
    drop(verified);
    let resolver = phases.time("total.knowledge_resolver_open", || {
        KnowledgeResolver::open(directory)
    })?;
    drop(resolver);
    Ok(())
}

fn sum_phase_runs(phases: &Phases, name: &str, repeats: usize) -> Option<f64> {
    // Per-table/per-shard samples are accumulated; fold them back to one open.
    let values = phases.samples.get(name)?;
    let per_open = values.len() / repeats.max(1);
    let mut totals: Vec<f64> = values
        .chunks(per_open.max(1))
        .map(|chunk| chunk.iter().sum())
        .collect();
    totals.sort_by(f64::total_cmp);
    Some(totals[totals.len() / 2])
}

fn phases_mode(directory: &Path, repeats: usize) -> BenchResult<Value> {
    let mut phases = Phases::default();
    for _ in 0..repeats {
        phase_breakdown(directory, &mut phases)?;
    }
    let mut per_open = Map::new();
    for name in phases.samples.keys() {
        if name.starts_with("shards.") || name == "total.shard_reader_load_one" {
            let key = name.replace("total.shard_reader_load_one", "total.shard_reader_load_all");
            per_open.insert(key, json!(sum_phase_runs(&phases, name, repeats)));
        }
    }
    Ok(json!({
        "mode": "phases",
        "repeats": repeats,
        "median_ms": phases.medians(),
        "shards_summed_median_ms": per_open,
    }))
}

/// Index maps mirroring every field of `ResolverIndex` in `src/resolver.rs`.
/// The fields are only built, never read: the benchmark times construction.
#[derive(Default)]
#[allow(dead_code)]
struct IndexMaps {
    function_impls: Vec<String>,
    function_impls_by_size: BTreeMap<u64, Vec<String>>,
    structural_by_name: BTreeMap<String, Vec<String>>,
    aggregate_structural_ids: Vec<String>,
    layouts_by_type_ref: BTreeMap<String, Vec<String>>,
    semantic_by_symbol: BTreeMap<String, Vec<String>>,
    symbols_by_name: BTreeMap<String, Vec<String>>,
    toolchain_patterns: Vec<String>,
    runtime_observations: Vec<String>,
    function_bytes: BTreeMap<u64, ByteBucket>,
}

/// Sorted, merged `(start, len)` relocation intervals.
type Mask = Vec<(usize, usize)>;

/// Mirror of one size bucket of `ByteIdentificationIndex` in
/// `src/byte_identification.rs`.
#[derive(Default)]
#[allow(dead_code)]
struct ByteBucket {
    raw: BTreeMap<String, Vec<String>>,
    groups: BTreeMap<Mask, BTreeMap<String, Vec<String>>>,
}

/// Mirror of `canonical_mask` in `src/byte_identification.rs`: sorted,
/// merged `(start, len)` relocation intervals, or `None` if any relocation is
/// malformed, has zero width or extends past `size`.
fn relocation_mask(payload: &Value, size: u64) -> Option<Mask> {
    let size = usize::try_from(size).ok()?;
    let mut intervals = Vec::new();
    for relocation in payload["relocations"].as_array()? {
        let offset = usize::try_from(relocation["offset"].as_u64()?).ok()?;
        let width = usize::try_from(relocation["width"].as_u64()?).ok()?;
        let end = offset.checked_add(width)?;
        if width == 0 || end > size {
            return None;
        }
        intervals.push((offset, end));
    }
    intervals.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in intervals {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    Some(
        merged
            .into_iter()
            .map(|(start, end)| (start, end - start))
            .collect(),
    )
}

fn string_array(payload: &Value, field: &str) -> Vec<String> {
    payload[field]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The same loop as `ResolverIndex::build`, which is private.
fn index_build_equivalent(generation: &GenerationReader) -> IndexMaps {
    let mut index = IndexMaps::default();
    for (entity_id, entity) in generation.entities() {
        let payload = &entity["payload"];
        match (entity["domain"].as_str(), entity["record_kind"].as_str()) {
            (Some("function"), Some("implementation")) => {
                index.function_impls.push(entity_id.clone());
                if let Some(size) = payload["size"].as_u64() {
                    index
                        .function_impls_by_size
                        .entry(size)
                        .or_default()
                        .push(entity_id.clone());
                    let bucket = index.function_bytes.entry(size).or_default();
                    if let Some(code_sha) = payload["code_sha256"].as_str() {
                        bucket
                            .raw
                            .entry(code_sha.to_owned())
                            .or_default()
                            .push(entity_id.clone());
                    }
                    if let (Some(normalized), Some(mask)) = (
                        payload["normalized_code_sha256"].as_str(),
                        relocation_mask(payload, size),
                    ) {
                        bucket
                            .groups
                            .entry(mask)
                            .or_default()
                            .entry(normalized.to_owned())
                            .or_default()
                            .push(entity_id.clone());
                    }
                }
            }
            (Some("type"), Some("structural")) => {
                if payload.is_null() {
                    continue;
                }
                let kind = payload["kind"].as_str().unwrap_or_default().to_owned();
                let qualified_name = payload["qualified_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let mut names = string_array(payload, "names");
                if !qualified_name.is_empty() {
                    names.push(qualified_name);
                }
                names.sort();
                names.dedup();
                for name in names {
                    index
                        .structural_by_name
                        .entry(name)
                        .or_default()
                        .push(entity_id.clone());
                }
                if matches!(kind.as_str(), "struct" | "union") {
                    index.aggregate_structural_ids.push(entity_id.clone());
                }
            }
            (Some("type"), Some("layout")) => {
                if let Some(type_ref) = payload["type_ref"].as_str() {
                    index
                        .layouts_by_type_ref
                        .entry(type_ref.to_owned())
                        .or_default()
                        .push(entity_id.clone());
                }
            }
            (Some("semantic"), Some("record")) => {
                if let Some(symbol) = payload["symbol"].as_str() {
                    index
                        .semantic_by_symbol
                        .entry(symbol.to_owned())
                        .or_default()
                        .push(entity_id.clone());
                }
            }
            (Some("symbol"), Some("symbol")) => {
                if let Some(name) = payload["canonical_name"].as_str() {
                    index
                        .symbols_by_name
                        .entry(name.to_owned())
                        .or_default()
                        .push(entity_id.clone());
                }
            }
            (Some("pattern"), Some("rule")) => {
                if payload["pattern_kind"].as_str() == Some("toolchain-metadata") {
                    index.toolchain_patterns.push(entity_id.clone());
                }
            }
            (Some("runtime"), Some("observation")) => {
                index.runtime_observations.push(entity_id.clone());
            }
            _ => {}
        }
    }
    index.function_impls.sort();
    index.function_impls.dedup();
    for ids in index
        .function_impls_by_size
        .values_mut()
        .chain(index.structural_by_name.values_mut())
        .chain(index.layouts_by_type_ref.values_mut())
    {
        ids.sort();
        ids.dedup();
    }
    index
}

struct ImplInfo {
    size: u64,
    /// Canonical relocation mask, if the implementation can match by
    /// normalization.
    mask: Option<Mask>,
    code_sha256: Option<String>,
    normalized_code_sha256: Option<String>,
}

struct LatencyReport {
    /// The first call of every input, in nanoseconds.
    first_ns: Vec<u64>,
    calls: usize,
    hits: usize,
    total: Duration,
    samples_ns: Vec<u64>,
}

impl LatencyReport {
    fn to_json(&self, queries: usize) -> Value {
        let mut first = self.first_ns.clone();
        first.sort_unstable();
        let mut sorted = self.samples_ns.clone();
        sorted.sort_unstable();
        let pick = |q: f64| quantile_us(&sorted, q);
        let mean = if sorted.is_empty() {
            0.0
        } else {
            sorted.iter().sum::<u64>() as f64 / sorted.len() as f64
        };
        json!({
            "distinct_queries": queries,
            "calls": self.calls,
            "hit_calls": self.hits,
            "first_p50_us": quantile_us(&first, 0.50),
            "first_p95_us": quantile_us(&first, 0.95),
            "first_p99_us": quantile_us(&first, 0.99),
            "first_max_us": quantile_us(&first, 1.0),
            "p50_us": pick(0.50),
            "p95_us": pick(0.95),
            "p99_us": pick(0.99),
            "max_us": pick(1.0),
            "mean_us": mean / 1000.0,
            "throughput_per_s": self.calls as f64 / self.total.as_secs_f64().max(f64::EPSILON),
        })
    }
}

fn quantile_us(sorted_ns: &[u64], q: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let index = ((sorted_ns.len() as f64 - 1.0) * q).round() as usize;
    sorted_ns[index] as f64 / 1000.0
}

/// Whether every input of a query is expected to hit or to miss.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Hit,
    Miss,
}

/// Run `query` cyclically over `inputs` until the time budget is spent.
///
/// The warm-up pass is reported on its own (`first_*`). It checks every input
/// against `expect`, so a matching regression fails the run instead of making
/// it look faster.
fn measure<T>(
    name: &str,
    inputs: &[T],
    budget: Duration,
    expect: Expect,
    mut query: impl FnMut(&T) -> bool,
) -> BenchResult<LatencyReport> {
    let mut report = LatencyReport {
        first_ns: Vec::with_capacity(inputs.len()),
        calls: 0,
        hits: 0,
        total: Duration::ZERO,
        samples_ns: Vec::new(),
    };
    if inputs.is_empty() {
        return Ok(report);
    }
    // Warm-up pass: verify the expected outcome of every input.
    for (index, input) in inputs.iter().enumerate() {
        let call = Instant::now();
        let hit = black_box(query(input));
        report.first_ns.push(call.elapsed().as_nanos() as u64);
        if hit != (expect == Expect::Hit) {
            let wanted = if expect == Expect::Hit { "hit" } else { "miss" };
            return Err(format!("{name}: input {index} did not {wanted} during warm-up").into());
        }
    }
    let started = Instant::now();
    while report.calls < MAX_CALLS_PER_QUERY
        && (report.calls < inputs.len() || started.elapsed() < budget)
    {
        let input = &inputs[report.calls % inputs.len()];
        let call = Instant::now();
        let hit = query(input);
        report.samples_ns.push(call.elapsed().as_nanos() as u64);
        report.calls += 1;
        report.hits += usize::from(hit);
    }
    report.total = started.elapsed();
    Ok(report)
}

/// Inputs of the warm queries, one list per kind.
struct QueryInputs {
    fingerprints: Vec<FunctionFingerprint>,
    /// Code bytes and the implementation they must find.
    raw_probes: Vec<(Vec<u8>, String)>,
    /// The same with the relocated fields filled in, as after linking.
    linked_probes: Vec<(Vec<u8>, String)>,
    /// Unknown bytes at sizes that some implementation has.
    occupied_misses: Vec<Vec<u8>>,
    /// Unknown bytes at sizes that no implementation has.
    empty_misses: Vec<Vec<u8>>,
    types: Vec<String>,
    prototypes: Vec<String>,
    domains: DomainInputs,
}

/// Inputs of the queries beyond FunctionDB and TypeDB.
#[derive(Default)]
struct DomainInputs {
    /// Symbols with a SemanticDB record.
    semantic_symbols: Vec<String>,
    /// A section name and bytes that a toolchain rule matches.
    toolchain_hits: Vec<(String, Vec<u8>)>,
    /// Symbol names that a library owns.
    library_symbols: Vec<String>,
    /// Libraries with runtime observations.
    observed_libraries: Vec<String>,
}

/// A string field that names a library, at the top of an entity or among the
/// references of its payload.
fn library_ref(entity: &Value) -> Option<String> {
    entity["library_ref"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            string_array(&entity["payload"], "references")
                .into_iter()
                .find(|reference| reference.starts_with("library:"))
        })
}

/// Inputs that hit, taken from the records themselves.
fn domain_inputs(generation: &GenerationReader, rng: &mut Rng) -> DomainInputs {
    let mut inputs = DomainInputs::default();
    let mut observed = BTreeSet::new();
    for (_, entity) in generation.entities() {
        let payload = &entity["payload"];
        match (entity["domain"].as_str(), entity["record_kind"].as_str()) {
            (Some("semantic"), Some("record")) => {
                if let Some(symbol) = payload["symbol"].as_str() {
                    inputs.semantic_symbols.push(symbol.to_owned());
                }
            }
            (Some("pattern"), Some("rule"))
                if payload["pattern_kind"] == "toolchain-metadata"
                    && string_array(payload, "targets")
                        .iter()
                        .any(|target| target.starts_with("compiler:")) =>
            {
                if let (Some(section), Some(text)) = (
                    payload["section"].as_str(),
                    payload["match"]["text"].as_str(),
                ) {
                    let bytes = format!("\0{text}\0").into_bytes();
                    inputs.toolchain_hits.push((section.to_owned(), bytes));
                }
            }
            (Some("symbol"), Some("symbol")) => {
                if let (Some(name), Some(_)) =
                    (payload["canonical_name"].as_str(), library_ref(entity))
                {
                    inputs.library_symbols.push(name.to_owned());
                }
            }
            (Some("runtime"), Some("observation")) => {
                observed.extend(library_ref(entity));
            }
            _ => {}
        }
    }
    inputs.semantic_symbols = sample(&inputs.semantic_symbols, SAMPLE_SIZE, rng);
    inputs.library_symbols = sample(&inputs.library_symbols, SAMPLE_SIZE, rng);
    inputs.observed_libraries = observed.into_iter().collect();
    inputs
}

/// Measure the queries of the other domains, each with inputs that hit and
/// names that no record has.
fn run_domain_queries(
    resolver: &KnowledgeResolver,
    context: &ConsumerContext,
    inputs: &DomainInputs,
    budget: Duration,
    results: &mut Map<String, Value>,
) -> BenchResult<()> {
    let missing = |prefix: &str| -> Vec<String> {
        (0..SAMPLE_SIZE)
            .map(|index| format!("{prefix}fkb_bench_missing_{index}"))
            .collect()
    };
    let symbol_misses = missing("");
    let library_misses = missing("library:");
    let toolchain_misses: Vec<(String, Vec<u8>)> = missing("")
        .iter()
        .map(|name| {
            let section = inputs
                .toolchain_hits
                .first()
                .map_or(".comment", |(section, _)| section);
            (section.to_owned(), format!("\0{name}\0").into_bytes())
        })
        .collect();

    let semantics =
        |name: &String| black_box(resolver.resolve_semantics(name, context).unwrap()).is_some();
    let toolchain = |(section, bytes): &(String, Vec<u8>)| {
        !black_box(resolver.detect_toolchain(section, bytes, context).unwrap()).is_empty()
    };
    let library =
        |name: &String| black_box(resolver.library_membership(name, context).unwrap()).is_some();
    let observations = |name: &String| {
        !black_box(resolver.runtime_observations(name, context).unwrap()).is_empty()
    };
    let mut add = |name: &str, report: LatencyReport, queries: usize| {
        results.insert(name.to_owned(), report.to_json(queries));
    };
    for (name, inputs, expect) in [
        (
            "resolve_semantics_hit",
            &inputs.semantic_symbols,
            Expect::Hit,
        ),
        ("resolve_semantics_miss", &symbol_misses, Expect::Miss),
    ] {
        add(
            name,
            measure(name, inputs, budget, expect, semantics)?,
            inputs.len(),
        );
    }
    for (name, inputs, expect) in [
        ("detect_toolchain_hit", &inputs.toolchain_hits, Expect::Hit),
        ("detect_toolchain_miss", &toolchain_misses, Expect::Miss),
    ] {
        add(
            name,
            measure(name, inputs, budget, expect, toolchain)?,
            inputs.len(),
        );
    }
    for (name, inputs, expect) in [
        (
            "library_membership_hit",
            &inputs.library_symbols,
            Expect::Hit,
        ),
        ("library_membership_miss", &symbol_misses, Expect::Miss),
    ] {
        add(
            name,
            measure(name, inputs, budget, expect, library)?,
            inputs.len(),
        );
    }
    for (name, inputs, expect) in [
        (
            "runtime_observations_hit",
            &inputs.observed_libraries,
            Expect::Hit,
        ),
        ("runtime_observations_miss", &library_misses, Expect::Miss),
    ] {
        add(
            name,
            measure(name, inputs, budget, expect, observations)?,
            inputs.len(),
        );
    }
    Ok(())
}

/// Measure every kind of query; also returns the number of aggregates.
fn run_queries(
    resolver: &KnowledgeResolver,
    context: &ConsumerContext,
    inputs: &QueryInputs,
    budget: Duration,
) -> BenchResult<(Map<String, Value>, usize)> {
    let missing_types: Vec<String> = (0..SAMPLE_SIZE)
        .map(|index| format!("fkb_bench_missing_type_{index}"))
        .collect();
    // Digests that no implementation has, with the sizes that some have.
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let unknown: Vec<FunctionFingerprint> = inputs
        .fingerprints
        .iter()
        .map(|known| FunctionFingerprint {
            code_sha256: Some(sha256_hex(&rng.bytes(32))),
            normalized_code_sha256: Some(sha256_hex(&rng.bytes(32))),
            size: known.size,
            symbol: None,
        })
        .collect();
    let mut results = Map::new();
    let identify = |fingerprint: &FunctionFingerprint| {
        !black_box(resolver.identify_function(fingerprint, context).unwrap()).is_empty()
    };
    for (name, fingerprints, expect) in [
        ("identify_function_hit", &inputs.fingerprints, Expect::Hit),
        ("identify_function_miss", &unknown, Expect::Miss),
    ] {
        results.insert(
            name.into(),
            measure(name, fingerprints, budget, expect, identify)?.to_json(fingerprints.len()),
        );
    }
    results.insert(
        "identify_function_bytes_hit_raw".into(),
        measure(
            "identify_function_bytes_hit_raw",
            &inputs.raw_probes,
            budget,
            Expect::Hit,
            |(bytes, entity)| {
                let matches = resolver.identify_function_bytes(bytes, context).unwrap();
                black_box(&matches)
                    .iter()
                    .any(|found| found.entity_id == *entity)
            },
        )?
        .to_json(inputs.raw_probes.len()),
    );
    results.insert(
        "identify_function_bytes_hit_linked".into(),
        measure(
            "identify_function_bytes_hit_linked",
            &inputs.linked_probes,
            budget,
            Expect::Hit,
            |(bytes, entity)| {
                let matches = resolver.identify_function_bytes(bytes, context).unwrap();
                black_box(&matches)
                    .iter()
                    .any(|found| found.entity_id == *entity)
            },
        )?
        .to_json(inputs.linked_probes.len()),
    );
    results.insert(
        "identify_function_bytes_miss_occupied_bucket".into(),
        measure(
            "identify_function_bytes_miss_occupied_bucket",
            &inputs.occupied_misses,
            budget,
            Expect::Miss,
            |bytes| {
                !black_box(resolver.identify_function_bytes(bytes, context).unwrap()).is_empty()
            },
        )?
        .to_json(inputs.occupied_misses.len()),
    );
    results.insert(
        "identify_function_bytes_miss_empty_bucket".into(),
        measure(
            "identify_function_bytes_miss_empty_bucket",
            &inputs.empty_misses,
            budget,
            Expect::Miss,
            |bytes| {
                !black_box(resolver.identify_function_bytes(bytes, context).unwrap()).is_empty()
            },
        )?
        .to_json(inputs.empty_misses.len()),
    );
    results.insert(
        "resolve_type_hit".into(),
        measure(
            "resolve_type_hit",
            &inputs.types,
            budget,
            Expect::Hit,
            |name| black_box(resolver.resolve_type(name, context).unwrap()).is_some(),
        )?
        .to_json(inputs.types.len()),
    );
    results.insert(
        "resolve_type_miss".into(),
        measure(
            "resolve_type_miss",
            &missing_types,
            budget,
            Expect::Miss,
            |name| black_box(resolver.resolve_type(name, context).unwrap()).is_some(),
        )?
        .to_json(missing_types.len()),
    );
    results.insert(
        "resolve_prototype_hit".into(),
        measure(
            "resolve_prototype_hit",
            &inputs.prototypes,
            budget,
            Expect::Hit,
            |name| black_box(resolver.resolve_prototype(name, context).unwrap()).is_some(),
        )?
        .to_json(inputs.prototypes.len()),
    );
    results.insert(
        "resolve_prototype_miss".into(),
        measure(
            "resolve_prototype_miss",
            &missing_types,
            budget,
            Expect::Miss,
            |name| black_box(resolver.resolve_prototype(name, context).unwrap()).is_some(),
        )?
        .to_json(missing_types.len()),
    );
    run_domain_queries(resolver, context, &inputs.domains, budget, &mut results)?;
    let mut aggregate_count = 0;
    results.insert(
        "resolve_aggregates".into(),
        measure("resolve_aggregates", &[()], budget, Expect::Hit, |()| {
            let aggregates = resolver.resolve_aggregates(context).unwrap();
            aggregate_count = aggregates.len();
            !black_box(aggregates).is_empty()
        })?
        .to_json(1),
    );
    Ok((results, aggregate_count))
}

/// Warm queries on an image alone, for images too large to have a generation
/// directory. The inputs come from the probe file of the `scale_image` example.
fn image_queries_mode(
    image: &Path,
    probes: &Path,
    budget: Duration,
    cache_mib: Option<u64>,
) -> BenchResult<Value> {
    let probes: Value = serde_json::from_slice(&std::fs::read(probes)?)?;
    let context = ConsumerContext::new("c", TargetContext::from_value(&probes["target"])?);
    let list = |name: &str| probes[name].as_array().cloned().unwrap_or_default();
    let names = |name: &str| -> Vec<String> {
        let names = list(name);
        names
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let functions = list("functions");
    let sizes: BTreeSet<u64> = list("sizes").iter().filter_map(Value::as_u64).collect();
    let byte_probes = |field: &str| -> BenchResult<Vec<(Vec<u8>, String)>> {
        functions
            .iter()
            .filter_map(|probe| Some((probe[field].as_str()?, probe["entity_id"].as_str()?)))
            .map(|(bytes, entity)| Ok((decode_hex(bytes)?, entity.to_owned())))
            .collect()
    };
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let inputs = QueryInputs {
        fingerprints: functions.iter().map(fingerprint).collect(),
        raw_probes: byte_probes("raw_hex")?,
        linked_probes: byte_probes("linked_hex")?,
        occupied_misses: functions
            .iter()
            .filter_map(|probe| probe["size"].as_u64())
            // Among a million functions, a few random bytes can be a real one.
            .filter(|size| *size >= 16)
            .map(|size| rng.bytes(size as usize))
            .collect(),
        empty_misses: empty_misses(&sizes, &mut rng),
        types: names("types"),
        prototypes: names("prototypes"),
        // The probe file has no records of the other domains, so only their
        // misses are measured.
        domains: DomainInputs::default(),
    };

    let started = Instant::now();
    let resolver = open_fpk3(image, false, cache_mib)?;
    let open_ms = ms(started.elapsed());
    let (results, aggregate_count) = run_queries(&resolver, &context, &inputs, budget)?;
    Ok(json!({
        "mode": "image-queries",
        "open_ms": open_ms,
        "budget_ms": ms(budget),
        "aggregates_returned": aggregate_count,
        "page_verifications": resolver.fpk3().map(Fpk3Reader::page_verifications),
        "disk_reads": resolver.fpk3().map(Fpk3Reader::disk_reads),
        "rss_kib": rss_kib(),
        "queries": results,
    }))
}

/// Random bytes at sizes that no implementation has.
fn empty_misses(sizes: &BTreeSet<u64>, rng: &mut Rng) -> Vec<Vec<u8>> {
    let largest = sizes.last().copied().unwrap_or(0);
    (1..=largest + SAMPLE_SIZE as u64 + 1)
        .filter(|size| !sizes.contains(size))
        .take(SAMPLE_SIZE)
        .map(|size| rng.bytes(size as usize))
        .collect()
}

/// The fingerprint of an entry in a probe file.
fn fingerprint(function: &Value) -> FunctionFingerprint {
    let digest = |field: &str| function[field].as_str().map(str::to_owned);
    FunctionFingerprint {
        code_sha256: digest("code_sha256"),
        normalized_code_sha256: digest("normalized_code_sha256"),
        size: function["size"].as_u64(),
        symbol: None,
    }
}

fn queries_mode(
    directory: &Path,
    budget: Duration,
    image: Option<(&Path, bool)>,
    cache_mib: Option<u64>,
) -> BenchResult<Value> {
    let started = Instant::now();
    let jsonl = KnowledgeResolver::open(directory)?;
    let jsonl_open_ms = ms(started.elapsed());
    let fpk3 = match image {
        Some((image, in_memory)) => {
            let started = Instant::now();
            let resolver = open_fpk3(image, in_memory, cache_mib)?;
            let backend = if in_memory {
                "fpk3-bytes"
            } else {
                "fpk3-paged"
            };
            Some((resolver, ms(started.elapsed()), backend))
        }
        None => None,
    };
    // Queries are sampled from the generation and run on `resolver`.
    let (resolver, open_ms, backend) = match &fpk3 {
        Some((resolver, open_ms, backend)) => (resolver, *open_ms, *backend),
        None => (&jsonl, jsonl_open_ms, "jsonl"),
    };
    let generation = jsonl
        .generation()
        .ok_or("the resolver was opened from a generation directory")?
        .generation();
    // `ResolverIndex::build` is private; time the same loop over the same
    // entities (median of 5) to isolate the index-build share of open.
    let mut index_runs: Vec<f64> = (0..5)
        .map(|_| {
            let started = Instant::now();
            let index = black_box(index_build_equivalent(generation));
            let elapsed = ms(started.elapsed());
            drop(index);
            elapsed
        })
        .collect();
    index_runs.sort_by(f64::total_cmp);
    let index_build_ms = index_runs[index_runs.len() / 2];

    let mut impls = Vec::new();
    let mut type_names = Vec::new();
    let mut prototype_names = Vec::new();
    let mut target = None;
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for (_, entity) in generation.entities() {
        let domain = entity["domain"].as_str().unwrap_or_default();
        let record_kind = entity["record_kind"].as_str().unwrap_or_default();
        *kinds.entry(format!("{domain}/{record_kind}")).or_default() += 1;
        let payload = &entity["payload"];
        match (domain, record_kind) {
            ("function", "implementation") => {
                if target.is_none() {
                    target = Some(TargetContext::from_value(
                        &entity["applicability"]["targets"][0],
                    )?);
                }
                if let Some(size) = payload["size"].as_u64() {
                    impls.push(ImplInfo {
                        size,
                        mask: payload["normalized_code_sha256"]
                            .as_str()
                            .and_then(|_| relocation_mask(payload, size)),
                        code_sha256: payload["code_sha256"].as_str().map(str::to_owned),
                        normalized_code_sha256: payload["normalized_code_sha256"]
                            .as_str()
                            .map(str::to_owned),
                    });
                }
            }
            ("type", "structural") => {
                if let Some(name) = payload["qualified_name"].as_str() {
                    if payload["kind"] == "prototype" {
                        prototype_names.push(name.to_owned());
                    } else {
                        type_names.push(name.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    let context = ConsumerContext::new("c", target.ok_or("no function implementations")?);

    // Size-bucket occupancy as seen by identify_function(_bytes).
    let mut buckets: BTreeMap<u64, usize> = BTreeMap::new();
    for info in &impls {
        *buckets.entry(info.size).or_default() += 1;
    }
    let max_bucket = buckets.values().copied().max().unwrap_or(0);
    let weighted_bucket = if impls.is_empty() {
        0.0
    } else {
        buckets.values().map(|n| (n * n) as f64).sum::<f64>() / impls.len() as f64
    };
    let sizes: BTreeSet<u64> = buckets.keys().copied().collect();
    // Distinct relocation masks per size (`M_n`). An occupied-bucket miss
    // hashes the input once for the raw digest, plus:
    // - per-candidate scan: once per candidate with a valid mask;
    // - mask groups (FPK3 spec, section 10.2): once per distinct non-empty
    //   mask, because an empty mask reuses the raw digest.
    // Misses are sampled by implementation, so means are weighted by
    // implementation.
    let mut masks: BTreeMap<u64, BTreeSet<&Mask>> = BTreeMap::new();
    let mut normalizable: BTreeMap<u64, usize> = BTreeMap::new();
    for info in &impls {
        let entry = masks.entry(info.size).or_default();
        if let Some(mask) = &info.mask {
            entry.insert(mask);
            *normalizable.entry(info.size).or_default() += 1;
        }
    }
    let max_masks = masks.values().map(BTreeSet::len).max().unwrap_or(0);
    let weighted_mean = |count: &dyn Fn(u64) -> usize| {
        if impls.is_empty() {
            0.0
        } else {
            buckets
                .iter()
                .map(|(size, members)| (members * count(*size)) as f64)
                .sum::<f64>()
                / impls.len() as f64
        }
    };
    let weighted_masks = weighted_mean(&|size| masks.get(&size).map_or(0, BTreeSet::len));
    let scan_hashes =
        1.0 + weighted_mean(&|size| normalizable.get(&size).copied().unwrap_or_default());
    let group_hashes = 1.0
        + weighted_mean(&|size| {
            masks
                .get(&size)
                .map_or(0, |set| set.iter().filter(|mask| !mask.is_empty()).count())
        });

    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let impl_indexes: Vec<usize> = (0..impls.len()).collect();
    let sampled_impls = sample(&impl_indexes, SAMPLE_SIZE, &mut rng);
    let fingerprints: Vec<FunctionFingerprint> = sampled_impls
        .iter()
        .map(|&index| FunctionFingerprint {
            code_sha256: impls[index].code_sha256.clone(),
            normalized_code_sha256: impls[index].normalized_code_sha256.clone(),
            size: Some(impls[index].size),
            symbol: None,
        })
        .collect();
    let occupied_misses: Vec<Vec<u8>> = sampled_impls
        .iter()
        .map(|&index| rng.bytes(impls[index].size as usize))
        .collect();
    let empty_misses = empty_misses(&sizes, &mut rng);
    let sampled_types = sample(&type_names, SAMPLE_SIZE, &mut rng);
    let sampled_prototypes = sample(&prototype_names, SAMPLE_SIZE, &mut rng);

    // Synthetic generations carry byte probes for byte-level hits.
    let mut raw_probes = Vec::new();
    let mut linked_probes = Vec::new();
    let probes_path = directory.join("bench-probes.json");
    if probes_path.exists() {
        let probes: Value = serde_json::from_slice(&std::fs::read(&probes_path)?)?;
        for probe in probes["function_bytes"].as_array().into_iter().flatten() {
            let entity_id = probe["entity_id"].as_str().unwrap_or_default().to_owned();
            let raw = decode_hex(probe["raw_hex"].as_str().unwrap_or_default())?;
            raw_probes.push((raw, entity_id.clone()));
            if probe["has_relocations"].as_bool() == Some(true) {
                let linked = decode_hex(probe["linked_hex"].as_str().unwrap_or_default())?;
                linked_probes.push((linked, entity_id));
            }
        }
    }

    let inputs = QueryInputs {
        fingerprints,
        raw_probes,
        linked_probes,
        occupied_misses,
        empty_misses,
        types: sampled_types,
        prototypes: sampled_prototypes,
        // After the other samples, which keep their inputs.
        domains: domain_inputs(generation, &mut rng),
    };
    let (results, aggregate_count) = run_queries(resolver, &context, &inputs, budget)?;

    Ok(json!({
        "mode": "queries",
        "backend": backend,
        "open_ms": open_ms,
        "index_build_equivalent_ms": index_build_ms,
        "budget_ms": ms(budget),
        "entity_kinds": kinds,
        "function_impls": impls.len(),
        "size_buckets": {
            "distinct_sizes": buckets.len(),
            "max_bucket": max_bucket,
            "mean_bucket": if buckets.is_empty() { 0.0 } else { impls.len() as f64 / buckets.len() as f64 },
            "impl_weighted_mean_bucket": weighted_bucket,
            "max_masks": max_masks,
            "impl_weighted_mean_masks": weighted_masks,
        },
        "hashes_per_occupied_miss": {
            "per_candidate_scan": scan_hashes,
            "mask_groups": group_hashes,
        },
        "aggregates_returned": aggregate_count,
        "byte_probes": {"raw": inputs.raw_probes.len(), "linked": inputs.linked_probes.len()},
        "queries": results,
    }))
}

/// Distinct query inputs for `cold`, drawn from a loaded generation.
///
/// They are written to a file first, so that a cold process only opens the
/// image and never touches the generation.
fn cold_probes_mode(directory: &Path) -> BenchResult<Value> {
    let resolver = KnowledgeResolver::open(directory)?;
    let generation = resolver
        .generation()
        .ok_or("a generation directory")?
        .generation();
    let mut target = Value::Null;
    let (mut functions, mut types, mut prototypes) = (Vec::new(), Vec::new(), Vec::new());
    for (_, entity) in generation.entities() {
        let payload = &entity["payload"];
        match (entity["domain"].as_str(), entity["record_kind"].as_str()) {
            (Some("function"), Some("implementation")) => {
                target = entity["applicability"]["targets"][0].clone();
                functions.push(json!({
                    "code_sha256": payload["code_sha256"],
                    "normalized_code_sha256": payload["normalized_code_sha256"],
                    "size": payload["size"],
                }));
            }
            (Some("type"), Some("structural")) => {
                let names = if payload["kind"] == "prototype" {
                    &mut prototypes
                } else {
                    &mut types
                };
                names.push(payload["qualified_name"].clone());
            }
            _ => {}
        }
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut shuffled = |mut items: Vec<Value>| {
        for index in (1..items.len()).rev() {
            items.swap(index, rng.below(index + 1));
        }
        items.truncate(1000);
        items
    };
    Ok(json!({
        "target": target,
        "functions": shuffled(functions),
        "types": shuffled(types),
        "prototypes": shuffled(prototypes),
    }))
}

/// One scenario in this fresh process: open the image, then run distinct
/// queries, recording the time since start at the 1st, 10th, 100th, ... one.
///
/// Whether the disk is cold is up to the caller; `cargo xtask bench` hands
/// this mode a copy that the operating system has not cached.
fn cold_mode(
    image: &Path,
    probes: &Path,
    scenario: &str,
    cache_mib: Option<u64>,
) -> BenchResult<Value> {
    let probes: Value = serde_json::from_slice(&std::fs::read(probes)?)?;
    let context = ConsumerContext::new("c", TargetContext::from_value(&probes["target"])?);
    let list = |name: &str| probes[name].as_array().cloned().unwrap_or_default();
    let fingerprints: Vec<FunctionFingerprint> =
        list("functions").iter().map(fingerprint).collect();
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    // Bytes that no implementation has, at sizes that some have.
    let misses: Vec<Vec<u8>> = fingerprints
        .iter()
        .map(|function| rng.bytes(function.size.unwrap_or(16) as usize))
        .collect();
    let names: Vec<String> = list(if scenario == "prototypes" {
        "prototypes"
    } else {
        "types"
    })
    .iter()
    .filter_map(Value::as_str)
    .map(str::to_owned)
    .collect();

    let started = Instant::now();
    let resolver = open_fpk3(image, false, cache_mib)?;
    let open_ms = ms(started.elapsed());
    let mut checkpoints = Map::new();
    let mut mark = |done: usize, last: bool| {
        if last || [1, 10, 100].contains(&done) {
            checkpoints.insert(done.to_string(), json!(ms(started.elapsed())));
        }
    };
    let queries = match scenario {
        "open" => 0,
        "functions" => {
            for (index, fingerprint) in fingerprints.iter().enumerate() {
                if resolver
                    .identify_function(fingerprint, &context)?
                    .is_empty()
                {
                    return Err("a function probe did not match".into());
                }
                mark(index + 1, index + 1 == fingerprints.len());
            }
            fingerprints.len()
        }
        "misses" => {
            for (index, bytes) in misses.iter().enumerate() {
                black_box(resolver.identify_function_bytes(bytes, &context)?);
                mark(index + 1, index + 1 == misses.len());
            }
            misses.len()
        }
        "types" | "prototypes" => {
            for (index, name) in names.iter().enumerate() {
                if resolver.resolve_type(name, &context)?.is_none() {
                    return Err("a type probe did not match".into());
                }
                mark(index + 1, index + 1 == names.len());
            }
            names.len()
        }
        "aggregates" => {
            black_box(resolver.resolve_aggregates(&context)?);
            mark(1, true);
            1
        }
        // What a decompiler does with one binary: look every function up,
        // find a tenth of them, type those, and load the aggregates.
        "session" => {
            black_box(resolver.resolve_aggregates(&context)?);
            for (index, bytes) in misses.iter().enumerate() {
                black_box(resolver.identify_function_bytes(bytes, &context)?);
                if index % 10 == 0 {
                    for found in resolver.identify_function(&fingerprints[index], &context)? {
                        if let Some(name) = found.symbol_name.as_deref() {
                            black_box(resolver.resolve_prototype(name, &context)?);
                        }
                    }
                }
            }
            mark(1, true);
            1
        }
        _ => return Err(usage().into()),
    };
    let total_ms = ms(started.elapsed());
    Ok(json!({
        "mode": "cold",
        "scenario": scenario,
        "open_ms": open_ms,
        "queries": queries,
        "elapsed_ms_after": checkpoints,
        "total_ms": total_ms,
        "page_verifications": resolver.fpk3().map(Fpk3Reader::page_verifications),
        "disk_reads": resolver.fpk3().map(Fpk3Reader::disk_reads),
        "rss_kib": rss_kib(),
    }))
}

fn decode_hex(text: &str) -> BenchResult<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).map_err(Into::into))
        .collect()
}

fn usage() -> String {
    "usage: read_path <noop|open|open-fpk3|open-fpk3-bytes|generation|shards|shards-jsonl-only|\
     verified|phases|queries|image-queries|cold-probes|cold> [DIR|IMAGE] [PROBES SCENARIO] [--repeat N] [--budget-ms N] \
     [--fpk3 IMAGE | --fpk3-bytes IMAGE] [--page-cache-mib N] [--heap]"
        .to_owned()
}

/// Committed real zlib generation, used when `cargo bench` runs without a mode.
fn committed_generation() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn run() -> BenchResult<Value> {
    // `cargo bench` appends `--bench`; ignore it.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--bench")
        .collect();
    let Some(mode) = args.first().map(String::as_str) else {
        // Plain `cargo bench`: quick phase and query run on the committed data.
        let directory = committed_generation();
        return Ok(json!({
            "generation": directory,
            "phases": phases_mode(&directory, 3)?,
            "queries": queries_mode(&directory, Duration::from_millis(200), None, None)?,
        }));
    };
    let option = |name: &str, default: u64| -> BenchResult<u64> {
        match args.iter().position(|arg| arg == name) {
            Some(index) => Ok(args.get(index + 1).ok_or_else(usage)?.parse()?),
            None => Ok(default),
        }
    };
    if mode == "noop" {
        return memory_mode(mode, Path::new("."), args.iter().any(|arg| arg == "--heap"));
    }
    let directory = PathBuf::from(args.get(1).ok_or_else(usage)?);
    let cache_mib = if args.iter().any(|arg| arg == "--page-cache-mib") {
        Some(option("--page-cache-mib", 0)?)
    } else {
        None
    };
    match mode {
        "cold-probes" => cold_probes_mode(&directory),
        "cold" => cold_mode(
            &directory,
            Path::new(args.get(2).ok_or_else(usage)?),
            args.get(3).ok_or_else(usage)?,
            cache_mib,
        ),
        "image-queries" => image_queries_mode(
            &directory,
            Path::new(args.get(2).ok_or_else(usage)?),
            Duration::from_millis(option("--budget-ms", 1000)?),
            cache_mib,
        ),
        "phases" => phases_mode(&directory, option("--repeat", 5)? as usize),
        "queries" => {
            let image = |flag: &str| {
                args.iter()
                    .position(|arg| arg == flag)
                    .map(|index| args.get(index + 1).map(PathBuf::from).ok_or_else(usage))
                    .transpose()
            };
            let image = match (image("--fpk3")?, image("--fpk3-bytes")?) {
                (Some(path), None) => Some((path, false)),
                (None, Some(path)) => Some((path, true)),
                (None, None) => None,
                (Some(_), Some(_)) => return Err(usage().into()),
            };
            queries_mode(
                &directory,
                Duration::from_millis(option("--budget-ms", 1000)?),
                image
                    .as_ref()
                    .map(|(path, in_memory)| (path.as_path(), *in_memory)),
                cache_mib,
            )
        }
        _ => memory_mode(mode, &directory, args.iter().any(|arg| arg == "--heap")),
    }
}

fn main() {
    // Peak resident set size, on Linux. Elsewhere it is read from outside.
    match run().map(|mut report| {
        report["peak_rss_kib"] = json!(status_kib("VmHWM:"));
        report
    }) {
        Ok(report) => println!("{report}"),
        Err(error) => {
            eprintln!("read_path: {error}");
            std::process::exit(1);
        }
    }
}
