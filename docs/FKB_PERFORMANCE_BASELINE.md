# FKB read-path performance baseline (FKB-PERF-00)

Status: baseline measurement of the current FPK2/generation read path, taken
before any format change. Nothing in the reader, the resolver or the on-disk
format was changed to produce these numbers.

## 1. Scope

The measured path is the one Fission uses today:
`KnowledgeResolver::open(dir)` →
`VerifiedGeneration::load` → `GenerationReader::load` (manifest, whole
`generation-entities.jsonl`/`generation-aliases.jsonl` into
`BTreeMap<String, Value>`) + `ShardReader::load` for every shard (whole JSONL
**and** whole FPK2 per domain, deep FPK2 validation, row-by-row equality,
`records: BTreeMap<String, Value>`) + cross-verification of logical entities
against shard claims → `ResolverIndex::build`. Warm queries are
`identify_function`, `identify_function_bytes`, `resolve_type`,
`resolve_prototype` and `resolve_aggregates`.

FPK2's lazy block loading and 32 MiB LRU are exercised only inside
`ShardReader::load`, which immediately decodes every block
(`validate_deep` + `collect_rows`); no query reads FPK2.

## 2. Method

### 2.1 Inputs

| Dataset | Source | Function impls | Entities | Aliases | Shards |
|---|---|---:|---:|---:|---:|
| zlib | committed `datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0` | 419 | 1,763 | 984 | 3 |
| 10k | synthetic, 24 replicas | 10,056 | 41,967 | 23,616 | 3 |
| 30k | synthetic, 72 replicas | 30,168 | 125,871 | 70,848 | 3 |
| 60k | synthetic, 143 replicas | 59,917 | 249,979 | 140,712 | 3 |

The baseline was taken on the zlib generation committed at `a86605f`
(1,763 entities, 146 SemanticDB facts). Later commits added SemanticDB facts
and one PatternDB record (1,764 entities, 1,406 facts); the numbers below were
not re-measured on that generation.

Synthetic generations come from `cargo xtask build-scale-generation`
(deterministic, `--seed 1`, output under the gitignored `target/fkb-scale/`):

- Replica 0 is the committed zlib records byte for byte. Replica `k >= 1`
  clones every function/type/symbol/semantic record of each of the three real
  shards, rewrites every entity-id hash as `sha256("fkb-scale:<seed>:<k>:" +
  old_hash)`, suffixes zlib identifiers with `_r<k>` (names, legacy ids,
  semantic ids, type strings) and gives each function implementation fresh
  pseudo-random code bytes of the original size (relocation ranges zeroed, as
  in the committed object-file hashes). Record shapes, field distributions,
  sizes, relocations, sharing across O0/O2/Os and per-record evidence are
  therefore exactly the real zlib ones.
- Library, compiler/build, runtime, pattern and evidence rows are shared and
  unchanged.
- Every replicated record is re-sealed with the producer code path
  (`kb::zlib::Sealer::seal`: reference normalization, provenance
  derivation, a new test attestation, trust materialization, claim/record
  hashes; function implementations now get no attestation, since no check runs
  on synthetic ones, but the numbers below were taken when they did); semantic
  fact claim hashes and fact trust are recomputed as in
  the zlib builder. Each replica is assembled with
  `assemble_generation`; sorted per-replica outputs are merged
  into the shard JSONL/FPK2 tables (packed with `pack_fpk2`, the producer
  `block_target=4096` and the registry index extractors) and the generation
  index files.
- Validity: every synthetic generation is accepted by
  `KnowledgeResolver::open` (all digests, canonical form, trust projections and
  cross-shard checks pass). The 10k generation was additionally run with
  `--validate`: full `load_shard` on all three shards
  (envelope, provenance/attestation, trust recomputation, reference closure,
  legacy aliases, FPK2 semantics) and a one-pass `assemble_generation` whose
  entity/alias index digests and shard metadata equal the streamed output.
  `rust/fission-data/tests/kb/scale.rs` covers the per-record path.
- `bench-probes.json` (not referenced by any manifest) lists the synthetic
  code bytes of ~1,000 sampled implementations, raw and with relocation
  ranges filled ("linked"), for byte-level identification hits.

Known synthetic bias: cloning keeps the 270 distinct zlib function sizes, so
size-bucket occupancy grows exactly linearly with the replica count
(section 4.3).

### 2.2 Measurements

`benchmarks/fkb_read_path.py` (since replaced by `cargo xtask bench`, see
[section 2.4](#24-reproduce)) built `rust/fission-kb/benches/read_path.rs`
(`harness = false`, bench profile = release) once and runs it per dataset:

- **Memory/time modes**, each in a fresh process, 3 runs (median time, max
  peak): `generation` (`GenerationReader::load` only), `shards`
  (`ShardReader::load` for all shards), `shards-jsonl-only` (the JSONL half of
  the shard load — read, SHA-256, canonical parse, entity map — with no FPK2
  read/decode/compare; domain tables only, the compatibility table, ~2% of
  the shard JSONL bytes, is skipped), `verified` (`VerifiedGeneration::load`) and `open`
  (`KnowledgeResolver::open`).
  - Peak RSS and peak memory footprint: `/usr/bin/time -l` (macOS). The crate
    has `unsafe_code = "forbid"` on all targets, so no counting global
    allocator is possible; memory is measured from outside the process.
  - RSS after load: `ps -o rss= -p <pid>` from inside the process.
  - Live heap after load: one extra run per mode in which the binary runs the
    macOS `heap <pid>` tool on itself right after the load ("All zones: N
    nodes (B bytes)" = live malloc allocations and bytes). It runs separately
    because attaching `heap` maps ~40 MiB into the target and would inflate
    peak RSS.
- **Phases**: in-process breakdown of the open path using the crate's public
  API (same calls and order as `generation.rs`), 3 repeats, median; per-table
  shard steps are summed per open. `jcs_sha256` is split into
  clone/serialize/hash.
- **Queries**: one open, then each query set is warmed up once and run
  cyclically for a 1 s budget (or 200,000 calls); per-call latency with
  `Instant`, p50/p99 and throughput. Inputs are sampled with a fixed xorshift
  seed (512 per set).
  - **Hit and miss checks.** The untimed warm-up pass checks every input: a
    hit set must hit on every input, with byte-probe hits returning the
    expected entity id, and a miss set must never hit. Any mismatch fails
    the run, and the driver also rejects a report whose hit counts
    contradict a query's name. A matching regression therefore cannot make a
    benchmark look faster by returning nothing.
  - **Index build.** The resolver index is private, so its build cost is timed
    by the same loop over the same entities, building all nine maps of
    `ResolverIndex` (`index_build_equivalent_ms`, median of 5).
  - **Timers.** Neither the index timer nor the phase timers count the time to
    drop their results.

On-disk bytes come from file sizes. All runs read files from a warm OS page
cache (the benchmark reads the same files repeatedly; a cold-cache run needs
`sudo purge`, which was not available).

### 2.3 Machine and noise

- Apple M4 Pro, 14 logical CPUs, 24 GiB RAM; macOS 27.2.1; rustc 1.100.1
  (pinned by `rust-toolchain.toml`); Python 3.12.1.
- The machine was shared with other workloads during every run: 1-minute
  load averages were 20–100 (14 CPUs). The 30k and 60k runs also ran under
  memory pressure (the macOS compressor made RSS smaller than the live heap).
  Single-threaded times are therefore pessimistic and noisier than on an idle
  machine; run-to-run spread is in the tables. Use the ratios and scaling
  trends, not the absolute milliseconds.
- `sha2 0.10.9` on aarch64 without its `asm` feature compiles the portable
  software SHA-256 (`src/sha256.rs` cfg), measured at ~0.56–0.57 GB/s here.
  On x86_64 the same crate uses SHA-NI when available, so the SHA share below
  is specific to this platform.

### 2.4 Reproduce

```sh
# Synthetic generations (gitignored output under target/fkb-scale/)
cargo xtask build-scale-generation --impls 10000 --validate
cargo xtask build-scale-generation --impls 30000
cargo xtask build-scale-generation --impls 59917

# Full baseline (memory/time modes, phases, queries) -> JSON report.
# The numbers below were taken with benchmarks/fkb_read_path.py, which this
# command replaces. The index build time and the size buckets are under
# `query_run`, the component loads under `diagnostics`.
cargo xtask bench --diagnostics --samples 3 \
  --generation zlib=datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
  --generation 10k=target/fkb-scale/impls-10000-seed-1-block-4096 \
  --generation 30k=target/fkb-scale/impls-30000-seed-1-block-4096 \
  --generation 60k=target/fkb-scale/impls-59917-seed-1-block-4096 \
  --report target/fkb-scale/read-path-report.json

# Single measurements
cargo bench -p fission-kb --bench read_path -- open <generation-dir> --heap
cargo bench -p fission-kb --bench read_path -- phases <generation-dir> --repeat 3
cargo bench -p fission-kb --bench read_path -- queries <generation-dir>
cargo bench -p fission-kb --bench read_path   # short run on the committed zlib data
```

The query table below comes from a separate `--parts queries` run (it adds the
index-build timing); query latencies of the full run agree with it within
~15% except `resolve_aggregates` at 10k (19.9 ms vs 14.2 ms p50).

## 3. Results

### 3.1 Open: time and memory

| | zlib | 10k | 30k | 60k |
|---|---:|---:|---:|---:|
| Function implementations | 419 | 10,056 | 30,168 | 59,917 |
| Bytes read by open (MB) | 25.4 | 603.9 | 1,811.4 | 3,598.5 |
| `KnowledgeResolver::open` time, median (min–max) | 0.27 s (0.27–0.28) | 6.55 s (6.49–6.60) | 24.3 s (22.7–24.8) | 49.7 s (49.4–51.2) |
| Peak RSS (MiB) | 102 | 2,301 | 6,062 | 9,626 |
| Peak memory footprint (MiB) | 85 | 1,941 | 6,731 | 13,244 |
| RSS right after open (MiB) | 102 | 2,295 | 5,540 | 4,728 (compressed) |
| Live heap after open (MiB) | 72 | 1,717 | 5,150 | 10,230 |
| Live heap allocations after open | 0.81 M | 19.4 M | 58.2 M | 115.6 M |
| Live heap per entity (KiB) | 41.8 | 41.9 | 41.9 | 41.9 |
| Resolver index build (equivalent loop) | 0.25 ms | 22.5 ms | 73.2 ms ‡ | 196.8 ms ‡ |

Component loads (fresh process each; time median, peak footprint, live heap
after load):

| Mode | zlib | 10k | 30k | 60k |
|---|---|---|---|---|
| `generation` | 115 ms, 85 MiB, 32 MiB | 2.77 s, 1,941 MiB, 757 MiB | 12.3 s, 5,814 MiB, 2,270 MiB | 21.2 s, 11,543 MiB, 4,508 MiB |
| `shards-jsonl-only` | 72 ms, 47 MiB, 40 MiB | 1.74 s, 886 MiB, 948 MiB | 5.35 s, 2,905 MiB, 2,843 MiB | 10.6 s, 6,451 MiB, 5,648 MiB |
| `shards` (JSONL + FPK2) | 151 ms, 58 MiB, 40 MiB | 3.77 s, 941 MiB, 954 MiB | 13.6 s, 3,795 MiB, 2,861 MiB | 28.4 s, 7,433 MiB, 5,683 MiB |
| `verified` | 263 ms, 85 MiB, 72 MiB | 6.57 s, 1,941 MiB, 1,711 MiB | 26.1 s, 6,722 MiB, 5,131 MiB | 51.7 s, 13,116 MiB, 10,192 MiB |
| `open` | 272 ms, 85 MiB, 72 MiB | 6.55 s, 1,941 MiB, 1,717 MiB | 24.3 s, 6,731 MiB, 5,150 MiB | 49.7 s, 13,244 MiB, 10,230 MiB |

(Peak footprint can be below the live heap at the end of `shards-jsonl-only`
because footprint counts compressed pages at their compressed size.)

### 3.2 Open: phase breakdown

Milliseconds, median of 3 in-process repeats, shard steps summed over all
tables of all shards; percentage of `KnowledgeResolver::open` in brackets.

| Step | zlib | 10k | 30k | 60k |
|---|---:|---:|---:|---:|
| Canonical JSON parse into `Value` (generation index + shard JSONL) | 79 (31%) | 1,877 (28%) | 5,808 (23%) | 11,577 (21%) |
| FPK2 `open` (section table, per-section and whole-file SHA-256) | 21 (8%) | 479 (7%) | 1,435 (6%) | 2,836 (5%) |
| FPK2 `validate_deep` (decompress every block, parse every index) | 41 (16%) | 932 (14%) | 2,842 (11%) | 5,585 (10%) |
| FPK2 `collect_rows` + row equality | 2 (1%) | 242 (4%) | 3,000 (12%) | 6,933 (13%) |
| SHA-256 of JSONL/FPK2/index files (manifest digests) | 45 (17%) | 1,063 (16%) | 3,236 (13%) | 6,408 (12%) |
| Entity/alias JCS digest: `Value` clone + canonical serialization | 23 (9%) | 562 (8%) | 2,206 (9%) | 5,162 (9%) |
| Entity/alias JCS digest: SHA-256 of the serialized text | 15 (6%) | 366 (5%) | 1,178 (5%) | 2,485 (5%) |
| Trust projection validation + entity map clone/insert † | 20 (8%) | 481 (7%) | 2,416 (10%) | 5,182 (10%) |
| Raw file reads (warm page cache) | 3 (1%) | 91 (1%) | 443 (2%) | 767 (1%) |
| Resolver index build (equivalent loop) | 0.25 (0%) | 22 (0%) | 73 ‡ (0%) | 197 ‡ (0%) |
| Unattributed (cross-verification, shard record maps, noise) | 10 (4%) | 640 (9%) | 2,373 (9%) | 7,413 (14%) |
| **`KnowledgeResolver::open`** | **258** | **6,753** | **25,011** | **54,546** |
| `GenerationReader::load` | 108 | 2,659 | 9,626 | 22,122 |
| `ShardReader::load`, all shards | 147 | 3,616 | 14,116 | 28,374 |

† **Includes dropping the entity map.** In the original run the map
clone/insert timer also counted the time to free the map. That inflated the
step, and `GenerationReader::load` does not free the map at that point. See
3.2.1 for the corrected zlib and 10k values. The 30k and 60k cells were not
re-measured and overstate the step in the same way.

‡ **Covers only five of the nine index maps.** The original equivalent loop
built `function_impls`, `function_impls_by_size`, `structural_by_name`,
`aggregate_structural_ids` and `layouts_by_type_ref`. It left out
`semantic_by_symbol`, `symbols_by_name`, `toolchain_patterns` and
`runtime_observations`, whose records are about 15% of the entities. The
zlib and 10k cells are re-measured with all nine maps (3.2.1). The 30k and
60k cells are from the original loop and were not re-measured.

#### 3.2.1 Timer-fix re-measurement (zlib and 10k)

The fix made three changes:
- the map clone/insert and index-build timers stop before their results are
  dropped;
- the index loop builds all nine maps;
- the query benchmark enforces hit and miss outcomes.

zlib and 10k were then re-measured. To keep the inputs identical, the zlib
generation was extracted from `a86605f`, and 10k was rebuilt from it with
the same seed and block target. The rebuilt 10k has the same 41,967
entities and 23,616 aliases, and passed `--validate`. The machine was again
shared (1-minute load average 25–38), so whole-open times in this run are
noisier than the original ones: `KnowledgeResolver::open` took 331 ms at
zlib and 6,991 ms at 10k, against 258 ms and 6,753 ms originally.

| Measurement (median, ms) | zlib before → after | 10k before → after |
|---|---:|---:|
| Entity map clone/insert, without dropping the map | 8.9 → 6.1 | 215.5 → 140.2 |
| Trust projection validation (same run; unaffected, for scale) | 11.1 → 13.3 | 265.5 → 277.0 |
| Resolver index build, all nine maps | 0.31 → 0.25 | 20.8 → 22.5 |

**What changed:**
- **Map clone/insert was overstated.** Dropping the map was about a third of
  the old map clone/insert time: about 75 ms at 10k, roughly 1% of open. The
  "trust projection validation + entity map clone/insert" share is therefore
  about one percentage point lower than the † cells show (about 6–7% at zlib
  and 10k).
- **Index build is unchanged.** Building all nine maps costs the same as the
  original five within noise. It stays at or below 0.4% of open, and the
  conclusion in 4.1 does not change.
- **Queries agree.** With hit and miss outcomes now enforced, every query set
  passed at zlib and 10k. p50 latencies agreed with 3.4 within about 15%:
  - `identify_function` hit: 11.8 → 11.8 µs at zlib, 40.9 → 39.1 µs at 10k;
  - occupied-bucket miss: 3.0 → 3.4 µs at zlib, 77.5 → 72.0 µs at 10k;
  - `resolve_aggregates`: 0.50 → 0.50 ms at zlib, 14.2 → 14.9 ms at 10k.

### 3.3 On-disk bytes per domain

Summed over the three shards (MB = 10^6 bytes).

| Domain | zlib records | zlib JSONL / FPK2 | 60k records | 60k JSONL / FPK2 | FPK2/JSONL |
|---|---:|---:|---:|---:|---:|
| function | 1,257 | 3.25 / 1.62 | 179,751 | 465.7 / 231.6 | 0.50 |
| type | 1,130 | 3.02 / 1.47 | 161,590 | 433.7 / 209.2 | 0.48 |
| provenance | 3,148 | 2.95 / 1.08 | 401,600 | 405.5 / 144.7 | 0.36 |
| semantic | 282 | 1.23 / 0.38 | 40,326 | 176.6 / 54.5 | 0.31 |
| symbol | 419 | 0.96 / 0.53 | 59,917 | 137.7 / 74.8 | 0.54 |
| compatibility | 984 | 0.25 / 0.07 | 140,712 | 37.0 / 9.6 | 0.26 |
| library, compiler, runtime, pattern | 21 | 0.05 / 0.03 | 21 | 0.05 / 0.03 | 0.65 |
| **all shard tables** | | **11.7 / 5.2** | | **1,656.2 / 724.4** | **0.44** |
| generation entity index | 1,763 | 8.30 | 249,979 | 1,183.8 | |
| generation alias index | 984 | 0.23 | 140,712 | 34.1 | |

Every byte of a shard is read twice in different encodings (JSONL and FPK2),
and the generation entity index restates most shard records again: at 60k,
open reads 3.6 GB to serve a 1.18 GB logical index. With `block_target=4096`
most row blocks hold a single row, so zlib compression only reaches ~0.44 of
the JSONL size.

### 3.4 Warm query latency

p50 / p99 in microseconds and throughput in queries per second (single
thread). "n/a": the committed zlib data has hashes but no code bytes, so
byte-level hits cannot be constructed for it.

| Query | zlib | 10k | 30k | 60k |
|---|---|---|---|---|
| `identify_function` hit (hashes + size) | 11.8 / 27.2, 77k/s | 40.9 / 147, 19.0k/s | 134 / 577, 5.8k/s | 273 / 1,239, 2.8k/s |
| `identify_function_bytes` hit, raw bytes | n/a | 97.4 / 306, 8.9k/s | 301 / 943, 2.9k/s | 601 / 1,754, 1.5k/s |
| `identify_function_bytes` hit, linked bytes (normalized path) | n/a | 91.6 / 408, 9.1k/s | 287 / 1,014, 3.0k/s | 594 / 2,013, 1.4k/s |
| `identify_function_bytes` miss, occupied size bucket | 3.0 / 20.8, 266k/s | 77.5 / 261, 11.0k/s | 270 / 916, 3.1k/s | 579 / 2,352, 1.4k/s |
| `identify_function_bytes` miss, empty size bucket | 1.2 / 1.7, 842k/s | 1.2 / 1.7, 835k/s | 1.2 / 1.7, 841k/s | 1.2 / 1.7, 849k/s |
| `resolve_type` hit | 48.6 / 90.0, 19.7k/s | 54.4 / 96.7, 17.5k/s | 55.5 / 98.8, 17.2k/s | 56.4 / 90.8, 17.3k/s |
| `resolve_type` miss | <0.1, 14.5M/s | <0.1, 12.7M/s | <0.1, 12.6M/s | <0.1, 14.4M/s |
| `resolve_prototype` hit | 49.5 / 62.8, 21.2k/s | 53.3 / 65.8, 19.4k/s | 54.8 / 67.8, 18.9k/s | 56.2 / 69.6, 18.3k/s |
| `resolve_aggregates` (all structs/unions) | 0.50 ms / 0.59 ms, 2.0k/s | 14.2 ms / 15.4 ms, 70/s | 44.3 ms / 47.5 ms, 22/s | 90.6 ms / 92.3 ms, 11/s |

| Size buckets | zlib | 10k | 30k | 60k |
|---|---:|---:|---:|---:|
| Distinct sizes | 270 | 270 | 270 | 270 |
| Mean / max bucket length | 1.6 / 8 | 37.2 / 192 | 111.7 / 576 | 221.9 / 1,144 |
| Impl-weighted mean bucket (expected candidates per hit) | 2.3 | 55.6 | 166.9 | 331.4 |
| Aggregates returned by `resolve_aggregates` | 9 | 216 | 648 | 1,287 |

### 3.5 Largest working size and generation cost

| Size | Replicas | Generation time | On disk | Reader |
|---|---:|---:|---:|---|
| 10k | 24 | 45.6 s (+950 s for `--validate`) | 579 MB | accepted |
| 30k | 72 | 56.6 s | 1.8 GB | accepted |
| 59,917 | 143 | 132.3 s | 3.4 GB | accepted (largest) |
| 60,336 | 144 | 125.7 s | 3.5 GB | **rejected**: `FPK2 section_count exceeds resource limit max_section_count` |

(14 worker processes, on the shared machine described in section 2.3.)

59,917 function implementations is the largest generation the current reader
accepts with the producer's FPK2 settings and this three-shard layout: function
rows are ~2.5–3 KB, so `block_target=4096` packs one row per block, and the
O0 `functions.fpk` reaches 65,672 sections at 144 replicas, above the default
`ResourceLimits::max_section_count` of 65,535. With larger blocks the next
limit is `max_file_bytes` (256 MiB per table), reached at roughly 190k
implementations at the current compression ratio (O0 `functions.fpk` is
84 MB at 59,917; larger blocks compress better and move this further out).

**100k and 1M were not measured.** Both exceed the reader limits above in a
three-shard layout. Memory rules them out on this machine regardless of the
layout: the live heap after open is a constant ~41.9 KiB per entity
(~175 KiB per function implementation with proportional other records), which
extrapolates to ~17 GiB live / ~19–22 GiB peak footprint for 100k and
~167 GiB live for 1M, against 24 GiB of RAM. The 1M generation would also be
~57 GB on disk. It was not generated either: the replication step scales
(~0.8 s of wall time per replica with 14 workers, ~35 minutes for the 2,387
replicas of 1M), but the generator's pack step holds one whole shard table in
memory, and in a three-shard layout the largest table alone would be several
GB of row text at 1M. A 1M baseline needs a layout with many more shards
(and, for the current reader, more RAM than this machine has).

## 4. Where the time and memory go

### 4.1 Time

Open time is spread over per-byte work that is repeated across encodings
(10k / 60k shares of `KnowledgeResolver::open`):

- Turning JSON text into `serde_json::Value` trees: 28% / 21%, and keeping
  them consistent costs another 7% / 10% (trust projection validation, cloning
  every entity into the entity map; both figures include dropping the map,
  about one percentage point at 10k, see 3.2.1) plus 8% / 9% for the JCS digest, which
  clones the whole entity `Vec<Value>` into a `Value::Array` and serializes it
  back to canonical text.
- Decoding FPK2 only to compare it with the JSONL that was already parsed:
  25% / 28% (`open` + `validate_deep` + `collect_rows` + compare). Its
  `collect_rows` share grows from 4% to 13% because the 32 MiB LRU cannot
  hold a large table: once a table's decompressed rows exceed the budget
  (true for the large tables from 30k on), `collect_rows` decompresses every
  block a second time after `validate_deep` evicted it.
- SHA-256: file digests 16% / 12%, JCS digest hash 5% / 5%, plus
  `Fpk2Reader::open`, which hashes every section and then the whole file
  again (two more passes over the FPK2 bytes; ~430 ms at 10k and ~2.6 s at
  60k at the measured 0.57 GB/s). In total ~28% / ~21%. Each FPK2 file is
  hashed three times per open.
- Raw `std::fs::read` of all files: ~1–2% with a warm page cache.
- Building the resolver index: ≤0.4% (re-measured with all nine maps at zlib
  and 10k, 3.2.1). Cross-verification is inside the unattributed 9–14%.

Scaling is linear to slightly super-linear: 6× the data (10k → 60k) costs
7.6× the open time (8.1× in the phase run), partly from the `collect_rows`
re-decompression above and partly from memory pressure and machine load at
60k.

### 4.2 Memory

- Everything retained after open is `Value` trees and `String` keys: 41.9 KiB
  and ~460 allocations per entity, independent of size (93 bytes per
  allocation on average).
- The same knowledge is retained twice: at 10k the logical generation
  (`GenerationReader`: 757 MiB for a 199 MB entity index, 4.0×) plus the
  physical shard records (`ShardReader.records`: 954 MiB for 210 MB of
  non-provenance shard JSONL, 4.8×) make up the 1,717 MiB live heap. After
  verification the resolver only reads each shard's `manifest_sha256`; the
  shard record maps (~55% of the retained heap) are not used by any query.
- The process peak is set by `GenerationReader::load`, not by the retained
  state: its peak footprint is 2.6× its own retained heap at 10k (1,941 MiB
  vs 757 MiB; 11.5 GiB vs 4.5 GiB at 60k) because the file bytes,
  `entity_values`, the `Value::Array` clone for the JCS digest, its canonical
  text and the entity map clones are alive at the same time. Open's peak
  footprint equals the generation-only peak at 10k; at 60k it is
  13.2 GiB vs 10.2 GiB retained.
- The FPK2 half of the shard load adds no retained memory (+6 MiB at 10k)
  and +6% / +15% peak footprint at 10k / 60k: each table's FPK2 bytes,
  decoded rows and LRU cache are transient and small next to the accumulated
  record maps.

### 4.3 Queries

- `identify_function` and `identify_function_bytes` scan the whole size
  bucket. Per-candidate cost is ~0.8 µs for hash fingerprints (entity lookup,
  `String` clones of both hash fields) and ~1.4–1.75 µs for bytes (entity
  lookup plus a copy of the input bytes and a SHA-256 of the
  relocation-normalized copy for every candidate whose raw hash differs).
  Latency is proportional to the bucket length: 2.3 → 55.6 → 166.9 → 331.4
  expected candidates give 3.0 → 77.5 → 270 → 579 µs for an occupied-bucket
  miss. Empty-bucket misses stay at 1.2 µs (one SHA-256 of the input).
  FKB-PERF-02 later replaced the per-candidate scan of
  `identify_function_bytes` with relocation-mask groups; see
  [FKB_PERF_02_MASK_GROUPS.md](FKB_PERF_02_MASK_GROUPS.md).
- `resolve_type`/`resolve_prototype` are flat at ~50–56 µs (one `BTreeMap`
  lookup, then provenance/trust construction for a few layouts); misses are
  sub-0.1 µs.
- `resolve_aggregates` is a full scan over all aggregate types and grows
  linearly (0.5 ms → 90.6 ms).

## 5. Hypotheses

| Hypothesis | Verdict | Evidence |
|---|---|---|
| (a) Whole-file reads and JSON `Value` trees dominate open time and memory | **Confirmed for `Value` trees; refuted for the reads themselves (warm cache)** | Retained heap is entirely `Value` trees at 4.0–4.8× the JSON text, 41.9 KiB per entity at every size; the peak comes from transient duplicate `Value` trees in `GenerationReader::load` (2.6× its retained heap). Parsing, cloning, serializing and validating `Value`s is ~43% / ~40% of open time at 10k / 60k, the largest category. Raw `fs::read` is 1–2% with a warm page cache; cold-cache I/O was not measured. |
| (b) Shard JSONL+FPK double loading roughly doubles memory | **Refuted for memory; it doubles shard load time** | `shards` vs `shards-jsonl-only`: live heap +0.6% (954 vs 948 MiB at 10k), peak footprint +6% (10k) / +15% (60k); time +116% (1.74 → 3.77 s) / +168% (10.6 → 28.4 s), i.e. ~25–28% of the whole open. What does double the retained memory is keeping both the logical generation entities and the physical shard records (757 + 954 MiB at 10k). |
| (c) Size-bucket candidate scan in function identification degrades with scale | **Confirmed** | Latency is linear in the bucket length (~0.8 µs per candidate by hash, ~1.4–1.75 µs per candidate by bytes): occupied-bucket byte misses go from 3.0 µs (zlib) to 579 µs (60k), hits from 11.8 µs to 273 µs (hash) and to ~600 µs (bytes). The synthetic set keeps zlib's 270 distinct sizes, so buckets grow exactly linearly; a real multi-library corpus has more distinct sizes but bucket occupancy still grows linearly with corpus size for a fixed size distribution. |
| (d) SHA-256 verification is a significant share of open time | **Confirmed (significant, not dominant)** | File digests 12–17%, JCS digest hashing 5–6%, plus the two extra passes inside `Fpk2Reader::open`: ~21–30% of open in total, behind `Value` work and comparable to FPK2 decoding. Measured with software SHA-256 at ~0.57 GB/s (`sha2` without `asm` on aarch64); the share would be lower with hardware SHA. |

## 6. Not measured

- Cold page-cache open time (needs `sudo purge` or a reboot); all numbers
  are warm-cache.
- 100k and 1M function implementations (section 3.5).
- Byte-level identification hits on the committed zlib generation (no code
  bytes are committed).
- The exact `ResolverIndex::build` and cross-verification times: the index
  is private (timed with an equivalent loop) and cross-verification is only
  available as the unattributed remainder.
- Exact retained heap per Rust structure: only total live malloc bytes and
  allocation counts are available without an allocator hook.
- An idle machine: all runs shared the CPU with unrelated workloads (load
  average 20–100), and the 30k/60k runs were under memory pressure.
- Linux. On Linux `fkb_read_path.py` used `/usr/bin/time -v` for peak RSS;
  the live heap (`heap`) and peak footprint values are macOS-only.
