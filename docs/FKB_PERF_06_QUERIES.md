# FKB-PERF-06: faster FPK3 queries

FKB-PERF-05 made opening an image cheap, but its queries were slower than the
JSONL backend: 1.4 to 4.3 times with the image in memory, and 30 to 100 times
through the default `PagedFile` cache at 10k implementations. This step
removes most of that gap and makes images smaller. The file format does not
change, only the writer's default page size.

## Results

Median (p50) latency in microseconds. Each figure is the median of three
release-build runs, with the old and new binaries interleaved on an Apple
Silicon laptop shared with other jobs (load average about 16). `PagedFile` is
measured with each version's defaults, and with the operating system's file
cache warm.

**10k synthetic generation** (41,968 entities)

| Query | JSONL before | JSONL now | `PagedFile` before | `PagedFile` now | `Bytes` now |
|---|---:|---:|---:|---:|---:|
| `identify_function` hit | 39.2 | 41.0 | 2,162 | **7.5** | 6.1 |
| Bytes hit, raw | 15.2 | 11.6 | 1,579 | **9.3** | 7.8 |
| Bytes hit, linked | 15.8 | 11.2 | 1,610 | **8.6** | 6.9 |
| Bytes miss, occupied bucket | 1.5 | 1.0 | 2.8 | **0.9** | 0.7 |
| `resolve_type` hit | 51.5 | 33.0 | 2,416 | **38.2** | 26.5 |
| `resolve_prototype` hit | 52.0 | 35.4 | 2,381 | **37.7** | 27.6 |
| `resolve_aggregates` | 14,237 | 10,085 | 463,222 | **12,589** | 11,458 |

**zlib** (1,764 entities)

| Query | JSONL before | JSONL now | `PagedFile` before | `PagedFile` now | `Bytes` now |
|---|---:|---:|---:|---:|---:|
| `identify_function` hit | 11.0 | 8.2 | 63.6 | **7.0** | 5.8 |
| `resolve_type` hit | 44.7 | 26.7 | 117 | **25.6** | 20.6 |
| `resolve_prototype` hit | 46.6 | 27.8 | 120 | **26.9** | 22.2 |
| `resolve_aggregates` | 488 | 317 | 1,836 | **453** | 407 |

Against the JSONL backend as it is now, `PagedFile` identifies functions
faster and resolves single types within about 16%. Still slower:
- `resolve_aggregates`, by 1.25 times at 10k and 1.4 times on zlib;
- lookups that find nothing without hashing, which cost about 0.5 µs instead
  of a few nanoseconds.

**Open and size**

| | zlib before | zlib now | 10k before | 10k now |
|---|---:|---:|---:|---:|
| Image size | 7,274,496 B | 6,078,464 B (−16%) | 139,329,536 B | 138,608,640 B (−0.5%) |
| `open-fpk3` | 0.81 ms | 0.20 ms | 3.64 ms | 1.44 ms |
| JSONL `open` | 360 ms | 286 ms | 8.7 s | 7.1 s |

RSS after an FPK3 open stays at 3 to 4 MB. New image roots are `428f32c1…`
(zlib) and `c9941568…` (10k).

## What changed

### Queries read columns, not rebuilt records

PERF-05 rebuilt the whole JSON record of every entity a query touched, even
to read one symbol name. Queries now read through `resolver/entity.rs`, an
`Entity` that is either a JSON record or an FPK3 row:
- **One copy of the rules.** Candidate checks, provenance fallbacks and
  trust use still live once, in `resolver.rs`.
- **Function queries skip payloads.** Hashes, size and references come from
  `FUNCTION_IMPLS`. The payload is parsed only if a reference does not
  resolve in the image.
- **Payloads are parsed partially.** A query names the fields it needs.
  About a third of most payloads is a `references` list that no type or
  function query returns.
- **Candidates keep their row number,** instead of turning into ID text and
  being looked up again.

### Trust over rows

`resolve_trust` and the row path share the origin, derivation, policy
ceiling, overlap and matching code in `trust.rs`. The expensive check is
hashing a scope's applicability to compare it with its `scope_id`. Its result
is now kept per distinct constraint, up to 4,096 entries. The images measured
here have 7 distinct applicability rows for 41,968 entities. Decisions
themselves are not cached, so none can leak between consumer contexts.

The row path does not repeat one check: that attestation and conflict
references are sorted. It does not affect a decision, and
`VerifiedGeneration` enforces it before an image is built.

### Cheaper page misses

- **Hardware SHA-256 on aarch64.** `sha2` 0.11 detects it at run time without
  a C compiler, and hashes a 64 KiB page 4.6 times faster here (139 to
  31 µs). `Cargo.lock` holds 0.11.0, the last release that supports the
  crate's minimum Rust version, 1.85.
- **16 KiB pages by default** instead of 64 KiB (table below).
- **Interpolation search in `DIGESTS`.** SHA-256 values are uniform, so a
  lookup in 100,000 rows reads fewer than 8 on average instead of 17. A
  crafted table cannot make it slow: after four guesses every second step
  bisects.
- **A 32 MiB cache by default,** set in bytes with
  `OpenOptions::page_cache_bytes`, which replaces `page_cache_pages`. It
  evicts in constant time (CLOCK) and finds pages by index.

### Choosing the page size

At 10k with a 16 MiB cache:

| Page size | zlib image | 10k image | `identify_function` | `resolve_type` | `resolve_aggregates` |
|---:|---:|---:|---:|---:|---:|
| 4 KiB | 5.92 MB | 139.2 MB | 20.7 µs | 92 µs | 30.3 ms |
| 8 KiB | 5.97 MB | 138.7 MB | 35.3 µs | 113 µs | 33.7 ms |
| **16 KiB** | 6.08 MB | 138.6 MB | 42.9 µs | 153 µs | 39.7 ms |
| 32 KiB | 6.46 MB | 138.8 MB | 73.2 µs | 265 µs | 59.2 ms |
| 64 KiB | 7.27 MB | 139.3 MB | 157 µs | 497 µs | 98.2 ms |

Smaller pages miss more cheaply, but the page table is read, hashed and kept
in memory at open. It costs 32 bytes per page: 0.2% of the file at 16 KiB and
0.8% at 4 KiB. 16 KiB keeps most of the gain with a table a quarter the size,
which matters for images of several gigabytes. `--page-size` still overrides
it.

### Choosing the cache size

At 10k with 16 KiB pages:

| Cache | `identify_function` | `resolve_type` | `resolve_aggregates` |
|---:|---:|---:|---:|
| 8 MiB | 96.4 µs | 316 µs | 68.1 ms |
| 16 MiB | 42.9 µs | 153 µs | 39.7 ms |
| **32 MiB** | 10.0 µs | 49.5 µs | 15.3 ms |
| 64 MiB | 9.8 µs | 43.2 µs | 15.5 ms |
| 256 MiB | 9.6 µs | 41.1 µs | 14.4 ms |

The budget is a ceiling; a small image uses less. These queries repeat a
fixed sample, so a consumer that touches more of a larger image will miss
more often. [FKB-PERF-08](FKB_PERF_08_SCALE.md#the-page-cache-decides) measures
that.

## Correctness

The differential test of PERF-05 is unchanged and passes: more than 10,000
queries, compared in full with the JSONL backend, with `COLD_RECORDS`
corrupted. New unit tests cover:
- digest search on uniform, tiny and adversarial tables, with a bound on the
  rows read;
- cache eviction and capacity;
- trust over rows failing closed on a policy above its ceiling, unknown
  enum values, overlapping or missing scopes and a wrong `scope_id`.

## Not done, and why

- **`Mmap`.** With the default cache, `PagedFile` is within 1.1 to 1.45 times
  of `Bytes`, which is the best a mapping could do. That does not justify the
  first `unsafe` code in the crate.
- **Reordering hot rows.** The working set of these queries fits in 32 MiB.
  Revisit with the larger images of FKB-PERF-08.
- **Cold LRU.** No query reads `COLD_RECORDS`.
- **Cold storage reads.** Every figure here has the file in the operating
  system's cache. [Queries from a cold start](FKB_PERF_06_COLD_START.md)
  covers first reads from disk.

## Size: the case for FKB-PERF-07

`PAYLOADS` is 58% of the 10k image and stored raw. An offline estimate
compresses its bytes in independent zlib level 9 blocks:

| Block | Ratio | zlib image | 10k image | Inflate per block |
|---:|---:|---:|---:|---:|
| none (now) | 1.00 | 6.1 MB | 138.6 MB | — |
| 4 KiB | 0.27 | 3.6 MB | 80.2 MB | 6 µs |
| 16 KiB | 0.15–0.17 | 3.3 MB | 71.0 MB | 12 µs |
| 64 KiB | 0.12–0.13 | 3.2 MB | 68.5 MB | 37 µs |

16 KiB blocks would halve the image. Function hits read two short payloads
each and type queries more, so a cache of inflated blocks is needed to keep
the speed. This uses Python's zlib on synthetic data at 10k, so it is an
estimate, not a result.
