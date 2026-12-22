# FKB-PERF-05: FPK3 reader and resolver backend

FKB-PERF-05 is step two of the FPK3 implementation plan
([`FPK3_SPEC.md`](FPK3_SPEC.md), section 21). It adds:
- a Rust reader for FPK3 images with the `Bytes` and `PagedFile` byte
  sources;
- an FPK3 backend for `KnowledgeResolver`;
- a differential test that compares every query with the JSONL backend.

This page records the reader as it was at that step.
[FKB-PERF-06](FKB_PERF_06_QUERIES.md) replaced the rebuilt entity JSON with
column reads, changed the page and cache defaults, and has current numbers.

## What was built

| Part | Where | Notes |
|---|---|---|
| Reader | `rust/fission-kb/src/fpk3/reader/` | Open sequence (section 8.2), validation states (8.4), page sources (8.3, 17), checked table accessors |
| Resolver backend | `rust/fission-kb/src/resolver/fpk3.rs` | Implements the lookups the resolver queries need, over hot segments only |
| Differential test | `rust/fission-kb/tests/fpk3_differential.rs` | Every query, compared in full with the JSONL backend |
| Reader tests | `rust/fission-kb/tests/fpk3_reader.rs` | Lazy reads, pinned roots, corrupt pages, cold isolation, page cache behaviour |
| Benchmark modes | `rust/fission-kb/benches/read_path.rs` | `open-fpk3`, `open-fpk3-bytes`, `queries --fpk3 / --fpk3-bytes` |

The reader is not behind a cargo feature. The tests that build images need
the `writer` feature.

### Opening an image

```rust
use fission_kb::fpk3::reader::{OpenOptions, ValidationState};
use fission_kb::resolver::KnowledgeResolver;

let options = OpenOptions::with_expected_root_hex(pinned_root)?;
let resolver = KnowledgeResolver::open_fpk3(image_path, &options)?;
assert_eq!(
    resolver.validation_state(),
    Some(ValidationState::ReleaseAuthenticated),
);
```

- **With a pinned root,** the reader opens in `Lazy` mode (the default) or
  `Full` mode, and the state is `ReleaseAuthenticated`. A different root is
  rejected with `Fpk3Error::RootMismatch`, and a pinned root that is not
  64 lowercase hex characters with `Fpk3Error::InvalidExpectedRoot`.
- **Without a pinned root,** the reader runs the PERF-04 `Deep` validator
  over the whole file first, and the state is `StructurallyValid`.
- **`Unverified` is never produced.** The reader cannot open an image
  without either a pinned root or `Deep`, so `ValidationState` has two
  variants. It is `#[non_exhaustive]`.
- **Shared code with `Deep`.** The reader reuses the header, directory and
  `META` checks from `fpk3::deep`, so the two cannot disagree about the
  open sequence. The writer still shares nothing with either.

What open reads, in `Lazy` mode:
- the header, the directory and the `PAGE_DIGESTS` extent (unverified reads,
  checked against the digest chain);
- the `META` pages;
- the `STRINGS` pages that hold the `KEY_INDEX` names, which must equal the
  `META.indexes` list in order;
- the header pages of the `STRINGS` and `PAYLOADS` pools, for their counts.

That is three page verifications on zlib and seven on the 10k generation.
`tests/fpk3_reader.rs` checks this by corrupting every other page: a `Lazy`
open must still succeed.

### Byte sources and page verification

Both sources follow section 8.3. No `unsafe` code was added.

| Source | Verification | Returned span |
|---|---|---|
| `Bytes` (`Fpk3Reader::from_bytes`) | Each page is hashed the first time a read touches it; a per-page bitset of atomics skips it afterwards | `Borrowed` |
| `PagedFile` (`Fpk3Reader::open_file`) | Each page read from disk is hashed before it enters the LRU; an evicted page is read and hashed again | `Pinned` within one page, `Owned` across pages |

- **Positional reads.** `PagedFile` uses `FileExt::read_exact_at` on Unix
  and `seek_read` on Windows, so readers do not share a file cursor.
- **Cache size.** The LRU holds `OpenOptions::page_cache_pages` pages
  (default 256, so 16 MiB at 64 KiB pages). Zero turns caching off.
- **Pinned spans outlive eviction.** A `Pinned` span holds an `Arc` of its
  page, so evicting the page cannot invalidate a span in use.
- **Thread safety.** `Fpk3Reader` and `KnowledgeResolver` are
  `Send + Sync`, and a test asserts it.
- **Errors.** A page whose digest does not match is never returned. The
  query that touched it fails with `Error::Fpk3(PageDigestMismatch)`.

### How queries run over hot segments

The resolver already filters and ranks candidates over entity JSON
(`serde_json::Value`). Rather than writing those rules a second time over
rows, the FPK3 backend rebuilds the JSON of each candidate entity from hot
rows (`fpk3/reader/view.rs`). It then hands that JSON to the same query code
the JSONL backend uses. The query code therefore has one copy, and the
differential test compares two data paths, not two implementations of the
rules.

How the hot view maps rows back to JSON, following the projection rules of
section 5:
- `NONE` columns are omitted, and so are lists stored as `ListId 0`;
- absent and empty lists stay distinct, as revision 3 requires;
- claims go to `projection.claims` for shared entities and to `members`
  otherwise;
- a claim's `attestation_refs` appears only when its flag is set;
- `trust.scopes` is always present;
- the payload is parsed with `parse_canonical_json`, the parser the JSONL
  backend uses.

Candidate lookups use the `KEY_INDEX` segments and the function tables:

| Query | Lookup |
|---|---|
| Function by code hash | `function.code_sha256` index, then `normalized_code_sha256` |
| Function by symbol only | Scan of `FUNCTION_IMPLS` (no symbol index yet) |
| Function by bytes | Section 10.2: raw digest, then one masked digest per mask group of size `n` |
| Type and prototype | `type.name`, then `type.layout_by_type` |
| Aggregates | `entity.kind` |
| Semantics and library membership | `semantic.symbol`, `symbol.name` |
| Toolchain and runtime | `entity.kind`, then a payload field |

`EntityIx` order is `REFS` order, not entity-ID text order (see the PERF-04
notes). The backend sorts candidate IDs by text, so that results and the
`first()` choice in `resolve_type` match the JSONL backend's `BTreeMap`
order.

No query reads `COLD_RECORDS` (section 14).

## Correctness

### Differential test

`tests/fpk3_differential.rs` builds images from the committed zlib
generation and opens three backends over each:
- the JSONL backend (`KnowledgeResolver::open`);
- `Bytes` with 64 KiB pages;
- `PagedFile` with 4 KiB pages and a 64-page cache, so most reads miss the
  cache and pages are evicted and verified again during the run.

In the `PagedFile` image, every byte of `COLD_RECORDS` is XORed with `0x5a`
and the page digests are left stale. Any query that touched cold data would
fail with `PageDigestMismatch`, so the test also proves the hot coverage rule
of section 14. The root is pinned to the corrupted image's header digest, so
the `Lazy` open succeeds.

The test runs every public query in five target contexts: the target alone,
the target with a build, another architecture, the target with a condition,
and an empty context.
- **Identification:** five fingerprints per implementation per context,
  combining code hash, normalized hash, size, symbol reference and wrong
  inputs.
- **Structural and semantic:** `resolve_type` and `resolve_prototype` for
  every structural name and an unknown one, `resolve_aggregates`,
  `resolve_semantics`, `library_membership`.
- **Other:** `detect_toolchain` on four section shapes,
  `runtime_observations`, symbol-only identification, and the error cases.
- **Byte identification:** a copy of the generation where every
  implementation has seeded bytes, checked with object, linked and unknown
  bytes.

Each result is compared in full: successful values with `assert_eq`, errors
by their message. The test runs over 10,000 queries, asserts that more than
90% of them succeed, and asserts that every seeded byte sample is found.
Every comparison matches.

### Reader tests

`tests/fpk3_reader.rs` covers:
- a `Lazy` open that reads only `META`, the index-name strings and the pool
  headers;
- rejection of a root other than the pinned one;
- a corrupt hot page: queries that read it fail and never see its bytes,
  and `Full` and unpinned opens refuse the image;
- queries that still work when every `COLD_RECORDS` page is corrupt;
- `Bytes` verifying each page once;
- `PagedFile` verifying evicted pages again;
- a file whose length changed after the image was built;
- a pinned root that is not a digest;
- `Send + Sync` for the reader and the resolver.

## Measurements

The machine was an Apple Silicon laptop shared with other jobs. All figures
are from release builds of `benches/read_path.rs`, on 64 KiB-page images.
- **zlib:** the committed generation, 1,764 entities. The image is
  7,274,496 bytes, root `1d4481cd…`.
- **10k:** the FKB-PERF-00 synthetic generation with `--impls 10000`,
  41,968 entities. The image is 139,329,536 bytes, root `5a6b53d9…`.

### Open

Median of three runs. RSS is measured after open.

| Data | Backend | Open | RSS | Pages verified |
|---|---|---:|---:|---:|
| zlib | JSONL (`KnowledgeResolver::open`) | 340 ms | 155 MB | — |
| zlib | FPK3 `PagedFile` | 0.76 ms | 3.2 MB | 3 |
| zlib | FPK3 `Bytes` (file read into memory) | 1.38 ms | 10 MB | — |
| 10k | JSONL | 8.25 s | 3.63 GB | — |
| 10k | FPK3 `PagedFile` | 1.38 ms | 3.6 MB | 7 |
| 10k | FPK3 `Bytes` | 13.8 ms | 139 MB | — |

Open time barely grows with the entity count, because open reads only the
page table and a few pages. At 10k, `PagedFile` opens about 6,000 times
faster than JSONL and uses about 1/1,000 of the memory. The `Bytes` figures
are mostly the cost of reading the file into memory.

### Queries

Median latency in microseconds. The JSONL backend has the whole generation
in memory. `PagedFile` is shown with the default 256-page cache (16 MiB) and
with a 4,096-page cache (256 MiB, which holds the whole 10k image).

| Query | zlib JSONL | zlib `PagedFile` 256 | zlib `Bytes` | 10k JSONL | 10k `PagedFile` 256 | 10k `PagedFile` 4,096 | 10k `Bytes` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `identify_function` hit | 11.6 | 65 | 50 | 42.6 | 2,196 | 81 | 60 |
| `resolve_type` hit | 46.8 | 120 | 94 | 53 | 3,225 | 141 | 108 |
| `resolve_aggregates` | 500 | 1,880 | 1,641 | 14,813 | 584,890 | 51,553 | 43,457 |
| Bytes hit (raw) | — | — | — | 16 | 1,853 | 80 | 60 |
| Bytes miss, occupied bucket | 1.6 | 2.6 | 1.7 | — | — | 3.1 | — |

What the numbers show:
- **Building views costs 1.4–4.3×.** With every page available (`Bytes`, or
  `PagedFile` with a cache that holds the image), FPK3 queries are 1.4–4.3
  times slower than JSONL, about 2× for most. That is the cost of rebuilding
  entity JSON and parsing the payload for each candidate.
- **The default cache thrashes at 10k.** The 10k image is 139 MB and the
  default cache holds 16 MiB. Most reads miss, and each miss is a 64 KiB
  positional read plus SHA-256 of the page. With a cache that holds the
  image, latency drops to within 1.4 times that of `Bytes`.
- **SHA-256 runs in software on this machine.** `sha2` 0.10 detects SHA-NI
  at run time on x86-64. On aarch64 it uses the hardware instructions only
  with its `asm` feature, which needs a C compiler, so these aarch64 figures
  are a worst case for the per-miss cost. The crate does not enable `asm`.
- **Aggregates touch every structural entity.** `resolve_aggregates` builds
  a view of every struct and union, so it pays the view cost thousands of
  times per call.

## API changes

- `KnowledgeResolver::open_fpk3(path, &OpenOptions)` and
  `KnowledgeResolver::from_fpk3(Fpk3Reader)` are new.
- `KnowledgeResolver::validation_state()` reports the state of section 8.4.
  It is `None` for a generation directory. The spec asks the resolver to
  report the state with its results. The resolver reports it once, because
  one resolver holds one image.
- `KnowledgeResolver::generation()` now returns
  `Option<&VerifiedGeneration>`, because an FPK3 resolver has no generation.
  This is a breaking change. Fission does not call it.
- `Error::Fpk3` wraps format errors from the reader.
- The other query methods and result types are unchanged.

## Notes for FKB-PERF-06 and later

- **Cache sizing and layout.** At 10k the queries touch more pages than the
  default 16 MiB cache holds. PERF-06 should either pack the hot rows that
  one query touches closer together or size the cache from the hot segment
  sizes in the directory.
- **Hardware SHA-256 on aarch64.** Enabling `sha2`'s `asm` feature, or
  moving to a SHA-256 crate with run-time detection on aarch64, would cut
  the cost of every cache miss. This needs a C toolchain decision.
- **`Mmap`.** With `Mmap`, each page is verified once and pages stay
  resident without a copy. Measure it against a large `PagedFile` cache
  before adding `unsafe`.
- **Native filters.** Trust and target filtering still run over rebuilt
  JSON. Evaluating `APPLICABILITY` and `TRUST` rows directly, with the trust
  memo of section 7 keyed on `TrustIx`, would remove most of the view cost
  and most of the gap to JSONL.
- **Symbol-only identification.** Without a symbol index, it scans
  `FUNCTION_IMPLS`. A `function.symbol` index would make it a lookup.
- **Debug builds.** Tests run in debug builds, where SHA-256 dominates. The
  workspace now builds `sha2` at `opt-level = 3` in the dev profile. With
  that and a larger test cache, the differential test went from more than
  20 minutes to 1.5–3 minutes on a shared laptop.
