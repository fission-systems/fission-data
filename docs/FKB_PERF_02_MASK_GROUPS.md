# FKB-PERF-02: relocation-mask groups in the in-memory resolver

Status: implemented on the current resolver, ahead of FPK3. This is step
FKB-PERF-02 of the [FPK3 plan](FPK3_SPEC.md#21-implementation-plan) and
tests the lookup design of [FPK3 section 10.2](FPK3_SPEC.md#102-relocation-mask-groups-byte-identification)
before any format work.

- Results of `identify_function_bytes` are unchanged.
- A lookup now hashes the input once per distinct relocation mask among the
  implementations of the input's size, instead of once per candidate. That is
  at most `1 + M_n` hashes instead of up to `1 + C_n`.
- On the synthetic generations, `C_n` grows with the corpus and `M_n` does
  not. The p50 of an occupied-bucket miss stays at 4–6 µs from 10k to 60k
  implementations; before the change it was 0.2–1.2 ms.

## 1. Change

- `rust/fission-kb/src/byte_identification.rs` adds
  `ByteIdentificationIndex`, built once in `ResolverIndex::build`. For each
  function size it holds:
  - a `code_sha256` map, for raw hits;
  - one group per canonical mask, each mapping `normalized_code_sha256` to
    implementations.
- The mask is the one defined in FPK3 section 10.2: relocation intervals,
  sorted, with overlapping or touching intervals merged, as `(start, len)`.
- `identify_function_bytes` hashes the input once for the raw digest. It
  then hashes once per mask group, zeroing that group's intervals in a
  scratch copy; an empty mask reuses the raw digest. Each digest is looked
  up in its own map.
- An input whose size has no implementations returns before any hashing.
- The fail-closed cases are unchanged. An implementation never matches by
  normalization if its relocation list is missing or malformed, has a
  zero-width relocation or extends past `size`. It can still match raw.
- A raw digest is still never compared with a normalized one.
- `identify_function` (hash fingerprints) is unchanged.

## 2. Equivalence

- **Differential unit test.** `lookup_matches_the_linear_reference_scan`
  compares the index with the previous per-candidate scan, which is kept in
  the test module as the reference. The fixture covers:
  - two relocation lists that produce the same mask;
  - overlapping relocations;
  - zero-width and out-of-range relocations;
  - a missing relocation list and an empty one;
  - a candidate of the wrong size;
  - a raw-only candidate.

  It also asserts that the fixture produces hits, not only agreeing misses.
- **Resolver test.** `byte_identification_recovers_every_implementation_of_a_shared_size`
  works on a copy of the zlib generation. It picks size 140: five
  implementations with four masks, one mask shared by two of them. Each
  implementation gets synthetic code bytes, and the test checks three
  inputs:
  - object-file bytes must match raw;
  - linked bytes, with every relocation field non-zero, must match by
    normalization;
  - a change outside every relocation field must miss.

  Each input must return exactly that one implementation. The test passed
  on the previous implementation before the switch.
- **Mutation check.** Limiting the lookup to the first mask group makes both
  tests fail.
- **Benchmark outcomes.** The benchmark enforces hit and miss outcomes during
  warm-up, and they held at every scale.

## 3. Measurement

### 3.1 Conditions

- Inputs are the committed zlib generation and the synthetic 10k, 30k and
  59,917-implementation generations from `tools/build_scale_generation.py`
  (seed 1, block target 4096).
- Same 14-core machine as the [baseline](FKB_PERFORMANCE_BASELINE.md).
- `before` is the benchmark built from `main` at `ccac91e`, run against the
  same generation directories, alternating with `after` per scale.
- **The machine was shared**, as it was for the baseline. Other builds were
  running:
  - 1-minute load averages were 15–50;
  - 5.6 GB of swap was in use.

  Absolute times therefore differ from the baseline document. For example,
  the 60k occupied-bucket miss was 1,027 µs before here and 579 µs in the
  baseline. Only same-run comparisons and the hash counts below are used.

### 3.2 Hashes per occupied-bucket miss

These follow from the data, not from timing.
- `C_n` is the number of implementations of size `n`.
- `M_n` is the number of distinct masks among them.
- Means are weighted by implementation, because misses are sampled by
  implementation.
- Every lookup hashes the input once for the raw digest.
  - Before: one more hash per candidate with a valid mask.
  - After: one more hash per distinct non-empty mask. An empty mask reuses
    the raw digest. 187 of zlib's 419 implementations have no relocations, so
    their mask is empty.

| Generation | Implementations | Mean `C_n` | Max `C_n` | Mean `M_n` | Max `M_n` | Hashes before → after |
|---|---:|---:|---:|---:|---:|---|
| zlib | 419 | 2.3 | 8 | 1.54 | 5 | 3.3 → 1.9 |
| 10k | 10,056 | 55.6 | 192 | 1.54 | 5 | 56.6 → 1.9 |
| 30k | 30,168 | 166.9 | 576 | 1.54 | 5 | 167.9 → 1.9 |
| 60k | 59,917 | 331.4 | 1,144 | 1.54 | 5 | 332.4 → 1.9 |

The synthetic generations replicate zlib's implementations together with
their relocation lists. `M_n` is therefore zlib's distribution at every
scale. These runs show that cost follows `M_n`. They do not show that a real
multi-library corpus keeps `M_n` this small.
[FKB-PERF-08](FKB_PERF_08_SCALE.md#identification-by-bytes-and-m_n) measured
that it does not.

### 3.3 Warm query latency

p50 in µs, before → after, from one alternating run per scale with a 1 s
budget per query:

| Query | zlib | 10k | 30k | 60k |
|---|---|---|---|---|
| `identify_function_bytes` miss, occupied size | 7.9 → 3.8 | 208 → 4.3 | 1,161 → 5.5 | 1,027 → 4.9 |
| `identify_function_bytes` hit, raw bytes | n/a | 323 → 37 | 1,097 → 40 | 1,125 → 39 |
| `identify_function_bytes` hit, linked bytes | n/a | 226 → 40 | 1,194 → 42 | 1,133 → 39 |
| `identify_function_bytes` miss, empty size | 2.6 → 0.08 | 2.7 → 0.04 | 2.7 → 0.04 | 2.2 → 0.04 |

- zlib has no byte probes, so it has no byte-hit rows.
- The remaining ~40 µs of a hit is building the match: target applicability,
  trust and provenance. It does not depend on scale.
- An empty-size miss no longer hashes the input.
- p99 is not reported, because it was dominated by machine load. It moved by
  more than 20× between `before` and `after` on queries whose code did not
  change, such as `identify_function` and `resolve_type`.

A second set of three alternating runs (200 ms budget) gave these 10k
occupied-bucket miss p50 values:
- before: 111, 126 and 186 µs;
- after: 1.5, 2.6 and 1.7 µs.

### 3.4 Open cost

The benchmark times its mirror of `ResolverIndex::build`, which now includes
the mask groups. Each value is the minimum over three alternating runs, each
of which is itself a median of five builds:

| Generation | Before | After |
|---|---:|---:|
| zlib | 0.31 ms | 0.76 ms |
| 10k | 31.0 ms | 28.4 ms |

At 10k the difference is smaller than the run-to-run spread, which was
28–65 ms.

Live heap after `open` of the 10k generation (`open --heap`):

| | Before | After | Change |
|---|---:|---:|---:|
| Live bytes | 2,837,902,160 | 2,845,233,616 | +7.3 MB (+0.26%) |
| Live allocations | 30,903,847 | 30,967,719 | +63,872 |

That is about 730 bytes and 6.4 allocations per implementation. These are
digest and entity-id `String` copies in the new maps. Extrapolated to 60k,
it is about 44 MB against a 10.2 GiB heap.

## 4. Reproduce

```sh
python3 tools/build_scale_generation.py --impls 10000
python3 tools/build_scale_generation.py --impls 30000
python3 tools/build_scale_generation.py --impls 59917
cargo bench -p fission-kb --bench read_path -- queries <generation-dir>
cargo bench -p fission-kb --bench read_path -- open <generation-dir> --heap
```

The `queries` report now also includes:
- `size_buckets.max_masks`;
- `size_buckets.impl_weighted_mean_masks`;
- `hashes_per_occupied_miss`.

For `before`, build the same benchmark from `ccac91e`.
