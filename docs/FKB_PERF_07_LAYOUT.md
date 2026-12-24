# FKB-PERF-07: a layout that follows the queries

After [FKB-PERF-06](FKB_PERF_06_QUERIES.md) and the
[cold-start work](FKB_PERF_06_COLD_START.md), the cost of a query came mostly
from the number of pages it touched: each cold page is a disk read, and each
page read is hashed. Digests were scattered by value, entities by ID, and
payloads were stored raw. This step changes the file layout (FPK3
specification, revision 4). Query results do not change.

A [follow-up](FKB_PERF_07_TYPES.md) removes payload reads from type queries.

## Results

Images at the default settings:

| | Before | Now |
|---|---:|---:|
| 10k synthetic | 138.6 MB | **68.1 MB** |
| zlib | 6.08 MB | **3.19 MB** |

At 10k, `PAYLOADS` shrank from 80.1 to 10.6 MB. `COLD_RECORDS` went from 31.1
to 29.2 MB, because related records now share a block.

### From a cold start

Milliseconds from the start of `open` in a fresh process, median of five runs
with the old and new binaries interleaved. "Before" is the reader with
read-ahead. The laptop was shared with other jobs (load average about 20).

**10k synthetic generation**

| Work | Cold before | Cold now | Warm before | Warm now | Pages before | Pages now |
|---|---:|---:|---:|---:|---:|---:|
| 1 function | 7.3 | **5.1** | 1.1 | 0.9 | | |
| 10 functions | 27.7 | **17.0** | 5.6 | 2.4 | | |
| 100 functions | 40.1 | **29.8** | 12.7 | 7.3 | | |
| 1,000 functions | 52.0 | **40.9** | 24.2 | 18.5 | 1,387 | 810 |
| 1,000 misses | 14.1 | **4.7** | 7.9 | 2.5 | 605 | 68 |
| 1 type | 16.2 | **6.9** | 3.0 | 1.2 | | |
| 1,000 types | 138 | **87** | 68.5 | 66.2 | 2,689 | 840 |
| 1,000 prototypes | 133 | **83** | 64.1 | 60.5 | 2,616 | 840 |
| `resolve_aggregates` | 84.8 | **46.5** | 34.4 | 26.6 | 1,888 | 718 |
| Mixed session | 135 | **69** | 47.3 | 40.1 | 2,438 | 1,205 |

**zlib**

| Work | Cold before | Cold now | Warm before | Warm now | Pages before | Pages now |
|---|---:|---:|---:|---:|---:|---:|
| 1 function | 1.9 | **1.5** | 0.61 | 0.55 | | |
| 419 functions | 7.6 | **5.4** | 4.5 | 4.1 | 77 | 56 |
| 51 types | 5.8 | **5.0** | 3.1 | 3.5 | 114 | 59 |
| 151 prototypes | 8.9 | **8.0** | 5.7 | 6.2 | 114 | 60 |
| `resolve_aggregates` | 4.2 | **3.2** | 1.7 | 1.6 | 96 | 55 |
| Mixed session | 7.9 | **6.3** | 4.7 | 4.7 | 140 | 90 |

Peak RSS falls as well. At 10k, functions take 29 MiB instead of 45, types 41
instead of 67, and the mixed session 65 instead of 78.

### Steady state

Median latency (p50) at 10k once the caches are full, median of three
interleaved runs:

| Query | Before | Now |
|---|---:|---:|
| `identify_function` hit | 8.3 µs | 7.5 µs |
| Bytes hit, raw | 10.8 µs | 9.4 µs |
| Bytes hit, linked | 10.0 µs | 8.6 µs |
| `resolve_type` hit | 40.5 µs | 31.2 µs |
| `resolve_prototype` hit | 40.8 µs | 31.8 µs |
| `resolve_aggregates` | 13.7 ms | 10.9 ms |

On zlib, `resolve_aggregates` improves by 12% (458 to 401 µs), single types and
prototypes are unchanged, and the others gain 0 to 9%.

### What it costs

Inflating blocks takes time. Compared with the same layout and raw payloads,
a warm process at 10k is slower: 1,000 types took 64 ms instead of 53, and the
mixed session 40 instead of 33. That is why warm types gain little overall and
get about 0.4 ms slower on zlib. A cold process gains from the smaller file:
the mixed session took 66 ms instead of 95. Half the file size and faster cold
starts were judged worth it.

## What changed

- **Entities are grouped by what they describe.** A symbol sits next to its
  definitions, instances and implementations, and a type next to its layouts,
  instead of in ID order.
- **Digests are grouped by the entity that uses them.** A result reads
  adjacent rows instead of one page per digest.
- **`DIGEST_INDEX` finds a digest by value.** Its 8-byte rows cover only the
  digests that queries look up, so a miss reads a much smaller table.
- **Four payload fields became `ENTITIES` columns:** `canonical_name`,
  `mangled`, `definition_ref` and `kind`. They fill bytes that were reserved.
  Function queries and the scan for aggregate types read no payload.
- **`PAYLOADS` is compressed** in 16 KiB zlib blocks. The reader keeps up to
  8 MiB of inflated blocks (`OpenOptions::payload_cache_bytes`).

`Deep` checks the digest order, the index and every block. The equivalence
check also derives the entity order and the new columns from the records.

### Choosing the block size

At 10k, median of three runs, in milliseconds:

| Raw block | Image | 1,000 types, cold | 1,000 types, warm | Session, cold | Session, warm |
|---:|---:|---:|---:|---:|---:|
| raw payloads | 137.6 MB | 89 | 56 | 100 | 34 |
| 2 KiB | 77.2 MB | 105 | 79 | 81 | 44 |
| 4 KiB | 71.8 MB | 94 | 72 | 73 | 41 |
| 8 KiB | 69.5 MB | 93 | 67 | 72 | 41 |
| **16 KiB** | 68.1 MB | 89 | 71 | 69 | 41 |
| 32 KiB | 67.0 MB | 96 | 73 | 72 | 42 |

The sizes from 4 to 32 KiB are close, and differences of a few percent are
noise. A payload cache of 256 MiB instead of 8 MiB made no measurable
difference on these scenarios.

## Tried or considered, and not done

- **Keeping frequent strings in memory.** The first function query at 10k
  reads 46 pages, 14 of them from `STRINGS`. Most of them come with the 1 MiB
  head read, so keeping them would save only their hashing: an estimated 0.08 ms of
  5.1 cold and of 0.9 warm.
- **Parallel reads.** The first function query still makes 31 reads, but many
  depend on the result of an earlier one, so threads would not remove them.
  1,000 functions need 153 reads. This can be reconsidered for a consumer with
  slower storage.
- **zstd.** Not compared yet. It would add a dependency.

## Correctness

- The differential test passes unchanged: every query returns the same result
  as the JSONL backend. One of its readers now runs without a payload cache.
- `fpk3 verify --generation` passes on both images.
- New tests corrupt each new rule and check the error: digest order and
  uniqueness, the digest index, entity order, payload blocks, the payload
  columns and the expansion limits. The golden image is still assigned by
  hand.

## Reproducing

As in the [cold-start document](FKB_PERF_06_COLD_START.md#reproducing).
`fpk3 build --payload-block-target N` sets the block size.
`fpk3_cold_start.py`, since replaced by `cargo xtask bench`, was changed to
flush the drive's write queue on macOS before it
measures. Without that, first reads of a new copy waited for its writes and
some cold runs looked 40 to 60 ms slower than they were.
