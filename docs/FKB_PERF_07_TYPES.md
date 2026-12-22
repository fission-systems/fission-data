# FKB-PERF-07 follow-up: type queries without payloads

After the [layout change](FKB_PERF_07_LAYOUT.md), a profile showed two costs
that a reader could avoid:
- Type, prototype and aggregate queries inflated and parsed `PAYLOADS` blocks,
  although a result needs only a few fields of each payload.
- Every string search started from scratch, and its first steps always
  compared the same strings.

This step puts what type queries need in fixed-width rows (FPK3
specification, revision 5) and keeps the first steps of string searches in
memory. Query results do not change.

## Results

"Before" is the image and reader of the layout change. All runs interleave the
old and new binaries on a laptop shared with other jobs (load average 8 to 34).

| Image | Before | Now |
|---|---:|---:|
| 10k synthetic | 68.1 MB | 69.7 MB (+2.4%) |
| zlib | 3.19 MB | 3.29 MB (+3.1%) |

### From process start

Milliseconds from the start of `open` in a fresh process. Median of nine warm
and five cold runs.

**10k synthetic generation**

| Work | Warm before | Warm now | Cold before | Cold now | RSS before | RSS now |
|---|---:|---:|---:|---:|---:|---:|
| 1,000 functions | 18.8 | **16.9** | 42.6 | 42.3 | 29 MiB | 30 MiB |
| 1,000 misses | 2.5 | 2.4 | 5.7 | 5.3 | 10 MiB | 10 MiB |
| 1,000 types | 65.2 | **36.8** | 100.3 | **65.1** | 41 MiB | 30 MiB |
| 1,000 prototypes | 61.9 | **35.4** | 87.7 | **62.3** | 41 MiB | 30 MiB |
| `resolve_aggregates` | 28.1 | **18.1** | 50.7 | **41.9** | 49 MiB | 42 MiB |
| Mixed session | 44.6 | **28.5** | 75.5 | **61.4** | 65 MiB | 58 MiB |

**zlib**

| Work | Warm before | Warm now | Cold before | Cold now |
|---|---:|---:|---:|---:|
| 419 functions | 4.4 | **3.6** | 5.6 | 5.5 |
| 51 types | 3.8 | **2.2** | 5.5 | **4.1** |
| 151 prototypes | 6.2 | **4.1** | 9.3 | **5.8** |
| `resolve_aggregates` | 1.6 | **1.3** | 3.4 | 3.1 |
| Mixed session | 4.9 | **3.3** | 7.0 | **5.6** |

**The first few cold queries do not gain, and some lose a little.** The new
rows are in a segment of their own, so the first queries make about as many
reads as before or a few more:
- At 10k, the first type took 8.0 ms instead of 7.5 and the first ten 27.3
  instead of 24.8. In a repeat with 21 runs on a busier machine they were 19%
  and 11% slower.
- On zlib, the first function took 2.1 ms instead of 1.6 (2.4 instead of 2.1 in
  the repeat). The function scenario makes 14 disk reads instead of 11.
- The first prototype went both ways between the two measurements.

From about 100 types on, the new layout is faster.

### Steady state

Median latency (p50) once the caches are full, median of three interleaved
runs:

| Query | 10k before | 10k now | zlib before | zlib now |
|---|---:|---:|---:|---:|
| `identify_function` hit | 8.9 µs | 7.7 µs | 7.1 µs | 6.0 µs |
| `resolve_type` hit | 32.9 µs | **25.3 µs** | 27.0 µs | **19.7 µs** |
| `resolve_type` miss | 0.62 µs | **0.17 µs** | 0.42 µs | **0.04 µs** |
| `resolve_prototype` hit | 34.0 µs | **24.3 µs** | 28.8 µs | **21.6 µs** |
| `resolve_aggregates` | 12.0 ms | **9.4 ms** | 414 µs | **347 µs** |

Queries by function bytes changed by -11% to +5%, which is within the noise.

## What changed

- **`TYPE_LAYOUTS` holds one row per type layout:** its type, its two digests
  and a `detail` string. The detail is a JSON object with only the payload
  fields that a result returns.
- **Equal details are stored once.** The 13,560 layouts of the 10k image have
  2,855 distinct details, about 1 MB. Parsing one short string replaces
  inflating a 16 KiB block.
- **`ENTITIES` carries `qualified_name` and `names`** of structural types, in
  bytes that were reserved.
- **String searches keep their first ten steps in memory** once they have been
  taken: at most 1,023 strings of up to 64 bytes each.
- **Cheaper text.** Digests are formatted from a table, and an identifier is
  built with one allocation.
- **The manifest digest of a shard is looked up once** instead of per result.

`PAYLOADS` still holds the payloads of types, so every entity's payload can be
read the same way. No function or type query reads it.

## Considered, and not done

- **Fixed-width rows for members and parameters.** The detail is parsed as JSON
  because a result returns it as JSON. Separate rows would have to be turned
  back into it.
- **Dropping type payloads from `PAYLOADS`.** It would save space, but a payload
  would then be read differently depending on the record kind.
- **Skipping page digests or mapping the file with `unsafe`.** Both would
  weaken what the reader guarantees.

## Correctness

- The differential test passes unchanged: every query returns the same result
  as the JSONL backend.
- `Deep` checks the new rows: order, one row per layout, references, and that
  each detail is canonical and holds only the listed fields. It also derives
  `type.layout_by_type` from them. The equivalence check compares every new
  column with the canonical record. `fpk3 verify --generation` passes on both
  images.
- A test corrupts `PAYLOADS` and checks that function, type, prototype and
  aggregate queries still answer.
- The golden image, still assigned by hand, now has a type and a layout. New
  tests corrupt each rule. A 62-second fuzz run of the validator (299,088
  inputs) found no crash.

## Reproducing

As in the [cold-start document](FKB_PERF_06_COLD_START.md#reproducing). Images
of earlier revisions must be rebuilt with `fpk3 build`.
