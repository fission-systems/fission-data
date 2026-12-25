# FKB-PERF-08 follow-up: identifying functions by bytes at scale

[FKB-PERF-08](FKB_PERF_08_SCALE.md) found that identifying a function by its
bytes does not scale: a lookup hashes the input once per distinct relocation mask
of its size, and in real libraries the number of masks grows with the corpus.
This step stores eight bytes of code with every function. A lookup compares them
first, and hashes only when they agree. Results do not change.

## Results

Before is revision 5 of the format, now is revision 6. "Scattered" images are the
worst case: almost no two functions share a mask.

### Hashes per lookup on real code

3,000 functions of the 159 static libraries, looked up among all of them
(`cargo xtask measure relocation-masks`):

| Functions | Mean `M_n` | Hashes before | Hashes now |
|---:|---:|---:|---:|
| 15,816 | 18 | 19.1 | 1.80 |
| 20,145 | 22 | 23.2 | 1.82 |
| 50,996 | 53 | 54.2 | 1.90 |
| 92,292 | 93 | 94.2 | **1.89** |

Every lookup hashes the whole input once, and 0.8 more on average find the
function under its own mask. **The number no longer grows with the corpus.**

### Latency

p50 / p99 in a running process, with the default 32 MiB page cache:

| Image | Query | Before | Now |
|---|---|---:|---:|
| 100k, scattered | Miss | 108 / 644 µs | **12 / 46 µs** |
| | Raw hit | 169 / 738 µs | **78 / 158 µs** |
| | Linked hit | 223 / 812 µs | **87 / 177 µs** |
| 1M, scattered | Miss | 16.5 / 53.7 ms | **0.11 / 0.57 ms** |
| | Raw hit | 5.7 / 49.8 ms | **0.27 / 0.83 ms** |
| | Linked hit | 22.5 / 66.7 ms | **0.35 / 1.0 ms** |
| 100k, shared masks | Miss | 1.0 / 5.0 µs | 1.5 / 3.0 µs |
| | Raw hit | 63 / 133 µs | 60 / 113 µs |

From process start, 1,000 misses on the million-function scattered image take
0.42 s from a cold disk instead of 13.2 s, and 0.15 s warm instead of 12.1 s.
They read 5,749 times from disk instead of 1,371,550.

- What is left grows with `M_n`, since a lookup still computes one sample per
  mask. At a million functions that is 1,259 masks on average, about 0.1 µs each.
- With shared masks, a miss at 100k costs half a microsecond more than before:
  there are few hashes to save.

### Size

| Image | Before | Now |
|---|---:|---:|
| zlib | 3.29 MB | 3.29 MB |
| 10k | 69.7 MB | 70.1 MB (+0.5%) |
| 100k | 691.2 MB | 695.1 MB (+0.6%) |

## What changed

- **Records.** Function implementations have `normalized_code_sample`: eight
  evenly spaced bytes among those that no relocation covers. FunctionDB stores
  digests and no code, so only `tools/build_functiondb.py`, which reads the
  object files, can compute it. The zlib datasets were rebuilt.
  - Only the 419 implementations changed. Every entity id stayed the same, and so
    did SemanticDB and TypeDB.
  - The field is optional in a generation. A group with a member that lacks it is
    hashed as before.
  - Fission ignores fields that it does not know, so it can read the new
    FunctionDB tables as they are.
- **`MASK_MEMBERS`** rows grow from 8 to 16 bytes, for the sample. Members are
  sorted by it, so that a lookup in a large group is a binary search.
- **The reader** reads the groups and intervals of a size in one piece each. The
  samples alone gave 26 µs per miss on the 100k scattered image, and this gave 12.
- **No `DIGEST_INDEX` lookup per mask.** This was most of the time at a million
  functions, since each one read a random page.

## Correctness

- A sample can only rule a member out. Functions with the same masked code have
  the same bytes outside the mask, so a member that would match always has the
  sample of the input.
- The differential test gives every seventh function no sample, and returns the
  same results as the JSONL backend for object, linked and unknown bytes.
- The writer rejects two functions with equal masked code and different samples.
  `Deep` checks this too, along with the order and the zeros. The equivalence
  check compares every sample with the record.
- **Nothing in an image can prove a sample right**, as with the digests: both come
  from the extractor. A wrong one hides its function from lookups by linked
  bytes. The extractor is tested on hand-computed examples, and the
  reproducibility workflow rebuilds the data.

## Reproducing

As in the [scale document](FKB_PERF_08_SCALE.md#reproducing). Images of earlier
revisions must be rebuilt with `fpk3 build`.
