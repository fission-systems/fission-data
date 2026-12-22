# FKB-PERF-08 follow-up: smaller images

Images held every record twice: as the tables that queries read, and as the
original text in `COLD_RECORDS`. No query read the text, and it was 42% of an
image. Revision 7 of the format leaves it out.

## Results

| Image | Before | Now | Change |
|---|---:|---:|---:|
| zlib (419 functions) | 3.29 MB | 2.05 MB | -38% |
| 10,056 functions | 70.1 MB | 40.6 MB | -42% |
| 100,141 functions | 695 MB | 405 MB | -42% |
| 1,000,153 functions | 6.97 GB | **4.05 GB** | -42% |

The last two are the "scattered" images of the
[scale document](FKB_PERF_08_SCALE.md).

| Work | Before | Now |
|---|---:|---:|
| Build, 100k | 16 s, 1.1 GB | 8 s, 1.2 GB |
| Build, 1M | 277 s, 7.8 GB | 107 s, 5.1 GB |
| `Deep` validation, 100k | 19 s, 1.1 GB | 6 s, 0.8 GB |
| `Deep` validation, 1M | not run (about 11 GB) | 66 s, 6.8 GB |
| `open`, 1M, cold | 11.4 ms, 39 MiB | 7.0 ms, 27 MiB |

- **A million-function image passes `Deep` validation for the first time.** It was
  not tried before, because it would have needed about 11 GB.
- `open` is faster because it hashes the page table, which shrinks with the image.
- Query latency at 100k is the same within the noise, as expected: queries never
  read the text.
- Times are from a laptop that other jobs shared, and "before" times from an
  earlier run, so small differences mean nothing.

### What the rest is made of

At 100k, 4,047 bytes per function (with its share of types, symbols and
semantic records):

| Segment | Bytes per function | Share |
|---|---:|---:|
| `PAYLOADS` (compressed) | 1,073 | 27% |
| `DIGESTS` | 978 | 24% |
| `ENTITIES` | 534 | 13% |
| `TRUST_SCOPES` | 253 | 6% |
| `CLAIMS` | 236 | 6% |
| `STRINGS` | 187 | 5% |
| `REFS` | 174 | 4% |
| `LISTS` | 164 | 4% |
| Everything else | 448 | 11% |

Queries use all of these. The digests do not compress.

### Download size

The runtime archive is `tar.zst`. Compressed with `zstd -19`:

| Image | Before | Now | Now, per function |
|---|---:|---:|---:|
| zlib | 2.24 MB | 1.02 MB | 2,426 B |
| 100k | | 213 MB | 2,126 B |

`zstd -3` gives 230 MB for the 100k image. That image consists of copies of one
library, so zlib is the safer guide.

## Where the text is now

In `generation-entities.jsonl`, where it always was. `META.source` still names
that file's digest, so an image and its records can be matched at any time. The
file compresses well: 10.5 MB for zlib becomes 0.7 MB.

- The equivalence check used the copy in the image to rebuild the file. It now
  reads the file itself, checks the same digests, and requires its records to be
  exactly the entities of the image. It then compares every stored field as
  before.
- **What is lost:** someone who has only an image can no longer see fields that no
  query returns, such as `fact_attestation_refs`. They need the metadata archive.
  The design keeps JSONL out of the runtime archive anyway
  ([section 7](KNOWLEDGE_BASE_DESIGN.md), "Archive separation").

[ADR 0002](adr/0002-fpk3-distribution.md) says how images are to be split and
shipped.
