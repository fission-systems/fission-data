# FKB-PERF-08: FPK3 from 10,000 to 1,000,000 functions

This step measures FPK3 images of up to a million function implementations:
cold and warm lookups, memory, page faults, p99 latency and the number of
relocation masks per function size (`M_n`). The format and the reader did not
change. The writer did, because it could not build an image this large.

## Summary

- **Opening scales.** A million functions (6.4 GiB) open in 11 ms from a cold
  disk with 39 MiB of memory. The JSONL backend needed 50 s and 10 GiB for
  60,000.
- **Lookups by digest and name scale.** With a page cache that holds the pages
  in use, `identify_function` takes 10.5 µs at a million functions and 6.9 µs
  at 10,000. With the default 32 MiB cache it takes 158 µs, because pages are
  read and verified again.
- **Identifying a function by its bytes does not scale.** Its cost follows
  `M_n`. The specification hoped that `M_n` stays flat as a corpus grows. In
  92,292 functions of 159 real static libraries it grows almost in proportion,
  to about half the number of candidates. In the worst synthetic case a lookup
  takes 0.1 ms at 100,000 functions and 17 ms at a million.
- **`resolve_aggregates` is linear**, since it returns every aggregate: 2.1 s and
  1.3 GiB at a million functions.

[What should change](#what-should-change) proposes a fix for the third point,
which [is done](FKB_PERF_08_SAMPLES.md). This document keeps the measurements
from before it, and from before images became
[42% smaller](FKB_PERF_08_SIZE.md).

## The images

A generation directory of a million functions would take about 75 GB, and the
writer loaded all of it. Two changes make these images possible:

- **`ImageBuilder` takes one record at a time.** It keeps rows and distinct
  strings in memory, and record text in a scratch file. Its images are byte for
  byte those of the old writer, for zlib and for the 10k generation.
- **The `scale_image` example feeds it copies of the zlib generation**, made by
  the rules of `cargo xtask build-scale-generation`. At 10k, all 41,968 records
  equal the ones of that script, except that digests of whole records are
  derived instead of recomputed. The images have the same size.

| Functions | Entities | Image | Build time | Peak memory |
|---:|---:|---:|---:|---:|
| 10,056 | 41,968 | 66 MiB | 1.4 s | 0.5 GB |
| 60,336 | 251,728 | 397 MiB | 7.1 s | 1.0 GB |
| 100,141 | 417,788 | 659 MiB | 16 s | 1.1 GB |
| 1,000,153 | about 4.17 million | 6,587 MiB | 277 s | 7.8 GB |

The million-function build also wrote a 25 GB scratch file. `fpk3 build` on the
10k generation directory now takes 13.8 s and 2.4 GB instead of 19.2 s and
4.8 GB. It still loads and verifies the whole generation first.

There are two variants of each image from 60k up:
- **Shared masks:** a copied function keeps its relocations, so `M_n` stays that
  of zlib. This is the best case.
- **Scattered masks:** every copy has its relocations at random offsets, so
  almost no two functions share a mask. This is the worst case.

The images up to 100k pass `Deep` validation (19 s and 1.1 GB at 100k). **The two
million-function images were not `Deep`-validated.** The validator holds the
whole image in memory and would have needed about 11 GB. Every page that a
query read was verified, and every probe returned what it should.

## Results

A laptop with an Apple M4 Pro and 24 GB of memory, shared with other jobs (load
average 9 to 34). Cold and warm runs are medians of five fresh processes with
the default 32 MiB page cache. Masks are shared unless noted.

### From process start

Milliseconds from the start of `open`. "Cold" means the operating system has
not cached the image.

| Work | 10k cold | 10k warm | 60k cold | 60k warm | 100k cold | 100k warm | 1M cold | 1M warm |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `open` | 1.2 | 0.4 | 2.4 | 0.8 | 3.1 | 1.1 | 11.4 | 8.0 |
| First function | 4.9 | 0.8 | 9.1 | 1.7 | 10.3 | 2.3 | 25.5 | 11.0 |
| 100 functions | 32 | 7 | 109 | 15 | 114 | 17 | 228 | 31 |
| 1,000 functions | 41 | 17 | 323 | 51 | 493 | 75 | 1,508 | 172 |
| 1,000 byte misses | 3.6 | 2.1 | 19 | 6.4 | 15 | 8.0 | 264 | 37 |
| 1,000 types | 60 | 36 | 358 | 77 | 573 | 127 | 2,327 | 326 |
| 1,000 prototypes | 59 | 31 | 369 | 79 | 569 | 122 | 2,436 | 350 |
| `resolve_aggregates` | 44 | 18 | 329 | 108 | 493 | 179 | 6,821 | 2,051 |
| Mixed session | 56 | 27 | 517 | 140 | 1,116 | 217 | 7,037 | 2,300 |

- **`open` grows with the page table**, which it hashes: 32 bytes per 16 KiB
  page, 13 MB at a million functions.
- **Random queries on a large image share few pages.** 1,000 functions take 154
  disk reads at 10k and 17,312 at a million, about 17 each. A cold query then
  costs 1.5 ms.
- The mixed session loads the aggregates, looks up 1,000 functions by bytes and
  identifies 100 of them. The aggregates dominate it.

### Memory and page faults

| Work, cold | 10k | 60k | 100k | 1M |
|---|---:|---:|---:|---:|
| `open` | 12 MiB | 12 MiB | 13 MiB | 39 MiB |
| 1,000 functions | 34 MiB | 57 MiB | 56 MiB | 81 MiB |
| `resolve_aggregates` | 46 MiB | 170 MiB | 181 MiB | 1,317 MiB |

These are peak resident sizes. Major page faults say nothing here: there are
one or two per process at every size (eight in one case), because the reader
fetches pages with `pread`. The disk reads above are the figure to watch. Minor faults follow the
resident size, from 1,100 for `open` at 10k to 87,000 for the aggregates at a
million.

### Latency of a query in a running process

Microseconds, p50 / p99, over 1,000 distinct inputs of each kind that repeat:

| Query | JSONL, 60k | 10k | 60k | 100k | 1M |
|---|---:|---:|---:|---:|---:|
| `identify_function` hit | 273 | 6.8 / 9.9 | 35 / 93 | 58 / 122 | 158 / 287 |
| Bytes, hit | about 600 | 7.9 / 13 | 38 / 109 | 63 / 133 | 179 / 395 |
| Bytes, miss | 579 | 0.9 / 4.7 | 1.0 / 5.0 | 1.0 / 5.0 | 11 / 54 |
| `resolve_type` hit | 56 | 23 / 95 | 51 / 171 | 103 / 255 | 311 / 556 |
| `resolve_type` miss | | 0.2 / 0.2 | 0.2 / 0.3 | 0.2 / 0.3 | 0.4 / 0.5 |
| `resolve_prototype` hit | | 24 / 33 | 57 / 194 | 111 / 244 | 340 / 1,660 |
| `resolve_aggregates` | 90,600 | 9,300 | 99,300 | 176,800 | 2,196,000 |

"Bytes, miss" uses sizes that known functions have. The JSONL column is p50
from the [baseline](FKB_PERFORMANCE_BASELINE.md), an older run with 512 inputs.
At 60k, type and aggregate queries are about as fast as there; the other
queries are faster.

### The page cache decides

The same queries with a larger page cache, p50 in microseconds:

| Query | Cache | 10k | 60k | 100k | 1M |
|---|---:|---:|---:|---:|---:|
| `identify_function` hit | 32 MiB | 6.9 | 33 | 60 | 158 |
| | 128 MiB | 6.8 | 8.6 | 8.8 | 105 |
| | 512 MiB | 7.4 | 8.7 | 8.9 | 10.5 |
| `resolve_type` hit | 32 MiB | 23 | 50 | 104 | 308 |
| | 128 MiB | 24 | 26 | 27 | 200 |
| | 512 MiB | 24 | 26 | 27 | 30 |

**The search itself hardly depends on the size of the image.** What grows is the
number of different pages that 1,000 random inputs touch. Each page that no
longer fits costs a read, a SHA-256 and sometimes an inflate. A consumer of an
image above about 60k functions should set `page_cache_bytes` to 128 MiB or more
if it makes thousands of queries. The cache only grows as far as it is used.

## Identification by bytes and `M_n`

A lookup hashes the input once, and once more for each distinct relocation mask
among the known functions of that size (specification, section 10.2). The number
of masks is `M_n`, and the number of known functions of the size is `C_n`.

### Real libraries

zlib is the only library in this repository, so `benchmarks/relocation_masks.py`
reads static libraries directly. The corpus is every x86-64 `.a` file in the
pinned `gcc:13.3.0` image: 159 archives, among them OpenSSL, ICU, glibc,
libstdc++, SQLite, ImageMagick and libgo. Functions with equal code and masks
count once. On eight of the libraries the script found every one of the 7,241
functions that the FunctionDB extractor finds, with equal masks and digests.

| Archives | Functions | Mean `C_n` | Mean `M_n` | p50 | p90 | p99 | Max `M_n` |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 24 | 15,816 | 44 | 18 | 19 | 33 | 43 | 43 |
| 36 | 20,145 | 51 | 22 | 23 | 41 | 51 | 56 |
| 68 | 50,996 | 104 | 53 | 53 | 99 | 121 | 128 |
| 159 | 92,292 | 187 | 93 | 92 | 174 | 230 | 243 |

Means and percentiles are weighted by function. Adding the archives in two other
orders gives the same trend. **From 16k to 92k functions, 5.8 times as many, mean
`M_n` grows 5.1 times.** Different functions rarely have their relocations in the
same places. Mask groups halve the hashing on real code; they do not remove its
growth.

### What it costs

| Functions | Masks | Mean `M_n` | Max `M_n` | Miss, p50 | Miss, p99 | Raw hit, p50 | Linked hit, p50 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 60k | shared | 0.9 | 4 | 1.0 µs | 5.0 µs | 38 µs | 35 µs |
| 60k | scattered | 105 | 432 | 59 µs | 370 µs | 97 µs | 139 µs |
| 100k | shared | 0.9 | 4 | 1.0 µs | 5.0 µs | 63 µs | 63 µs |
| 100k | scattered | 163 | 717 | 108 µs | 644 µs | 169 µs | 223 µs |
| 1M | shared | 0.9 | 4 | 11 µs | 54 µs | 179 µs | 172 µs |
| 1M | scattered | 1,259 | 7,161 | **16.5 ms** | **53.7 ms** | 5.7 ms | 22.5 ms |

- The real corpus of 92k functions has 93 masks per lookup. That is 57% of the
  scattered image of about that size, and 100 times the shared one.
- **At a million functions, page reads cost more than hashing.** The reader
  looks each hash up in `DIGEST_INDEX`, and each lands on a random page. A miss
  reads about 1,370 pages, one per mask, and the cache cannot hold them.
- No real corpus of a million functions was measured. If `M_n` keeps growing as
  above, a binary with 10,000 functions would take one to three minutes to
  identify by bytes.

## What should change

1. **Compare a few bytes before hashing** ([done](FKB_PERF_08_SAMPLES.md)). Each
   row of `MASK_MEMBERS` can carry eight bytes of the function, taken at evenly
   spaced positions outside the mask. A lookup compares them first and hashes only when they match. In a
   trial, 3,000 functions of the real corpus were looked up this way, and the
   mean number of hashes fell from 93.7 to 1.9, counting the first. The filter
   also avoids the `DIGEST_INDEX` reads. It only skips hashes that cannot
   match, so results stay the same. This changes the format (revision 6), and
   no image has been released. It also changes the records: they hold digests but
   no code, so the extractor has to write the eight bytes.
2. **A larger default page cache**, or one that depends on the image size.
3. **A way to ask for aggregates by name or in parts**, before anything calls
   `resolve_aggregates` on a large image.
4. **A streaming `Deep` validator**, before images of several GiB are released.
   Less urgent since images shrank: a million functions now validate in 66 s with
   6.8 GB of memory.

The first should come before the Fission integration (FKB-PERF-09): it changes
the format, and it is the only cost here that grows with the corpus and that a
consumer cannot configure away.

## Limits of these measurements

- Images are copies of one library. Their functions have only 270 different
  sizes, while the real corpus has 4,190. Candidates per size are therefore
  higher than in a real corpus.
- Code bytes are pseudo-random, so they compress badly and never resemble each
  other.
- The drive's own cache is not flushed between cold runs.

## Reproducing

From the repository root, with 24 GB of memory and 40 GB of free disk for the
million-function image:

```sh
(cd rust/fission-kb && cargo build --release --features writer --example scale_image)
target/release/examples/scale_image --replicas 239 \
  --out 100k.fpk3 --probes 100k.json          # --relocations scattered
(cd rust/fission-kb && cargo bench --bench read_path --no-run)  # prints its path
python3 benchmarks/fpk3_scale.py --bench BENCH_BINARY \
  --image 100k=100k.fpk3:100k.json --clone > scale.json
```

- The images above use 24, 144, 239 and 2,387 replicas.
- `--clone` makes the uncached copy of each cold run as an APFS clone. At 10k
  and 100k this gave the same disk reads as a full copy, and times within the
  noise. Leave it out on other file systems.
- One image and one cache size: `read_path image-queries IMAGE PROBES
  --page-cache-mib 512`.

For the masks of real libraries, copy the archives out of the image first:

```sh
docker run --rm --platform linux/amd64 gcc:13.3.0 sh -c \
  'find /usr/lib /usr/local/lib /usr/local/lib64 -name "*.a" -type f -print0 |
   tar --null -T - -cf -' | tar -xf - -C ARCHIVES
python3 benchmarks/relocation_masks.py --directory ARCHIVES
```
