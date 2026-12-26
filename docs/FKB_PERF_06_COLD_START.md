# FKB-PERF-06 follow-up: queries from a cold start

[FKB-PERF-06](FKB_PERF_06_QUERIES.md) made queries fast once their pages are
in memory. This step looks at a new process whose image is not in the
operating system's file cache either. The file format does not change.

## Where the time went

`PagedFile` read one 16 KiB page per miss. On the laptop used here, one
uncached random read costs:

| Read size | Time |
|---:|---:|
| 16 KiB | 118 µs |
| 64 KiB | 172 µs |
| 256 KiB | 213 µs |
| 1 MiB | 360 µs |
| 4 MiB | 845 µs |

A read 64 times larger takes three times as long, so the number of reads set
the latency, not the bytes. Resolving 1,000 functions at 10k implementations
verified 1,387 pages, nearly all of them read one at a time.

## What changed

- **One head read.** `open_file` reads the first 1 MiB at once. It holds the
  directory, the page table and `META`, and its whole pages go into the
  cache.
- **Read-ahead that grows.** Each segment counts its cache misses. The first
  six misses read one page each. After that the read doubles every second
  miss, up to 1 MiB. A single lookup therefore stays cheap, and a segment that
  keeps missing is soon loaded in large pieces.
- **Only into free cache slots.** Once the cache is full, a miss reads one
  page. Read-ahead never evicts a page and never exceeds the memory budget.
- **Verified on first use.** A page read ahead is cached without being
  hashed, and is hashed when a query first needs it. No unverified byte is
  returned, and no time goes to hashing pages that nobody uses. The number of
  verified pages is almost unchanged.
- **Failures stay local.** If a larger read fails, the requested page is read
  alone. A bad sector or a corrupt page affects only queries that need it.

There are no threads and no `unsafe` code. `Fpk3Reader::disk_reads()` reports
the number of reads.

## Results

Milliseconds from the start of `open` in a fresh process, median of five runs
with the old and new binaries interleaved. The laptop was busy with other jobs
(load average about 40), so single figures vary by tens of percent.

**10k synthetic generation, 138.6 MB**

| Work | Cold before | Cold now | Warm before | Warm now | Reads now |
|---|---:|---:|---:|---:|---:|
| Open | 1.7 | 1.2 | 0.36 | 0.52 | 2 |
| 1 function | 8.7 | 8.5 | 0.9 | 1.1 | |
| 10 functions | 37.7 | 31.8 | 2.9 | 6.2 | |
| 100 functions | 129 | **45** | 11.1 | 13.7 | |
| 1,000 functions | 189 | **58** | 25.4 | 27.1 | 169 |
| 10 misses | 5.9 | 9.5 | 0.7 | 1.8 | |
| 1,000 misses | 73 | **17** | 8.3 | 8.3 | 30 |
| 1 type | 15.6 | 17.9 | 1.6 | 3.2 | |
| 1,000 types | 354 | **158** | 69 | 73 | 1,368 |
| 1,000 prototypes | 339 | **138** | 63 | 63 | 1,286 |
| `resolve_aggregates` | 225 | **90** | 33 | 36 | 519 |
| Mixed session | 290 | **141** | 46 | 52 | 1,066 |

**zlib, 6.1 MB**

| Work | Cold before | Cold now | Warm before | Warm now | Reads now |
|---|---:|---:|---:|---:|---:|
| Open | 1.2 | 1.4 | 0.21 | 0.35 | 2 |
| 1 function | 3.0 | 2.0 | 0.5 | 0.7 | |
| 419 functions | 9.2 | 7.8 | 4.5 | 5.2 | 21 |
| 51 types | 9.5 | 6.7 | 3.2 | 3.1 | 28 |
| `resolve_aggregates` | 6.8 | 3.8 | 1.7 | 1.8 | 25 |
| Mixed session | 13.0 | 8.0 | 4.8 | 5.1 | 35 |

"Warm" means a fresh process whose file is in the operating system's cache.

### What it costs

- **The first few queries of a warm process.** Copying pages that are not
  needed yet adds 0.15 ms to open and up to about 4 ms over the first ten
  queries at 10k. The gap mostly closes over 1,000 queries.
- **Ten cold misses** got slower, because the growing reads start before they
  pay off.
- **Memory.** The cache fills sooner. Peak RSS rises by 2 to 18 MiB at 10k
  and about 2 MiB on zlib, within the same 32 MiB cache budget plus one read
  buffer.
- **Steady state.** With a full cache, the p50 of the PERF-06 query benchmark
  is 1 to 9% higher over three runs each. The binaries ran in a fixed order,
  so this does not separate a small cost from noise.

### A larger cache helps types

1,000 types touch more than 32 MiB, so the cache fills and read-ahead stops.
With `page_cache_bytes` at 64 MiB they take 102 ms instead of 158 (182 reads)
and the mixed session 83 ms instead of 141 (214 reads). Peak RSS was 64 and
90 MiB, against 68 and 79. The default stays at 32 MiB. A consumer that
resolves many types from a large image should raise it.

## Tried and rejected

- **Other window settings.** Starting earlier, growing faster, and limits of
  256 KiB or 4 MiB were all close to the chosen values or worse. Faster growth
  helped long runs slightly and made the first query slower.
- **No read-ahead in segments larger than the cache.** `PAYLOADS` is more
  than twice the cache at 10k, so its read-ahead looked wasteful. Turning it
  off made 1,000 functions about 50% slower and types about 40% slower.

## What remains

The first function query at 10k still takes about 8 ms. It needs 58 pages
spread over many segments, and larger reads do not help with that. Two things
would:
- **Fewer or closer pages.** [FKB-PERF-07](FKB_PERF_07_LAYOUT.md) does this.
- **Parallel reads.** 1,000 random 16 KiB reads took 119 ms on one thread and
  22 ms on eight. That needs threads inside the reader or an API for callers
  to prefetch, so it waits for a consumer that needs it.

These figures come from one SSD. Slower or remote storage should gain more
from fewer reads, but that has not been measured.

## Reproducing

The figures above were taken with `benchmarks/fpk3_cold_start.py`, which
`cargo xtask bench` has replaced. From the repository root, the same scenarios
on a generation and on the image built from it
([`benchmarks/README.md`](../benchmarks/README.md)):

```sh
cargo xtask bench --generation NAME=GENERATION_DIR
```

It copies the image so that the operating system has not cached it:
`F_NOCACHE` on macOS, `POSIX_FADV_DONTNEED` on Linux. It needs no root access
and does not flush the drive's own cache. The figures above are from macOS.
For another page cache size, run the bench binary directly:
`read_path cold IMAGE PROBES SCENARIO --page-cache-mib N`.
