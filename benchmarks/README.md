# Benchmarks

These benchmarks measure data quality separately from FreshBench evaluation.
The measurements of byte identification over static libraries are
`cargo xtask measure` commands; the others are still scripts in this directory.

## Identification collisions

`cargo xtask measure identification-collisions` counts the functions of
unrelated static libraries that the implementations of a knowledge base match by
bytes, under different limits on how little code may identify a function
([results](../docs/FKB_IDENTIFICATION_LIMITS.md)).

## FunctionDB effectiveness

`functiondb_effectiveness.py` builds zlib 1.3.1 binaries at `O0`, `O2` and `Os`
(unstripped and stripped) from the pinned source archive in the pinned GCC
container, then runs:

- `fission_cli --resource-root <fission-data> identify <stripped> --json`
- `fission_cli --resource-root <fission-data> decomp <stripped> --all --json`

It compares FunctionDB identify matches and automatic decompiler names with
ELF symbol-table ground truth, including ambiguity, wrong-name counts, matched
optimization variants, and the FID matcher counts (zero, because this
repository no longer contains FID tables; the run measures Fission without FID).

Prerequisites: Docker, Python 3.11+, `readelf` (GNU binutils), the pinned zlib
archive (`python3 tools/fetch_sources.py --dest upstream/inputs`), and a built
Fission CLI containing the FunctionDB consumer and decompiler naming path.

```sh
python3 benchmarks/functiondb_effectiveness.py \
  --fission-cli /path/to/fission_cli \
  --report /tmp/functiondb-effectiveness.json
```

Use `--variants O2` or `--skip-decomp` for a faster run. Dataset selection uses
`--datasets library/version` (all FunctionDB datasets with a registered build
adapter by default); add future library builders to `BUILD_ADAPTERS`.

Pass conditions are reported separately:

- `identify_recall_pass`: recall 100% with zero unexpected false positives
  (out-of-scope or wrong-name candidates at non-ambiguous addresses);
- `identify_strict_precision_pass`: strict candidate precision 100% (fails
  when identical-code aliases add valid alternate candidates);
- `decompiler_naming_pass`: all unique-name matches restored, zero wrong
  names;
- `--require-strict-precision` makes strict precision a pass requirement;
  otherwise it is reported separately.

The script exits non-zero when `overall_pass` is false. Its report also records
`unrestored_unique_samples` (address, expected names, candidate set, observed
name) when a unique-name match is missing. `.github/workflows/evaluate.yml`
runs FunctionDB effectiveness and TypeDB layout accuracy as independent jobs,
so one failing evaluation does not skip the other, and uploads each JSON report
as a CI artifact even when its evaluation step fails.

## TypeDB layout accuracy

`typedb_accuracy.py` generates `_Static_assert` checks from TypeDB struct
records (`sizeof`, `_Alignof`, `offsetof`) and compiles them against the pinned
zlib headers in the pinned GCC container. Result: 7 structs and 129 field
offsets pass for each of O0/O2/Os; two `.c`-private structs are skipped.
The evaluate workflow runs it in its own `typedb-accuracy` job and uploads
`typedb-accuracy-report` with `if: always()` so the report survives failures.

## Knowledge base read path (`cargo xtask bench`)

```sh
cargo xtask bench                                     # measure, write target/fkb-bench/report.json
cargo xtask bench --baseline benchmarks/fkb-read-path-baseline.json
cargo xtask bench --compare-only REPORT --baseline BASELINE
```

One run measures the committed zlib generation and a synthetic generation of
at least 2,000 function implementations (`--scale-impls`), each both as a
generation directory (`fpk2`: JSONL and FPK2 shards) and as the FPK3 image
built from it (`fpk3`):

- **Cold start:** `KnowledgeResolver` opened once in each of `--samples` fresh
  processes, with the files in the operating system's cache and with a fresh
  copy that is not (`F_NOCACHE` on macOS, `POSIX_FADV_DONTNEED` on Linux;
  `--no-uncached` skips these). The drive's own cache is not flushed.
- **Memory:** resident set size after the open and its peak, from the same
  processes, and on macOS the peak memory footprint.
- **Latency:** p50, p95, p99, mean and maximum of every `KnowledgeResolver`
  query, with inputs that hit and inputs that miss. A hit set that misses or a
  miss set that hits fails the run, so a matching regression cannot make the
  reader look faster. Byte-level hits need code bytes, which only synthetic
  generations have; queries without inputs are listed under `not_measured`.
- **The query process:** under `query_run`, what it reports besides latencies,
  such as the resolver index build time, the size buckets, the hashes per miss
  and, for an image, its memory, reads and page verifications.
- **First queries:** for FPK3, what a process that just opened the image needs
  for its first lookups, scenario by scenario, with page verifications and
  disk reads, with the image in the operating system's cache and not
  (`--no-uncached` skips the second).
- **Size:** raw and gzip bytes, by table and file for a generation and by
  segment for an image, and the records of every table of a generation.

The report records the machine, the toolchain, the commit and the load
averages. Inputs are identified by digest and by repository-relative path or
file name only; no other local path is recorded.

Other inputs replace the two default ones:

```sh
cargo xtask build-scale-generation --impls 59917
cargo xtask bench --generation 60k=target/fkb-scale/impls-59917-seed-1-block-4096

cargo run --release -p fission-kb --features writer --example scale_image -- \
  --replicas 2387 --out target/1m.fpk3 --probes target/1m.json
cargo xtask bench --image 1m=target/1m.fpk3:target/1m.json
```

`--diagnostics` adds the parts of opening a generation: the time of each phase,
each component load on its own and, on macOS, the live heap.

The measurements are modes of the reader's bench binary,
[`rust/fission-kb/benches/read_path.rs`](../rust/fission-kb/benches/read_path.rs),
which can also be run by hand. The harness runs on macOS and Linux.

### Comparing with a baseline

`--baseline` fails the command on a regression:

- **Sizes**, and the **page verifications and disk reads** of the first
  queries, are always checked (by default more than 1% more fails).
- **Times and memory** are checked only if both reports are of the same kind of
  machine and neither was taken on a loaded one (by default 50% slower or 20%
  more memory fails). Otherwise they are printed and do not fail. A difference
  of up to 0.1 µs, 0.1 ms or 1 MiB is never a change.
- A baseline whose input data differs, or that has a metric the new report
  lacks, fails: take a new baseline. Metrics that only the new report has are
  counted in a note and are not checked.

[`fkb-read-path-baseline.json`](fkb-read-path-baseline.json) was taken with the
default settings on a **loaded shared machine** (Apple M4 Pro, 14 CPUs,
1-minute load average 19 at the start). Its times and memory are
**indicative only** and are never checked; its sizes, reads, page
verifications and input digests are. Take a baseline on an idle machine before
relying on times.

## Other knowledge base measurements

`cargo xtask measure relocation-masks` measures how many relocation masks the
functions of real static libraries have; see
[`docs/FKB_PERF_08_SCALE.md`](../docs/FKB_PERF_08_SCALE.md). It also counts
the hashes of a lookup with and without code samples; see
[`docs/FKB_PERF_08_SAMPLES.md`](../docs/FKB_PERF_08_SAMPLES.md).

`fission_fkb_ab.py` runs a Fission CLI without a knowledge base, with a
generation and with an FPK3 image, checks that the answers are the same, and
reports time and memory; see
[`docs/FKB_PERF_09_FISSION.md`](../docs/FKB_PERF_09_FISSION.md).
