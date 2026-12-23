# Benchmarks

These benchmarks measure data quality separately from FreshBench evaluation.

## Identification collisions

`identification_collisions.py` counts the functions of unrelated static
libraries that the implementations of a knowledge base match by bytes, under
different limits on how little code may identify a function
([results](../docs/FKB_IDENTIFICATION_LIMITS.md)). It needs only Python.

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

## FKB read-path baseline (FKB-PERF-00)

`fkb_read_path.py` measures the current FPK2/generation read path of the Rust
reference reader (`rust/fission-kb`): cold `KnowledgeResolver::open` time and
its phase breakdown, peak RSS, live heap after open, on-disk bytes per domain
(JSONL vs FPK2) and warm query latency. Synthetic generations at larger sizes
come from `tools/build_scale_generation.py`, which writes to the gitignored
`target/fkb-scale/` directory. Method, commands and results are in
[`docs/FKB_PERFORMANCE_BASELINE.md`](../docs/FKB_PERFORMANCE_BASELINE.md).

```sh
python3 tools/build_scale_generation.py --impls 10000
python3 benchmarks/fkb_read_path.py \
  --dataset zlib=datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
  --dataset 10k=target/fkb-scale/impls-10000-seed-1-block-4096
```

The bench binary also measures the FPK3 reader (FKB-PERF-05) directly; see
[`docs/FKB_PERF_06_QUERIES.md`](../docs/FKB_PERF_06_QUERIES.md). Build an image
with the `fpk3` binary (`writer` feature), then run, from `rust/fission-kb`:

```sh
cargo bench --bench read_path -- open-fpk3 IMAGE
cargo bench --bench read_path -- queries GENERATION_DIR --fpk3 IMAGE \
  --page-cache-mib 256
```

Each `open-fpk3` run measures one open in a fresh process, so repeat the
command for a median. `open-fpk3-bytes` and `--fpk3-bytes` read the whole
image into memory instead of reading pages on demand.

`fpk3_cold_start.py` measures queries in a fresh process with the image not
in the operating system's cache; see
[`docs/FKB_PERF_06_COLD_START.md`](../docs/FKB_PERF_06_COLD_START.md).

`fpk3_scale.py` measures images of growing size, written by the `scale_image`
example of `rust/fission-kb`, and `relocation_masks.py` measures how many
relocation masks the functions of real static libraries have; see
[`docs/FKB_PERF_08_SCALE.md`](../docs/FKB_PERF_08_SCALE.md). The second also counts
the hashes of a lookup with and without code samples; see
[`docs/FKB_PERF_08_SAMPLES.md`](../docs/FKB_PERF_08_SAMPLES.md).

`fission_fkb_ab.py` runs a Fission CLI without a knowledge base, with a
generation and with an FPK3 image, checks that the answers are the same, and
reports time and memory; see
[`docs/FKB_PERF_09_FISSION.md`](../docs/FKB_PERF_09_FISSION.md).
