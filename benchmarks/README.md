# Benchmarks

These benchmarks measure data quality separately from FreshBench evaluation.

## FunctionDB effectiveness

`functiondb_effectiveness.py` builds zlib 1.3.1 binaries at `O0`, `O2` and `Os`
(unstripped and stripped) from the pinned source archive in the pinned GCC
container, then runs:

- `fission_cli --resource-root <fission-data> identify <stripped> --json`
- `fission_cli --resource-root <fission-data> decomp <stripped> --all --json`

It compares FunctionDB identify matches and automatic decompiler names with
ELF symbol-table ground truth, including ambiguity, wrong-name counts, matched
optimization variants, and the FID baseline.

Prerequisites: Docker, Python 3.11+, `readelf` (GNU binutils), the pinned zlib
archive (`python3 tools/fetch_sources.py --dest upstream/inputs`), and a built
Fission CLI containing the FunctionDB consumer and decompiler naming path.

```sh
python3 benchmarks/functiondb_effectiveness.py \
  --fission-cli /path/to/fission_cli \
  --report /tmp/functiondb-effectiveness.json
```

Use `--variants O2` or `--skip-decomp` for a faster run. The script exits
non-zero if any ground-truth zlib name is missed or mismatched.
