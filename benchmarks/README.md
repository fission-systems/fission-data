# Benchmarks

These benchmarks measure data quality separately from FreshBench evaluation.

## FunctionDB effectiveness

`functiondb_effectiveness.py` builds a zlib 1.3.1 `O2` binary from the pinned
source archive in the pinned GCC container, runs
`fission_cli --resource-root <fission-data> identify <binary> --json`, and
compares FunctionDB matches against ELF symbol-table ground truth.

Prerequisites: Docker, Python 3.11+, `readelf` (GNU binutils), the pinned zlib
archive (`python3 tools/fetch_sources.py --dest upstream/inputs`), and a built
Fission CLI containing the FunctionDB consumer.

```sh
python3 benchmarks/functiondb_effectiveness.py \
  --fission-cli /path/to/fission_cli \
  --report /tmp/functiondb-effectiveness.json
```

The report includes FunctionDB name/address recall, ambiguity, wrong-name
count, matched optimization variants, and the FID baseline on the same binary.
The script exits non-zero if any ground-truth zlib name is missed or mismatched.
