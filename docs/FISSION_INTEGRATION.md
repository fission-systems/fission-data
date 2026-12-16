# Fission integration

## Current state

The first consumer path is implemented in Fission:

- `PathConfig::detect` resolves `functions_dir` from an explicit resource root
  (`<root>/databases/functions`), workspace `databases/functions`, or an
  ambient bundle root, and discovers `*.fpk` recursively. `resources status`
  reports `functions_dir` and `functions_present`.
- `fission_signatures::functiondb::FunctionDatabase` opens FPK1 kind `20`
  tables, validates `symbol|<json>` records and indexes code hashes,
  normalized hashes, sizes and symbols. `identify_bytes` tries the raw code
  SHA-256 first and then applies each same-size record's relocation mask
  (offset/width list from the JSONL record) before comparing the normalized
  SHA-256.
- `fission_decompiler::functiondb::FunctionDbIdentifier` loads every
  discovered table and matches loaded binaries' functions by address and
  symbol size.
- `fission_cli identify` reports FunctionDB matches additively:
  `functiondb_considered`, `functiondb_matched`, `functiondb_matches`,
  `functiondb_databases`, `functiondb_functions`, plus
  `functiondb_matched`/`functiondb_matches` on `--function`.

Packaging remains separate: FunctionDB is released as its own archive and is
not yet pinned in Fission's `resources.lock` by the existing FID installer.

## Measured effectiveness

`benchmarks/functiondb_effectiveness.py` builds a zlib 1.3.1 `O2` binary from
the pinned source archive in the pinned GCC container, then runs the Fission
CLI with this repository as `--resource-root`.

Result (unstripped x86_64 ELF, same pinned GCC 13.3.0 build):

| Metric | Value |
|---|---:|
| Zlib `O2` ground-truth names / addresses in binary | 130 / 130 |
| FunctionDB databases loaded (O0/O2/Os) | 3 (419 functions) |
| FunctionDB name recall | 100% (130/130) |
| FunctionDB address recall | 100% (130/130) |
| Wrong-name addresses | 0 |
| Ambiguous addresses (identical code / aliases) | 14 |
| Match records (O2 / Os) | 146 / 15 |
| FID baseline on same binary | 2 matched of 288 considered |

Scope notes: binaries compiled with a different compiler/version/optimisation
or stripped of symbol sizes are not yet evaluated. The benchmark is separate
from FreshBench evaluation data.

## Consumer contract

The FunctionDB artifact contract is:

- `catalog/functions.toml` describes each dataset build (library, version,
  target, compiler, optimization, flags, source/FPK hashes and record counts).
- `databases/functions/<library>/<version>/<target>/<opt>/functions.jsonl`
  contains canonical JSONL records validated by `schemas/function.schema.json`.
- `databases/functions/<library>/<version>/<target>/<opt>/functions.fpk` is an
  FPK1 table with header kind `20`, zlib+row codec, sorted by symbol.
  Each record is `symbol|<compact canonical JSON>` and decodes to the exact
  JSONL line.
- `functions.stats.json` records extraction coverage and omissions for the
  dataset.

A Fission consumer needs to:

1. discover FunctionDB tables under the installed resource root (for example a
   `functiondb` resource entry alongside `fid` in `resources.lock`);
2. open kind `20` FPK tables through the existing `FpkReader` path;
3. expose lookup by symbol and, once a stable hash index is defined, by code
   fingerprint (`code_sha256` / `normalized_code_sha256`);
4. keep the existing FID path unchanged; FunctionDB is additive.

## Integration stages

1. **Packaging** — ship FunctionDB as its own release archive and teach
   Fission's resource installer to unpack it into a separate `functions/`
   directory without changing the FID archive layout.
2. **Reader** — add a Fission-side reader/smoke test that opens a pinned
   FunctionDB FPK from this repository and resolves known zlib symbols.
3. **Matching** — use FunctionDB records in the analysis pipeline (name
   recovery and/or function fingerprint matching) behind a feature flag, and
   measure its effect separately from FID.
4. **Accuracy evaluation** — evaluate against compiled binaries with known
   ground truth (compiled from the same pinned source with independent
   toolchains/flags). This is independent of FreshBench evaluation data.

## Non-goals here

- FreshBench evaluation corpora must not be imported into FunctionDB.
- Fission's embedded resource policy (ADR 0022) stays unchanged; FunctionDB is
  an optional installed resource until a separate decision says otherwise.
