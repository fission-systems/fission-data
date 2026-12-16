# Fission integration

## Current state

Fission currently consumes only the FID resource pinned in its
`resources.lock`. The native FunctionDB datasets produced here are validated and
distributed as a separate `functiondb-*` release archive, but there is not yet
a Fission runtime consumer for FPK header kind `20`.

This is the main gap between data production and data consumption. Until the
integration below exists, FunctionDB's practical effectiveness is unmeasured.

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
