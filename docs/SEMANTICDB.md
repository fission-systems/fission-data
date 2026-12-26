# SemanticDB

SemanticDB is the declarative function-behavior database: effects, memory
behavior, return semantics, aliasing, resource lifecycle, properties and
contracts, with per-fact evidence and verification state. The normative model
and consumer policy are in [`SEMANTIC_MODEL.md`](SEMANTIC_MODEL.md).

## Current corpus: zlib 1.3.1

```text
source/semantics/annotations/zlib/1.3.1/<symbol>.toml   94 annotations (one per public API entry)
source/semantics/reviews/zlib/1.3.1/<review_id>.toml    human review records (none yet)
databases/semantics/zlib/1.3.1/
  semantics.jsonl        canonical records, sorted by semantic_id
  semantics.fpk          FPK kind 22, zlib+row, record = semantic_id|<json>
  semantics.stats.json
catalog/semantics.toml   generated inventory with hashes
docs/reviews/semanticdb-zlib-1.3.1-r1.md   generated review request
```

- All 94 entries declared in pinned `zlib.h`: 88 resolve to FunctionDB
  `function_id`s and TypeDB prototypes; 6 are unresolved and carry no
  references: `deflateInit`, `deflateInit2`, `inflateInit`, `inflateInit2`,
  `inflateBackInit` (macros expanding to the `*_` symbols) and `gzopen_w`
  (declared only for `_WIN32` without `Z_SOLO`).
- The 88 resolved entries carry 1,406 facts about effects, return values,
  properties, memory, lifecycle, contracts and aliasing
  (`semantics.stats.json` counts them). The six unresolved entries carry none
  (unknown). Review round r1 targets `zlibVersion`, `crc32`, `compress`,
  `deflateInit_` and `deflateEnd`.
- Every fact is `ai-assisted` and `unverified`, so every fact's
  `analysis_use` is `blocked` until an independent human review approves it.

Facts describe the default zlib configuration on `linux-x86_64` unless their
scope names a build configuration (for example `zlib.dynamic_crc_table`).

## Authoring

1. Fetch the pinned sources: `python3 tools/fetch_sources.py --dest upstream/inputs`.
2. Write facts in the annotation TOML. Get each evidence entry from the pinned
   archive instead of typing hashes:

   ```sh
   python3 tools/build_semanticdb.py cite --inputs upstream/inputs \
     --source zlib-1.3.1 zutil.c 27 29          # add --documentation for zlib.h prose
   ```

   The command prints the cited lines to stderr and the evidence inline table
   to stdout.
3. Claim `never`/`must` only when the cited code makes it true on every path in
   the stated scope; otherwise use `may`, narrow the scope with a condition, or
   leave the predicate out (unknown).
4. Rebuild and validate (below). Never write `fact_id`, `fact_sha256`,
   `verification` or `analysis_use`.

## Review

```sh
python3 tools/build_semanticdb.py review-request \
  --functions zlibVersion,crc32,compress,deflateInit_,deflateEnd --round r1 \
  --inputs upstream/inputs
```

writes `docs/reviews/semanticdb-zlib-1.3.1-r1.md` (fact tables with hashes, a
checklist and a review TOML skeleton) and prints every cited excerpt to stdout.
A human reviewer who did not author the facts fills in the skeleton and commits
it under `source/semantics/reviews/zlib/1.3.1/`. Approved facts become
`reviewed` (`analysis_use = hint`) on the next build; editing a fact afterwards
makes its approval stale and returns it to `unverified`, and any
`needs_change` on the current content keeps the fact `unverified` even when
another review approves it. AI checks may help the
reviewer but never count as approval. The validator rejects a committed review
request that no longer matches the annotations.

## Build and validation

```sh
python3 tools/build_semanticdb.py build
python3 tools/generate_catalog.py
cargo xtask validate                          # offline checks
cargo xtask validate --inputs upstream/inputs # + citations, public API, constants
```

The build is pure Python (no compiler or container) and deterministic.
Validation is in Rust (`rust/fission-data`) and rebuilds the same bytes.
Offline validation re-runs the build in memory and requires byte equality with
the committed JSONL/FPK/stats, checks schemas, closed vocabularies, reference
integrity against FunctionDB/TypeDB, review validity, the catalog and the
review request. With `--inputs` it also checks every evidence hash against the
pinned archive, the public API set against `zlib.h`, and named-constant values.

Reproducibility (the same bytes) and semantic accuracy (true claims) are
separate properties: passing reproducibility says nothing about whether a fact
is correct. Accuracy comes from independent review now and from machine
verification (Phase 3) later.

CI: `validate.yml` runs offline validation on every push;
`reproducibility.yml` rebuilds SemanticDB, requires no diff in
`databases/semantics`, `catalog/semantics.toml` and `docs/reviews`, and runs
`cargo xtask validate --release --inputs upstream/inputs`.

## Distribution

The release workflow of `functiondb-*` puts
`signatures/semantics/zlib/1.3.1/semantics.fpk` with `SHA256SUMS.semantics` into
the bundle, and adds `databases/semantics`, `catalog/semantics.toml`, the five
semantic schemas and these docs to the metadata archive. `functiondb-1` was
published before that and carries FunctionDB and TypeDB only, so SemanticDB has
not been released.

A Fission reader/resolver (FPK kind 22, FactStore integration honoring
`analysis_use`) and a central FPK kind registry in `fission-signatures` are
separate Fission pull requests. Fission does not read these tables, and it does
not call the semantic query of `fission-kb` (`resolve_semantics`), which serves
the same records from FKB v2.
