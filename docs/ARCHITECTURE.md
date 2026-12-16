# Architecture and scope

`fission-data` is the Fission knowledge base: native, reproducible
binary-analysis databases for the Fission ecosystem. It is not part of the
Fission binary, and it is not the benchmark corpus.

## Repository boundaries

| Repository | Responsibility |
|---|---|
| Fission | Decompiler, loader, emulator, solver and analysis algorithms |
| FreshBench | Independent evaluation, ground truth and benchmark corpora |
| `fission-data` | Native binary-analysis knowledge databases (FunctionDB, TypeDB, SemanticDB) and their provenance |
| `fission-plugin-api` | Extension interfaces |
| `fission-python` / `fission-ghidra` | SDK integrations |

FreshBench evaluation data and `fission-data` resources must stay separate so
benchmark examples cannot leak into data used by the analysis engine. Do not
commit benchmark inputs or expected outputs here.

Fission keeps the one-binary policy (ADR 0022). Resources compiled into
`fission_cli` stay embedded there; `fission-data` holds optional or large
resources installed into the per-user resource bundle. The FPK file paths and
archive member layout under `signatures/` are a compatibility contract with
Fission's `scripts/install-resources.*` and `resources.lock`.

## Current contents

- `databases/functions/` — native FunctionDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `20`)
- `databases/types/` — native TypeDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `21`)
- `databases/semantics/` — native SemanticDB dataset: zlib 1.3.1 function
  behavior summaries built from `source/semantics/` annotations and human
  review records (header kind `22`); see `docs/SEMANTICDB.md`
- `benchmarks/` — data-quality benchmarks (FunctionDB effectiveness, TypeDB
  layout accuracy) kept separate from FreshBench evaluation data
- `source/semantics/` — SemanticDB annotations and human review records
- `catalog/` — generated dataset catalogs (functions, types, semantics),
  provenance, licenses, and pinned source/build records
- `licenses/` — upstream license texts
- `schemas/` — public data-model schemas for catalogs and records
- `tools/` — dependency-free builders, catalog generator, validator and source
  fetcher
- `scripts/` — FunctionDB and TypeDB builds in the pinned container
- `tests/` — builder and validator unit tests
- `docs/` — architecture, data model, per-database docs, data policy,
  reproducibility and roadmap

The Ghidra-derived FID corpus (`signatures/fid/`, `source/fid/`,
`catalog/manifest.toml`) was removed from the main branch; the `fid-1`
release keeps it available, and Fission keeps its FID reader for
compatibility. See README "Legacy FID".

## Target knowledge databases

The direction is a Fission-native knowledge base. Add a database only when its
inputs and evaluation are reproducible, under `databases/<name>/`:

| Database | Contents | Phase |
|---|---|---|
| FunctionDB | Standard-library function signatures and identities | P1 (started: zlib 1.3.1) |
| TypeDB | Structs, enums, function prototypes | P1 |
| ProvenanceDB | Source, license, build environment and digests | P0 |
| CompilerDB | Compiler/optimization code-generation characteristics | P1/P2 |
| RuntimeDB | Rust, Go, Swift and C++ runtime metadata | P1/P2 |
| LibraryDB | Library versions, packages and dependencies | P1 |
| PatternDB | Function-boundary and code-pattern data | P2 |
| SymbolDB | Public symbols and name-recovery data | P2 |
| SemanticDB | Function semantics, side effects, memory behavior | P2 (started: zlib 1.3.1, unverified) |

Storage layers are chosen per use, not around a single database engine:

| Format | Role |
|---|---|
| SQLite | Local catalog and metadata queries during development |
| FPK | Fast read-only runtime input for Fission |
| Parquet | Large research and statistical datasets |
| JSONL | Exchange format and external contributions |
| GitHub Releases | Versioned runtime resource distribution |
| Hugging Face | Public research dataset mirror |

ABIDB is not planned: calling conventions, registers and argument passing are
Fission's SLEIGH/CSPEC responsibility.

FPK remains the Fission runtime format. Human-maintainable inputs and catalogs
are the source of truth; packs are derived artifacts.

## Layout

New areas are added only when they contain real data or code; avoid empty
placeholder trees.

```text
databases/functions/ native FunctionDB JSONL sources and FPK tables
databases/types/     native TypeDB JSONL sources and FPK tables
databases/semantics/ native SemanticDB JSONL sources and FPK tables
catalog/             dataset catalogs, provenance, licenses, pinned sources/toolchains
schemas/             public data-model schemas
source/semantics/    SemanticDB annotations and review records
tools/               builders, catalog generator, validator, source fetcher
scripts/             reproducible container build entry points
benchmarks/          data-quality measurements (not FreshBench evaluation)
tests/               builder and validator tests
licenses/            upstream license texts
docs/                architecture, data model, per-database docs, policy, roadmap
```

Future databases (RuntimeDB, CompilerDB, LibraryDB, PatternDB, SymbolDB) go
under `databases/` with their first real content. The runtime bundle keeps the
`signatures/<kind>/` archive layout that Fission's installer accepts.
