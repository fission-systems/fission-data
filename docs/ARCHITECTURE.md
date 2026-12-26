# Architecture and scope

`fission-data` is the Fission knowledge base: native, reproducible
binary-analysis databases for the Fission ecosystem. It is not part of the
Fission binary, and it is not the benchmark corpus.

## Repository boundaries

| Repository | Responsibility |
|---|---|
| Fission | Decompiler, loader, emulator, solver and analysis algorithms |
| FreshBench | Independent evaluation, ground truth and benchmark corpora |
| `fission-data` | Native binary-analysis knowledge databases (FunctionDB, TypeDB, SemanticDB and the FKB v2 domains), their provenance, and the reference Rust reader |
| `fission-plugin-api` | Extension interfaces |
| `fission-python` / `fission-ghidra` | SDK integrations |

FreshBench evaluation data and `fission-data` resources must stay separate so
benchmark examples cannot leak into data used by the analysis engine. Do not
commit benchmark inputs or expected outputs here.

Fission keeps the one-binary policy (ADR 0022). Resources compiled into
`fission_cli` stay embedded there; `fission-data` holds optional or large
resources that a user adds. Fission's main branch has no resource installer any
more (it removed `scripts/install-resources.*` and `resources.lock`), so a user
names a resource root or an FKB image. The FPK file paths under `signatures/` in
the `functiondb-*` archives are what that branch reads under a resource root.

## Current contents

- `databases/functions/` — native FunctionDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `20`)
- `databases/types/` — native TypeDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `21`)
- `databases/semantics/` — native SemanticDB dataset: zlib 1.3.1 function
  behavior summaries built from `source/semantics/` annotations and human
  review records (header kind `22`); see `docs/SEMANTICDB.md`
- `datasets/fkb/` — Fission Knowledge Base (FKB) v2 internal slices: zlib
  1.3.1 `O0`/`O2`/`Os` migrated to envelope v2 across nine domains plus a
  compatibility table (FPK2 kinds `20`–`29`), and the assembled generation
  manifest with entity and alias indexes; see `docs/KNOWLEDGE_BASE_DESIGN.md`
  and `docs/PHASE1_ZLIB.md`
- `fixtures/` — pinned Phase 0/1 fixture sources and captured raw runtime and
  pattern evidence used to build FKB v2 records
- `rust/fission-kb/` — reference Rust reader for FPK2 tables, FKB generations
  and FPK3 images, the FPK3 image writer, and the `KnowledgeResolver` API that
  Fission's `fission-knowledge` crate consumes
- `benchmarks/` — data-quality benchmarks (FunctionDB effectiveness, TypeDB
  layout accuracy) kept separate from FreshBench evaluation data
- `source/semantics/` — SemanticDB annotations and human review records
- `catalog/` — generated dataset catalogs (functions, types, semantics),
  provenance, licenses, and pinned source/build records
- `licenses/` — upstream license texts
- `schemas/` — public data-model schemas for catalogs and records
- `rust/fission-data/` — data tooling: catalog, dataset and policy validation,
  and the FKB v2 rules and builders
- `xtask/` — repository automation, including `cargo xtask validate`
- `tools/` — dependency-free builders, catalog generator and source fetcher
- `scripts/` — FunctionDB and TypeDB builds in the pinned container
- `tests/` — builder unit tests; the validator tests are in `rust/fission-data`
- `docs/` — architecture, data model, per-database docs, data policy,
  reproducibility and roadmap

The Ghidra-derived FID corpus (`signatures/fid/`, `source/fid/`,
`catalog/manifest.toml`) was removed from the main branch; the `fid-1`
release keeps it available. Fission has since removed its FID engine, so only
its releases `v0.7.0` to `v1.2.0` use that archive. See README "Legacy FID".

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

All nine domains now have a first FKB v2 slice for zlib 1.3.1 under
`datasets/fkb/`. Since FKB v2 implementation has begun, the domain
definitions and dependencies in
[`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md) section 2 take
precedence over the descriptions in this table.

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

FPK remains the Fission runtime format: FPK1 tables for the `databases/` trees
and one [FPK3](FPK3_SPEC.md) image per generation for FKB. Human-maintainable
inputs and catalogs are the source of truth; packs are derived artifacts.

## Layout

New areas are added only when they contain real data or code; avoid empty
placeholder trees.

```text
databases/functions/ native FunctionDB JSONL sources and FPK tables
databases/types/     native TypeDB JSONL sources and FPK tables
databases/semantics/ native SemanticDB JSONL sources and FPK tables
datasets/fkb/        FKB v2 envelope records, FPK2 tables and generation indexes
fixtures/            pinned fixture sources and captured raw evidence for FKB v2
rust/fission-kb/     reference Rust reader, resolver and FPK3 writer for FKB v2
catalog/             dataset catalogs, provenance, licenses, pinned sources/toolchains
schemas/             public data-model schemas
source/semantics/    SemanticDB annotations and review records
rust/fission-data/   data tooling: validation, FKB v2 rules and builders
xtask/               repository automation
tools/               builders, catalog generator, source fetcher
scripts/             reproducible container build entry points
benchmarks/          data-quality measurements (not FreshBench evaluation)
tests/               builder tests
licenses/            upstream license texts
docs/                architecture, data model, per-database docs, policy, roadmap
```

RuntimeDB, CompilerDB, LibraryDB, PatternDB and SymbolDB exist so far only as
FKB v2 domains under `datasets/fkb/`. The target layout and the migration of
the v1 `databases/` trees are defined in
[`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md#target-repository-layout).
The `functiondb-*` bundle keeps the `signatures/<kind>/` archive layout that
Fission's main branch reads under a resource root.
