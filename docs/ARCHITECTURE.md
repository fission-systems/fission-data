# Architecture and scope

`fission-data` is the resource and knowledge-data repository for the Fission
ecosystem. It is not part of the Fission binary, and it is not the benchmark
corpus.

## Repository boundaries

| Repository | Responsibility |
|---|---|
| Fission | Decompiler, loader, emulator, solver and analysis algorithms |
| FreshBench | Independent evaluation, ground truth and benchmark corpora |
| `fission-data` | External binary-analysis knowledge, signatures and resources |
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

- `signatures/fid/` — 57 Function ID (FID) databases as 228 FPK tables
- `databases/functions/` — native FunctionDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `20`)
- `databases/types/` — native TypeDB datasets: zlib 1.3.1 at `O0`/`O2`/`Os`,
  as canonical JSONL records and derived FPK tables (header kind `21`)
- `databases/semantics/` — native SemanticDB dataset: zlib 1.3.1 function
  behavior summaries built from `source/semantics/` annotations and human
  review records (header kind `22`); see `docs/SEMANTICDB.md`
- `benchmarks/` — data-quality benchmarks (FunctionDB effectiveness, TypeDB
  layout accuracy) kept separate from FreshBench evaluation data
- `source/fid/` — Ghidra notes and common-symbol lists
- `catalog/` — machine-readable manifest/functions, provenance, license, and
  pinned source/build records
- `licenses/` — upstream license texts
- `schemas/` — public data-model schemas for catalogs and FunctionDB records
- `tools/` — dependency-free generator, validator, source fetcher, and rebuilders
- `scripts/functiondb-build.sh` — builds FunctionDB in the pinned container
- `tests/` — validation unit tests
- `docs/` — architecture, FunctionDB, data policy, reproducibility and roadmap

## Target knowledge databases

The long-term direction is a Fission-native knowledge database rather than only
a converter for Ghidra FID files. Start with the first three and add the rest
only when their inputs and evaluation are reproducible:

| Database | Contents | Phase |
|---|---|---|
| FunctionDB | Standard-library function signatures and identities | P1 (started: zlib 1.3.1) |
| TypeDB | Structs, enums, function prototypes | P1 |
| ProvenanceDB | Source, license, build environment and digests | P0 |
| ABIDB | Calling conventions, registers, argument passing | P1/P2 |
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

FPK remains the Fission runtime format. Human-maintainable inputs and catalogs
are the source of truth; packs are derived artifacts.

## Near-term layout

New areas are added only when they contain real data or code; avoid empty
placeholder trees.

```text
catalog/             manifest, functions, provenance, licenses, pinned sources/toolchains
licenses/            upstream license texts
databases/functions/ native FunctionDB JSONL sources and FPK tables
schemas/             public data-model schemas
source/fid/          kept upstream notes
signatures/fid/      current FID FPK tables (Fission-compatible path)
scripts/             reproducible container build entry points
tools/               catalog generator, validator, source fetcher and rebuilders
tests/               validator tests
docs/                architecture, FunctionDB, policy, reproducibility, roadmap
```

Future directories such as `pipelines/`, `toolchains/`, `fixtures/` and
`benchmarks/` (for data-quality measurements, not FreshBench evaluation) are
introduced with their first real content.
