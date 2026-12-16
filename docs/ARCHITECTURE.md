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
- `source/fid/` — Ghidra notes and common-symbol lists
- `catalog/` — machine-readable manifest, provenance, license, and pinned-input records
- `licenses/` — upstream license texts
- `schemas/` — public data-model schemas
- `tools/` — dependency-free generator, validator, source fetcher, and rebuilder
- `tests/` — validation unit tests
- `docs/` — data policy, reproducibility status and roadmap

## Target knowledge databases

The long-term direction is a Fission-native knowledge database rather than only
a converter for Ghidra FID files. Start with the first three and add the rest
only when their inputs and evaluation are reproducible:

| Database | Contents | Phase |
|---|---|---|
| FunctionDB | Standard-library function signatures and identities | P0/P1 |
| TypeDB | Structs, enums, function prototypes | P1 |
| ProvenanceDB | Source, license, build environment and digests | P0 |
| ABIDB | Calling conventions, registers, argument passing | P1/P2 |
| CompilerDB | Compiler/optimization code-generation characteristics | P1/P2 |
| RuntimeDB | Rust, Go, Swift and C++ runtime metadata | P1/P2 |
| LibraryDB | Library versions, packages and dependencies | P1 |
| PatternDB | Function-boundary and code-pattern data | P2 |
| SymbolDB | Public symbols and name-recovery data | P2 |
| SemanticDB | Function semantics, side effects, memory behavior | P2/P3 |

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
catalog/        manifest, provenance, licenses, pinned inputs/toolchain
licenses/       upstream license texts
schemas/        public data-model schemas
source/fid/     kept upstream notes
signatures/fid/ current FID FPK tables (Fission-compatible path)
tools/          catalog generator and validator
tests/          validator tests
docs/           architecture, policy, reproducibility, roadmap
```

Future directories such as `databases/`, `pipelines/`, `toolchains/`,
`fixtures/` and `benchmarks/` (for data-quality measurements, not FreshBench
evaluation) are introduced with their first real content.
