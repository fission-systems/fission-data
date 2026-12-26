# Schemas

The canonical catalog files are TOML:

- [`catalog/provenance.toml`](../catalog/provenance.toml) — upstream source and provenance status per dataset family
- [`catalog/licenses.toml`](../catalog/licenses.toml) — license records referenced by provenance
- [`catalog/sources.toml`](../catalog/sources.toml) — pinned upstream inputs and build toolchains
- [`catalog/matrix.toml`](../catalog/matrix.toml) — declared native builds, targets and exclusions (see [`docs/BUILD_MATRIX.md`](../docs/BUILD_MATRIX.md))
- [`catalog/release.toml`](../catalog/release.toml) — single authored source of release identity (version, tag, consumer baseline, rulesets, packs, licenses)
- [`catalog/coverage.toml`](../catalog/coverage.toml) — generated 9 domains × 4 languages readiness/coverage ledger
- [`catalog/functions.toml`](../catalog/functions.toml) — generated FunctionDB dataset inventory
- [`catalog/types.toml`](../catalog/types.toml) — generated TypeDB dataset inventory
- `databases/functions/.../functions.jsonl` — FunctionDB records
- `databases/types/.../types.jsonl` — TypeDB records
- [`catalog/semantics.toml`](../catalog/semantics.toml) — generated SemanticDB dataset inventory
- `databases/semantics/.../semantics.jsonl` — SemanticDB records
- `source/semantics/annotations/**.toml` and `source/semantics/reviews/**.toml` — SemanticDB source annotations and human review records

The JSON Schemas in this directory describe the same data models for external
tools and for future JSON/JSONL exports. They are documentation and interchange
schemas; `cargo xtask validate` checks the TOML files and records against them
with the schema subset implemented in `rust/fission-data`.

| Schema | Data model |
|---|---|
| [`functions.schema.json`](functions.schema.json) | `catalog/functions.toml` |
| [`function.schema.json`](function.schema.json) | one FunctionDB JSONL record |
| [`function-stats.schema.json`](function-stats.schema.json) | `functions.stats.json` extraction statistics |
| [`types.schema.json`](types.schema.json) | `catalog/types.toml` |
| [`type.schema.json`](type.schema.json) | one TypeDB JSONL record |
| [`type-stats.schema.json`](type-stats.schema.json) | `types.stats.json` extraction statistics |
| [`semantics.schema.json`](semantics.schema.json) | `catalog/semantics.toml` |
| [`semantic.schema.json`](semantic.schema.json) | one SemanticDB JSONL record |
| [`semantic-stats.schema.json`](semantic-stats.schema.json) | `semantics.stats.json` statistics |
| [`semantic-annotation.schema.json`](semantic-annotation.schema.json) | one SemanticDB annotation TOML file |
| [`semantic-review.schema.json`](semantic-review.schema.json) | one SemanticDB human review TOML file |
| [`provenance.schema.json`](provenance.schema.json) | `catalog/provenance.toml` |
| [`license.schema.json`](license.schema.json) | `catalog/licenses.toml` |
| [`sources.schema.json`](sources.schema.json) | `catalog/sources.toml` |
| [`release-manifest.schema.json`](release-manifest.schema.json) | `fission-kb.json` in a knowledge base runtime archive |
| [`distribution-manifest.schema.json`](distribution-manifest.schema.json) | `fission-kb-<version>-distribution.json` of a knowledge base release |
| [`matrix.schema.json`](matrix.schema.json) | `catalog/matrix.toml` |
| [`release-descriptor.schema.json`](release-descriptor.schema.json) | `catalog/release.toml` |
| [`coverage-ledger.schema.json`](coverage-ledger.schema.json) | `catalog/coverage.toml` |

`schemas/` intentionally contains no runtime data. FreshBench evaluation data
must not be added here; see [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).
