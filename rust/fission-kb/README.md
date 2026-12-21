# fission-kb (Rust reference reader)

Reference Rust consumer for the Fission Knowledge Base (FKB) v2 artifacts
produced by `fission-data`:

- FPK2 binary container reader, structural/deep validation, named indexes,
  lazy row-block loading and bounded LRU cache (`src/fpk2.rs`);
- FKB canonical JSON profile `fission-fkb-json/1`, parsing and SHA-256 hashing
  (`src/canonical.rs`);
- Generation manifest, entity/alias index reader, composite
  `(dataset_id, legacy_id)` alias resolution, `ShardReader` (manifest/FPK2
  digest + JSONL equality checks) and `VerifiedGeneration` (logical index
  checked against physical shard claims) (`src/generation.rs`);
- KnowledgeResolver API (`src/resolver.rs`): real function identification by
  code hash/fingerprint and type/prototype layout recovery with target
  applicability filtering and per-candidate trust policy decisions
  (`TrustDecision::is_analysis_usable` gates analysis use). It also resolves
  SemanticDB records with a trust decision per fact (`resolve_semantics`),
  PatternDB metadata-tier toolchain rules against a binary section
  (`detect_toolchain`), LibraryDB/SymbolDB membership of a symbol
  (`library_membership`) and RuntimeDB observations (`runtime_observations`);
- Target Context validation/matching and fail-closed trust
  projection/policy resolution with shared Python/Rust golden vectors
  (`src/target.rs`, `src/trust.rs`, `tests/golden/fkb_trust_vectors.json`);
- absolute FPK2 parser resource limits (`ResourceLimits`) for file size,
  record count, section count, uncompressed section bytes and index entries.

The crate is a library only; it has no Fission analysis or decompiler code.
Integration tests consume the committed Python-produced FPK2 tables, canonical
golden vectors and generation artifacts under the repository root to validate
cross-language compatibility.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

`benches/read_path.rs` is a read-path baseline binary (`harness = false`).
Plain `cargo bench` runs a short phase and query benchmark on the committed
zlib generation; `benchmarks/fkb_read_path.py` drives the full per-process
memory and latency measurements described in
`docs/FKB_PERFORMANCE_BASELINE.md`.
