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
  projection/policy resolution with pinned golden vectors
  (`src/target.rs`, `src/trust.rs`, `tests/golden/fkb_trust_vectors.json`);
- absolute FPK2 parser resource limits (`ResourceLimits`) for file size,
  record count, section count, uncompressed section bytes and index entries.

FPK3 runtime images (`docs/FPK3_SPEC.md`, FKB-PERF-04) live in `src/fpk3/`:

- the image writer (`src/fpk3/writer/`), behind the `writer` cargo feature so
  that readers do not compile it, and the `fpk3` binary that runs it:

  ```sh
  cargo run --release --features writer --bin fpk3 -- \
    build ../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 zlib.fpk3
  ```

  Output is byte-identical for the same generation, writer version, layout
  parameters and `miniz_oxide` version (pinned exactly in `Cargo.toml`).
  `ImageBuilder` takes records one at a time and can keep their payloads in a
  scratch file, for images larger than memory. The `scale_image` example uses it
  to write synthetic images of up to a million functions
  (`docs/FKB_PERF_08_SCALE.md`).
- the `Deep` validator and build-time equivalence check (`src/fpk3/deep/`),
  an independent implementation of the spec that shares no layout code with
  the writer. `fpk3 verify <image> [--generation <dir>]` runs them. The
  hand-built golden image and corruption tests are in `tests/fpk3_deep.rs`,
  and the `cargo-fuzz` target and its committed seeds are in `fuzz/`.
- the reader (`src/fpk3/reader/`, FKB-PERF-05), with an in-memory `Bytes`
  source and a `PagedFile` source that reads ahead and verifies each page
  before its first use.
  `KnowledgeResolver::open_fpk3` answers the same queries as
  `KnowledgeResolver::open` from the image's hot segments; with a pinned root
  the state is `ReleaseAuthenticated`, otherwise the image is `Deep`-validated
  first and the state is `StructurallyValid`. `tests/fpk3_differential.rs`
  compares every query with the generation backend
  (`docs/FKB_PERF_05_READER.md`, `docs/FKB_PERF_06_QUERIES.md`,
  `docs/FKB_PERF_07_LAYOUT.md`, `docs/FKB_PERF_07_TYPES.md`).

## Names-only images

`fpk3 names` (feature `writer`, `src/names/`) builds an image from libraries
that you already have, so that Fission can name their functions in the programs
that link them: x86-64 COFF libraries, such as the static MSVC runtime, for
Windows programs, and ELF objects and static archives, such as musl's `libc.a`
or Rust rlibs, for x86-64 and AArch64 Linux programs
([`docs/FKB_NAMES_ELF.md`](../../docs/FKB_NAMES_ELF.md)).
Symbols are tagged as Rust, C++ (MSVC or Itanium) or C, and the names of every
language are offered to C, C++ and Rust programs.

```sh
cargo run --release --features writer --bin fpk3 -- names --output msvc.fpk3 \
  libcmt@14.44.17.14=libcmt.lib libucrt@10.0.26100=libucrt.lib
FISSION_FKB_GENERATION=msvc.fpk3 fission_cli ...
```

The image holds names and digests of function bytes; it holds no types and no
semantics. Beside it the command writes `<image>.records.jsonl` and
`<image>.provenance.jsonl`, and it prints the root digest, which can be pinned
with `FISSION_FKB_IMAGE_ROOT`. The target of the image comes from the
libraries, and libraries of two targets are refused.
Fission also has to query the knowledge base for the program at hand: versions
that query it only for ELF ignore a Windows image, and versions that query it
only for x86-64 C programs on Linux ignore the rest of a Linux image.

- Knowledge read from a binary is `identified`, so it reaches `hint` at most
  ([ADR 0003](../../docs/adr/0003-identified-origin-reaches-hint.md)). A
  function is `tested` only after a self-identification test: its own bytes,
  looked up in the built image, give its name and no other.
- Functions with too little code to tell apart are left out
  (`identifies_by_bytes`; 12 bytes at least on AArch64; no bare system call on
  Linux). Functions whose code is the same under several names, such as many
  template instantiations, stay in the image but are blocked. The report counts
  them as `confusable`.
- Import entries, objects of link-time code generation and LLVM bitcode hold no
  code to read; they, and functions that cannot be read, are counted under
  `skipped`.
- The image is derived from your libraries and their license applies to it. This
  repository publishes no such image.

The crate has no Fission analysis or decompiler code.
Integration tests consume the committed FPK2 tables, canonical golden vectors
and generation artifacts under the repository root. The golden vectors were
produced by the Python implementation that this repository no longer contains.

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked --all-features
```

`benches/read_path.rs` is a read-path benchmark binary (`harness = false`).
Plain `cargo bench` runs a short phase and query benchmark on the committed
zlib generation. `cargo xtask bench` runs one process per measurement with it
and writes a report; see
[`benchmarks/README.md`](../../benchmarks/README.md). The `open-fpk3` and
`open-fpk3-bytes` modes, and `queries --fpk3 IMAGE` or `--fpk3-bytes IMAGE`
(with `--page-cache-mib N`), measure the FPK3 reader. `cold-probes` and `cold`
measure the first queries of a fresh process, and `image-queries` needs no
generation.
