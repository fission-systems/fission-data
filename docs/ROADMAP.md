# Roadmap

The guiding rule is data quality and reproducibility over size. A small,
licensed, rebuildable dataset is more valuable than a large unattributable
collection.

## P0 — Data trust

- [x] Machine-readable catalogs (`functions.toml`, `types.toml`,
      `semantics.toml`, `provenance.toml`, `licenses.toml`) and schemas
- [x] Dependency-free FPK, checksum and catalog validator
- [x] Validation CI on every push and pull request
- [x] Release gate requiring verified provenance and license
- [x] Include full license texts in the release archive via `NOTICE`
      (compatible with the installer allowlist of Fission up to `v1.2.0`)
- [x] Gate the release job on the reproducibility workflow for the same commit
- [x] Pin source archives and toolchain versions in `catalog/sources.toml`
- [x] Add a reproducibility workflow that rebuilds every dataset byte for byte
- [x] Remove the Ghidra-derived legacy FID corpus, its rebuild pipeline,
      catalogs and CI from the main branch; keep the `fid-1` release published
- [ ] Protect the `fid-1` tag and release from deletion (repository settings;
      a ruleset protects the `fid-*` tags, the release itself is not marked
      immutable)
- [x] Fission: stop installing FID by default and keep it as an optional
      resource from `fid-1` (`resources.lock` marks it optional); keep the
      FID reader (superseded before any release: Fission's main branch has
      removed the FID engine, the installer and `resources.lock`)
- [ ] Fission: add regression tests for environments without FID (overtaken:
      Fission's main branch has no FID engine, so all its tests run without it)
- [ ] Replace the `functiondb-*` release tags with the single `fkb-*` release
      stream ([`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md) section
      12). Fission's main branch no longer has `resources.lock`, so where
      Fission pins a release is open

## P1 — Native data construction (FunctionDB, TypeDB, ProvenanceDB)

- [x] Define JSONL/TOML source records and FPK mapping for FunctionDB
      (`schemas/function.schema.json`, `catalog/functions.toml`, FPK kind 20)
- [x] Build a first reproducible corpus from a small permissively licensed
      library (zlib 1.3.1, `O0`/`O2`/`Os`)
- [x] Record compiler, architecture, version and optimization variants in
      `catalog/sources.toml` and `catalog/functions.toml`
- [x] Record extraction coverage and omission statistics (`functions.stats.json`)
- [x] Add synthetic ELF extractor tests for unsupported objects, skip reasons,
      relocation masking and source resolution
- [x] Publish FunctionDB as an independent `functiondb-*` release archive
- [x] Connect FunctionDB to a Fission runtime consumer and measure its
      effectiveness (see `docs/FISSION_INTEGRATION.md`: identify 100% recall
      for O0/O2/Os; decompiler automatic naming restores all unique-name
      matches with 0 wrong names, including stripped binaries)
- [x] Build an independent FunctionDB accuracy benchmark against ground-truth
      binaries (separate from FreshBench; O0/O2/Os stripped and unstripped)
- [x] Freeze legacy FID corpus (`maintenance = "frozen"`); preserve `fid-1`
      and keep FID compatibility in Fission while FunctionDB expands
      (superseded by removal from the main branch here and, later, in Fission)
- [x] Cut the first `functiondb-*` release (`functiondb-1`)
- [ ] Pin the native databases archive in Fission's default installation flow
      (Fission's main branch has no installer or `resources.lock` any more)
- [ ] Evaluate binaries built with other compilers/versions and without
      unwind/function-size information
- [ ] Expand FunctionDB to more libraries and architectures (glibc, musl,
      LLVM libc, Rust std, Go runtime)
- [x] Define cross-database identity and TypeDB record model
      (`docs/DATA_MODEL.md`)
- [x] Implement TypeDB extraction and first datasets for structs, typedefs,
      enums and function prototypes (zlib 1.3.1 O0/O2/Os)
- [x] Enforce legacy FID freeze with a CI lock file (removed with the corpus)
- [x] Run effectiveness evaluation in a dedicated CI workflow
- [x] Ship only FPK tables in the runtime FunctionDB bundle; JSONL/stats stay
      in the metadata bundle
- [ ] Add standalone accuracy evaluation for data quality (not FreshBench
      evaluation)
- [ ] Keep ProvenanceDB as a required part of every new dataset

## P2 — Broader knowledge databases

FKB v2 has small zlib slices of CompilerDB, RuntimeDB, LibraryDB and PatternDB
(see [FKB 1.0.0](#fkb-100)); the items below are the broader databases.

- [ ] CompilerDB: compiler and optimization characteristics
- [ ] RuntimeDB: Rust, Go, Swift and C++ runtime metadata
- [ ] LibraryDB: versions, packages and dependencies
- [ ] PatternDB: function boundaries and common code patterns
- [x] SemanticDB foundation: per-fact model, closed vocabularies, hash-bound
      human review records, deterministic JSONL/FPK (kind 22), citation
      validation (`docs/SEMANTIC_MODEL.md`)
- [x] SemanticDB zlib 1.3.1 corpus: 94 API entries, 88 with facts (1,406
      facts, all unreviewed)
- [ ] Complete independent human review round r1 (5 zlib functions)
- [ ] SemanticDB machine verification harness (`tested` status, Phase 3)
- [ ] Fission SemanticDB reader/resolver and central FPK kind registry
- [ ] Extend the semantic model: callback invocation, struct-field conditions
- [ ] Link SemanticDB review records to GitHub pull request reviews so
      reviewer identity and independence are verifiable, not only declared
- [ ] Revisit the SemanticDB reference model before adding platforms beyond
      `linux-x86_64`
- [ ] Bind SemanticDB reviews to the semantic model version as well as the
      fact hash, so a change to the input domain or other normative rules
      sends affected reviews back for re-review
- [ ] Treat deleted or re-keyed reviewed facts as stale reviews instead of
      build errors; define or remove the `build_condition` condition atom
      before the Fission reader lands; run citation checks in the release
      workflow

## P3 — Open data infrastructure

- [ ] Publish the data specification independently of Fission internals
- [ ] Contribution workflow for external data submissions
- [ ] Hugging Face mirror for research datasets
- [ ] Interoperability with other analysis tools

## FKB 1.0.0

Phases from [`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md) section 14;
per-area status is in [`STATUS.md`](STATUS.md).

- [ ] Phase 0 — backbone and common contracts. Done: envelope v2, canonical
      JSON, identity, trust, FPK2, the kind registry, the Fission FPK kind
      namespace audit ([`FPK_KINDS.md`](FPK_KINDS.md)), distribution and
      release manifest schemas, release descriptor and derived coverage ledger.
      Open: the registry status of kinds 23–29
- [x] Phase 1 — zlib 1.3.1 `O0`/`O2`/`Os` slices for all nine domains plus the
      compatibility table, and the generation assembler
      ([`PHASE1_ZLIB.md`](PHASE1_ZLIB.md))
- [ ] Phase 2 — C++ Knowledge Pack
- [ ] Phase 3 — Rust Knowledge Pack
- [ ] Phase 4 — Go Knowledge Pack
- [ ] Phase 5 — packaging, consumer contract and migration hardening
      (started: the FPK3 runtime image and the installer in `fission-kb`, the
      `fkb-release.yml` pipeline, which has been rehearsed and has never published,
      and, in Fission, the `fission-knowledge` consumer with root pinning)
- [ ] Phase 6 — 1.0.0 acceptance and the `fkb-1.0.0` release

FKB ships once, as `fkb-1.0.0`; no intermediate FKB release is published.
Release blockers (section 13 of the design):

- [ ] Language coverage: real records in all nine domains for C, C++, Rust
      and Go (only C/zlib exists today)
- [ ] SemanticDB review: independently reviewed facts for every language cell
      (no reviewed facts yet; round r1 is prepared, not done)
- [ ] Phase 0 remainder: mark FPK kinds 23–29 as allocated in the registry
      (the audit is done; distribution/coverage ledger schemas and
      `cargo xtask ledger` are implemented)
- [ ] Fission installer/reader prerequisites: `tar.zst` (including Windows
      without system `tar.exe` zstd), generation manifest verification,
      generation activation and rollback, FPK2/envelope v2 readers for all
      kinds. Fission has removed its installer, so none of the installation
      part exists; reading images and pinning their root does
- [ ] Release rehearsal: build the release archives in CI without tagging
      and run Fission's install, activation and rollback against them, so the
      first public release is not the first run of the pipeline.
      `fkb-release.yml` builds the archives and, on Linux, macOS and Windows,
      installs, activates and rolls back the built one with `fission-kb`'s
      installer. Open: a CI run of that last step, and the same through Fission's
      commands, which do not exist yet

### Toolchain track

The CompilerDB build matrix comes first: every language pack's FunctionDB
implementations, TypeDB layouts and RuntimeDB observations reference its
builds, and toolchain-detection patterns are derived from it.

- [ ] Pin toolchains for 1.0.0: Clang (C++, next to GCC), rustc, Go gc; add
      their images and digests to `catalog/sources.toml`
- [ ] Generate CompilerDB descriptor and build records for each pinned
      toolchain and optimization variant
- [ ] PatternDB metadata-tier toolchain detection for GCC, Clang, rustc and
      gc, with positive and negative fixtures from the build matrix (GCC
      13.3.0 ELF `.comment` rule done; Clang, rustc and gc pending)
      (matches target CompilerDB `compiler` descriptors, which
      `rust/fission-data/src/kb/references.rs` accepts; builds stay rejected)
- [ ] After 1.0.0: PatternDB code-generation-tier toolchain detection for
      stripped binaries, with measured false-positive rates
- [ ] PatternDB toolchain and library detection rules to replace Detect It
      Easy, which Fission has removed
      ([#45](https://github.com/fission-systems/fission-data/issues/45))

## Format notes

- FPK stays the Fission runtime format: FPK1 tables for the databases under
  `databases/`, and one [FPK3](FPK3_SPEC.md) image per generation and target
  for FKB ([ADR 0002](adr/0002-fpk3-distribution.md)).
- SQLite, Parquet and JSONL are development, analysis and interchange formats;
  choose them per dataset rather than committing to one engine for all data.
- Empty directories are not created ahead of content.
