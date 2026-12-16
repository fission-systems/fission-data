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
      (compatible with Fission's installer allowlist)
- [x] Gate the release job on the reproducibility workflow for the same commit
- [x] Pin source archives and toolchain versions in `catalog/sources.toml`
- [x] Add a reproducibility workflow that rebuilds every dataset byte for byte
- [x] Remove the Ghidra-derived legacy FID corpus, its rebuild pipeline,
      catalogs and CI from the main branch; keep the `fid-1` release published
- [ ] Protect the `fid-1` tag and release from deletion (repository settings)
- [ ] Fission: stop installing FID by default, keep it as an optional
      resource from `fid-1`, keep the FID reader, and add regression tests for
      environments without FID
- [ ] Rename release tags from `functiondb-*` to a knowledge-base name
      (for example `knowledge-*`) together with Fission's `resources.lock`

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
      (superseded by removal from the main branch)
- [x] Cut the first `functiondb-*` release (`functiondb-1`)
- [ ] Pin the native databases archive in Fission's default installation flow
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

- [ ] ABIDB: calling conventions and argument-passing rules
- [ ] CompilerDB: compiler and optimization characteristics
- [ ] RuntimeDB: Rust, Go, Swift and C++ runtime metadata
- [ ] LibraryDB: versions, packages and dependencies
- [ ] PatternDB: function boundaries and common code patterns
- [x] SemanticDB foundation: per-fact model, closed vocabularies, hash-bound
      human review records, deterministic JSONL/FPK (kind 22), citation
      validation (`docs/SEMANTIC_MODEL.md`)
- [x] SemanticDB zlib 1.3.1 corpus: 94 API entries, 16 functions with facts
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

## Format notes

- FPK stays the Fission runtime format.
- SQLite, Parquet and JSONL are development, analysis and interchange formats;
  choose them per dataset rather than committing to one engine for all data.
- Empty directories are not created ahead of content.
