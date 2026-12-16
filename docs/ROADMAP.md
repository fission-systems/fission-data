# Roadmap

The guiding rule is data quality and reproducibility over size. A small,
licensed, rebuildable dataset is more valuable than a large unattributable
collection.

## P0 — Data trust

- [x] Machine-readable catalog (`catalog/manifest.toml`, `provenance.toml`,
      `licenses.toml`) and schemas
- [x] Dependency-free FPK, checksum and catalog validator
- [x] Validation CI on every push and pull request
- [x] Release gate requiring verified provenance and license
- [x] Include full Apache-2.0 and MIT license texts in the release archive via
      `NOTICE` (compatible with Fission's installer allowlist)
- [x] Gate the release job on the reproducibility workflow for the same commit
- [x] Confirm upstream and license for the 47 community FID datasets
      (Threatrack FIDB repository, MIT) and record upstream license text
- [x] Pin raw inputs and toolchain versions in `catalog/sources.toml`
- [x] Add a reproducibility workflow that rebuilds all 228 FPK tables from
      upstream inputs byte-for-byte
- [ ] Extend reproducibility to rebuild upstream FID databases from their
      source packages (currently begins from pinned `.fidb`/`.fidbf` artifacts)

## P1 — Native data construction (FunctionDB, TypeDB, ProvenanceDB)

- [ ] Define JSONL/TOML source records and FPK mapping for FunctionDB
- [ ] Build a first reproducible corpus from current open-source libraries
      (for example recent glibc, musl, LLVM libc, Rust std, Go runtime)
- [ ] Record compiler, architecture, version and optimization variants in the
      manifest
- [ ] Define TypeDB records for structs, enums and function prototypes
- [ ] Add standalone accuracy evaluation for data quality (not FreshBench
      evaluation)
- [ ] Keep ProvenanceDB as a required part of every new dataset

## P2 — Broader knowledge databases

- [ ] ABIDB: calling conventions and argument-passing rules
- [ ] CompilerDB: compiler and optimization characteristics
- [ ] RuntimeDB: Rust, Go, Swift and C++ runtime metadata
- [ ] LibraryDB: versions, packages and dependencies
- [ ] PatternDB: function boundaries and common code patterns
- [ ] SemanticDB: function meaning, side effects and memory-access behavior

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
