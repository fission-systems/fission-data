# Project status

Implementation, merge, release and default-install status are tracked
separately so documentation does not overstate what is available.

| Area | Implemented | Merged to main | Released | Installed by default |
|---|---|---|---|---|
| Legacy FID corpus (`fid/*`) | removed from main | removed | `fid-1` (kept) | only by Fission `v0.7.0` to `v1.2.0`; Fission main has removed FID |
| Native FunctionDB (zlib 1.3.1 O0/O2/Os) | yes | yes (fission-data) | `functiondb-1` | no |
| Native databases release workflow (`release.yml`) | yes | yes | `functiondb-1` (FunctionDB, TypeDB) | no |
| Fission FunctionDB reader + `identify` | yes | Fission PR #2564 | no | n/a |
| FunctionDB decompiler naming | yes | Fission PR #2564 | no | n/a |
| Effectiveness benchmark | yes | yes | n/a | n/a |
| TypeDB layout accuracy benchmark | yes | yes | n/a | n/a |
| Effectiveness evaluation CI + artifact reports | yes (`evaluate.yml`) | yes | n/a | n/a |
| Independent FunctionDB/TypeDB evaluation jobs + failure artifacts | yes (`evaluate.yml`) | yes | n/a | n/a |
| Cross-database identity model | yes (`docs/DATA_MODEL.md`) | yes | n/a | n/a |
| TypeDB (zlib 1.3.1 O0/O2/Os) | yes | yes | `functiondb-1` | no |
| TypeDB runtime distribution (`signatures/types`) | yes | yes | `functiondb-1` | no |
| Fission TypeDB reader + prototype/struct hints | yes | Fission PR #2572 | no | n/a |
| Evaluation with FunctionDB + TypeDB consumer (`4c1395b84`) | yes | yes | n/a | n/a |
| SemanticDB model, builder, validator (zlib 1.3.1, 94 entries; 88 with facts, 1,406 facts, all AI-assisted and unreviewed) | yes | yes | no | no |
| SemanticDB independent review round r1 (5 functions) | request prepared | n/a | n/a | n/a |
| SemanticDB runtime distribution (`signatures/semantics`, FPK kind 22) | yes | yes | no | no |
| Fission SemanticDB reader + FPK kind registry | no (separate Fission PRs) | no | no | n/a |

### Fission Knowledge Base (FKB v2)

FKB v2 follows the phased plan in
[`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md). Phases are internal
milestones; nothing from FKB v2 is released before `fkb-1.0.0`.

| Area | Implemented | Merged to main | Released | Installed by default |
|---|---|---|---|---|
| Phase 0 core contracts: envelope v2, canonical JSON, identity, trust, FPK2 format and kind registry | yes (`schemas/common/`, `schemas/fpk-kinds.toml`, `docs/FPK2_SPEC.md`) | yes | no | no |
| Phase 0 remainder: distribution manifest and coverage ledger schemas | yes (`catalog/release.toml`, `catalog/coverage.toml`, `cargo xtask ledger`) | yes | no | no |
| Fission FPK kind namespace audit ([`FPK_KINDS.md`](FPK_KINDS.md): kinds 23–29 reserved for FKB; the registry still says `proposed`) | yes | yes | n/a | n/a |
| Phase 1 zlib slices: nine domains plus compatibility table for `O0`/`O2`/`Os` | yes (`datasets/fkb/`, `docs/PHASE1_ZLIB.md`) | yes | no | no |
| Compiler toolchain pins and held-out versions (`toolchains/`), checked by `cargo xtask validate` | yes (GCC, Clang, rustc, Go, mingw-w64; MSVC recorded as unpinnable) | no | no | no |
| CompilerDB ABI and default-flag probes of pinned toolchains (`datasets/fkb/compilerdb/`, [`COMPILERDB.md`](COMPILERDB.md)) | yes (GCC 11.5.0 to 16.2.0 on x86_64 and aarch64, Clang 20.1.8 on x86_64; C only) | no | no | no |
| FKB release policy (`cargo xtask validate --release`): licence and provenance of every library, pinned sources, the `NOTICE` list and the FreshBench guard | yes | yes | no | n/a |
| Binary detection rules (GCC, Clang, Go, Rust and glibc on x86_64 ELF; Go, Rust and MinGW on x86_64 PE) with fixtures from pinned toolchains, embedded in `fission-kb` (`datasets/fkb/detection/`, [`DETECTION_RULES.md`](DETECTION_RULES.md)); attested by tests, not reviewed | yes | yes | no | n/a |
| Fission use of the detection rules | no (separate Fission change) | no | no | no |
| Generation assembler and composite alias index | yes (`cargo xtask build-generation`, `generation.json`) | yes | no | no |
| Rust reference reader and `KnowledgeResolver` (function, type and prototype queries; semantic, toolchain, library-membership and runtime queries) | yes (`rust/fission-kb`) | yes | no (consumed as a git dependency) | n/a |
| FPK3 runtime image: writer, `Deep` validator and reader (revision 7) | yes (`rust/fission-kb`, `docs/FPK3_SPEC.md`) | yes | no image published | no |
| Names-only FPK3 images from COFF libraries that the user has (`fpk3 names`) | yes (`rust/fission-kb`) | yes | none published | no |
| Fission FKB consumer (`fission-knowledge`): resolver, provenance, legacy opt-in | yes | Fission PRs #2632, #2648, #2662 | no | no (opt-in via `FISSION_FKB_GENERATION`) |
| Fission FPK3 images with root pinning, shared libraries, Windows PE targets | yes | Fission PRs #2832, #2841, #2849 | no | no (opt-in via `FISSION_FKB_GENERATION`) |
| Fission use of semantic, toolchain, library-membership and runtime queries | no | no | no | n/a |
| Toolchain and library detection rules to replace Detect It Easy, which Fission removed | no (issue #45) | no | no | no |
| C++, Rust and Go Knowledge Packs (Phases 2–4) | no | no | no | no |
| C++, Rust and Go vertical-slice datasets from one owned fixture program each (`datasets/fkb/packs/`; symbols, functions, type layouts, compiler, library, runtime). Not in the release or the coverage ledger, no semantic facts or pattern rules, GCC only for C++ | yes | no | no | no |
| Release descriptor (`catalog/release.toml`) and derived coverage/readiness ledger (`catalog/coverage.toml`, `cargo xtask ledger`) | yes | no | no | no |
| Single `fkb-*` packaging and release pipeline (Phase 5): `.github/workflows/fkb-release.yml`, rehearsed without a tag, never published | yes | yes | no | no |

`cargo xtask validate` covers the v1 `databases/` tree, the toolchains that
every dataset names and `datasets/fkb/`: each dataset and generation against
its rules (digests, FPK2 equal to JSONL, envelope schema, references and
recomputed trust) and against what the builders write from the committed
inputs (including CompilerDB and the detection dataset/image), so hand-edited
records are rejected; `--release` adds the FKB release policy
([`DATA_POLICY.md`](DATA_POLICY.md)). The reproducibility workflow rebuilds only
v1 from source; the FKB v2 rebuild re-packages the committed v1 datasets and
raw fixtures (see `docs/PHASE1_ZLIB.md`). `datasets/fkb/` is also checked by
the Rust tests (`rust/fission-data/tests/kb/` and `rust/fission-kb/tests/`).

Fission queries FKB only for some targets: C programs on Linux x86-64 (ELF64),
and C or C++ programs on Windows x86-64 (PE), where the knowledge is names
identified by function bytes. A program whose language is not detected counts as
C. Rust and Go programs, other architectures and other formats get nothing from
FKB.

## Legacy FID

The Ghidra-derived FID corpus (57 databases, 228 FPK tables, about 65 MB) was
removed from the main branch together with its rebuild pipeline, catalogs and
CI, so reproducibility, licensing and distribution cover only the native
databases. Distribution and format support are separate decisions:

- the `fid-1` release stays published unchanged. A ruleset protects the
  `fid-*` tags; the release itself is not marked immutable;
- Fission `v0.7.0` to `v1.2.0` pin `fid-1` by SHA-256 in `resources.lock` and
  install it with their install scripts;
- Fission's main branch has removed the FID engine, the install scripts and
  `resources.lock` (Fission ADR 0040, accepted 2026-12-24). No Fission release
  contains that change yet;
- native FunctionDB covers only zlib so far, so MSVC, GCC/glibc and other
  libraries that only FID covered are not identified by published data. This
  loss of coverage was accepted when the corpus was removed.

## Native data maintenance

FunctionDB, TypeDB and SemanticDB are the active data lines
(`maintenance = "active"`). New libraries, compiler versions and
architectures are added there.

## Evaluation status

The effectiveness benchmark reports strict candidate precision/recall/F1,
ambiguous-extra candidates, out-of-scope matches, unidentified rate and
decompiler naming accuracy separately, including samples for any unique-name
miss. Current zlib measurements are on the same pinned GCC 13.3.0 build used
to produce the data; cross-compiler and cross-version generalization remains
an open evaluation item. The evaluation is pinned to Fission `4c1395b8`
(`catalog/sources.toml`), which has the FunctionDB and TypeDB consumers. That
commit is not on Fission's main branch and predates the removal of FID, so the
numbers do not describe current Fission.
