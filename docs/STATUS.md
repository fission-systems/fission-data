# Project status

Implementation, merge, release and default-install status are tracked
separately so documentation does not overstate what is available.

| Area | Implemented | Merged to main | Released | Installed by default |
|---|---|---|---|---|
| Legacy FID corpus (`fid/*`) | yes | yes | `fid-1` | yes via `resources.lock` |
| FID catalog, provenance, validation | yes | yes | yes | n/a |
| Native FunctionDB (zlib 1.3.1 O0/O2/Os) | yes | yes (fission-data) | no | no |
| FunctionDB release workflow | yes | yes | no (`functiondb-1` not cut) | no |
| Fission FunctionDB reader + `identify` | yes | Fission PR #2564 | no | n/a |
| FunctionDB decompiler naming | yes | Fission PR #2564 | no | n/a |
| Effectiveness benchmark | yes | yes | n/a | n/a |
| TypeDB layout accuracy benchmark | yes | yes | n/a | n/a |
| Effectiveness evaluation CI + artifact reports | yes (`evaluate.yml`) | yes | n/a | n/a |
| Independent FunctionDB/TypeDB evaluation jobs + failure artifacts | yes (`evaluate.yml`) | yes | n/a | n/a |
| FID freeze CI lock | yes (`catalog/frozen-fid.lock`) | yes | n/a | n/a |
| Cross-database identity model | yes (`docs/DATA_MODEL.md`) | yes | n/a | n/a |
| TypeDB (zlib 1.3.1 O0/O2/Os) | yes | yes | no | no |
| TypeDB runtime distribution (`signatures/types`) | yes | yes | no | no |
| Fission TypeDB reader + prototype/struct hints | yes | pending PR (#2572) | no | n/a |
| Evaluation with FunctionDB + TypeDB consumer (`4c1395b84`) | yes | yes | n/a | n/a |
| SemanticDB model, builder, validator (zlib 1.3.1, 94 entries, 146 facts) | yes | no | no | no |
| SemanticDB independent review round r1 (5 functions) | request prepared | no | n/a | n/a |
| SemanticDB runtime distribution (`signatures/semantics`, FPK kind 22) | yes | no | no | no |
| Fission SemanticDB reader + FPK kind registry | no (separate Fission PRs) | no | no | n/a |

## Legacy FID freeze

The Ghidra-derived FID corpus (57 databases, 228 FPK tables, 65 MB) is
**frozen as a legacy resource**:

- existing data and the `fid-1` release remain available for compatibility;
- no new datasets are added to the legacy FID corpus;
- the FID reader and `identify` compatibility stay in Fission;
- provenance records for the legacy corpus carry `maintenance = "frozen"` in
  `catalog/provenance.toml`.

Removal from the main branch is deferred until native FunctionDB coverage,
accuracy and performance have been compared against the legacy corpus for the
target toolchains/platforms.

## Native FunctionDB maintenance

FunctionDB is the active native data line (`maintenance = "active"`). New
libraries, compiler versions and architectures should be added there rather
than to the legacy FID corpus. A legacy dataset may be removed only after its
replacement's coverage and accuracy are measured and recorded.

## Evaluation status

The effectiveness benchmark reports strict candidate precision/recall/F1,
ambiguous-extra candidates, out-of-scope matches, unidentified rate and
decompiler naming accuracy separately, including samples for any unique-name
miss. Current zlib measurements are on the same pinned GCC 13.3.0 build used
to produce the data; cross-compiler and cross-version generalization remains
an open evaluation item. The pinned evaluation Fission commit now includes the
TypeDB prototype/struct-hint consumer as well as FunctionDB and the StrongFid
record-name fix for O2 `gzclose`.
