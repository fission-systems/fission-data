# Project status

Implementation, merge, release and default-install status are tracked
separately so documentation does not overstate what is available.

| Area | Implemented | Merged to main | Released | Installed by default |
|---|---|---|---|---|
| Legacy FID corpus (`fid/*`) | removed from main | removed | `fid-1` (kept) | yes via Fission `resources.lock` (to become optional) |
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
| Fission TypeDB reader + prototype/struct hints | yes | pending PR (#2572) | no | n/a |
| Evaluation with FunctionDB + TypeDB consumer (`4c1395b84`) | yes | yes | n/a | n/a |
| SemanticDB model, builder, validator (zlib 1.3.1, 94 entries, 146 facts) | yes | yes | no | no |
| SemanticDB independent review round r1 (5 functions) | request prepared | n/a | n/a | n/a |
| SemanticDB runtime distribution (`signatures/semantics`, FPK kind 22) | yes | yes | no | no |
| Fission SemanticDB reader + FPK kind registry | no (separate Fission PRs) | no | no | n/a |

## Legacy FID

The Ghidra-derived FID corpus (57 databases, 228 FPK tables, about 65 MB) was
removed from the main branch together with its rebuild pipeline, catalogs and
CI, so reproducibility, licensing and distribution cover only the native
databases. Distribution and format support are separate decisions:

- the `fid-1` release stays published unchanged, and Fission's
  `resources.lock` pins it by SHA-256, so existing installs keep working;
- Fission keeps its FID reader for compatibility;
- Fission's default install is to stop installing FID and offer it as an
  optional resource (Fission follow-up);
- native FunctionDB covers only zlib so far, so MSVC, GCC/glibc and other
  libraries that only FID covered are not identified without the optional FID
  install. This loss of coverage was accepted when the corpus was removed.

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
an open evaluation item. The pinned evaluation Fission commit now includes the
TypeDB prototype/struct-hint consumer as well as FunctionDB and the StrongFid
record-name fix for O2 `gzclose`.
