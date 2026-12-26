# ADR 0006: Where large datasets live

**Status:** Proposed
**Date:** 2026-12-25
**Deciders:** fission-data maintainers

## Context

Every dataset is committed to git today. The reproducibility workflow rebuilds
the v1 databases and fails if `git diff` shows a change, and the Rust tests
rebuild the FKB v2 datasets from committed inputs. That works for one small
library. FKB is meant to cover what the Function ID databases of Fission did:
1.83 million function records, about 746,000 of them for x86-64
([ADR 0002](0002-fpk3-distribution.md)).

### Sizes today

Measured on the committed files at `ce6e19b`. The corpus is zlib 1.3.1 at `O0`,
`O2` and `Os`, 419 function implementations in all.

| Tree | Bytes |
|---|---:|
| `databases/` (v1) | 2.6 MB |
| `datasets/fkb/` (FKB v2) | 33.6 MB |
| Both, 87 files | 36.1 MB |
| Both, as packed git objects of the current files | 7.4 MB |
| `datasets/fkb/` as one `zstd -19` archive | 5.5 MB |

`datasets/fkb/` by domain, JSONL and FPK2 together:

| Part | Records | Bytes per record | Share |
|---|---:|---:|---:|
| Generation manifest, entity and alias indexes | | | 32% |
| SemanticDB | 282 | 25,250 | 21% |
| FunctionDB | 1,257 | 3,895 | 15% |
| TypeDB | 1,130 | 3,966 | 13% |
| ProvenanceDB | 4,036 | 1,097 | 13% |
| SymbolDB | 419 | 3,543 | 4% |
| Compatibility, compilers, runtime, patterns, libraries | 1,008 | 332 to 5,381 | 1% |

One function implementation costs about 80 KB of committed FKB files, which
includes its share of types, symbols, semantics and provenance. The v1 databases
are smaller per record: about 1.0 KB per function, 1.3 KB per type and 15 KB per
semantic record, with JSONL, FPK1 and statistics together.

The largest file, `generation-entities.jsonl`, is 10.5 MB, or 25 KB per
function.

### Growth

Linear extrapolation from the figures above. The image columns are from
FKB-PERF-08 ([sizes](../FKB_PERF_08_SIZE.md)) and ADR 0002.

| Implementations | Committed FKB files | Compressed FKB archive | FPK3 image | Image download |
|---:|---:|---:|---:|---:|
| 419 (today) | 34 MB | 5.5 MB | 2.05 MB | 1.02 MB |
| 10,000 | 0.8 GB | 0.13 GB | 41 MB | 21 to 24 MB |
| 100,000 | 8 GB | 1.3 GB | 405 MB | 213 MB |
| 746,000 | 60 GB | 9.8 GB | 3.0 GB | 1.6 to 1.8 GB |
| 1,830,000 | 147 GB | 24 GB | 7.4 GB | 3.9 to 4.5 GB |

These are rough. The base is one library in three builds, the semantic facts of
zlib were written per function and may not scale with the function count, and
the images of 10,000 functions and more were made from copies of zlib.

### Constraints

- GitHub [rejects a file over 100 MiB and warns over 50
  MiB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github).
  `generation-entities.jsonl` reaches 100 MiB at about 4,000 functions.
- GitHub asks for [repositories under 1 GB, and strongly recommends under 5
  GB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github).
  Committed FKB files pass 1 GB at about 12,000 functions. History keeps every
  version, and a change to the envelope or to an identity rule rewrites most
  files.
- A file in a release [must be under
  2 GiB](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
  At the ratio above, one metadata archive reaches that at about 160,000
  functions, far earlier than the image (0.9 to 1.0 million, ADR 0002).
- CI artifacts [expire](https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization),
  after 90 days at most in a public repository.
- A release needs a tag, and a maintainer decides to publish it. A release asset
  is not a place for work in progress.
- Committing or publishing data redistributes it. Every source needs a confirmed
  redistribution basis first ([design](../KNOWLEDGE_BASE_DESIGN.md) section 7,
  [`DATA_POLICY.md`](../DATA_POLICY.md)). zlib has one. libstdc++ (GPL with the
  runtime exception) and glibc (LGPL) need their own record before their data is
  committed or published. Data derived from Microsoft libraries is not
  published; users build it from their own copies.
- Static outputs must be reproducible byte for byte from pinned inputs (design
  section 13, gate 5). Raw runtime observations cannot be regenerated, so they
  have to be preserved.

## Decision

1. **Git holds what people write or review, and what pins the rest:** source and
   toolchain pins, catalogs, fixtures, annotations, review records, schemas, and
   for every dataset a manifest with its inputs, record counts, file sizes,
   SHA-256 digests and coverage statistics.
2. **The zlib corpus stays committed in full.** It is the golden corpus of the
   tests and the data that reviews read.
3. **Committed data has a size cap. Maintainer choice.** Default: no data file
   over 20 MiB, and `databases/` and `datasets/` together at most 200 MB. Today
   the largest file is 10.5 MB and the total 36 MB. `cargo xtask validate`
   enforces the cap. Alternative: 50 MiB per file, where GitHub starts to warn,
   and no total.
4. **A dataset over the cap is not committed.** CI builds it from the pins, and
   its committed manifest says what the build must produce.
5. **Reproducibility of an uncommitted dataset** means that two clean builds
   give the same digests and that they equal the committed manifest. Committed
   datasets keep the present check.
6. **Large datasets are published as release assets. Maintainer choice.**
   Default: the metadata archives of the `fkb-X.Y.Z` release, split before they
   reach 2 GiB. Alternative: an external dataset host, such as object storage or
   Hugging Face, for data between releases.
7. **CI artifacts only move files** between jobs and to reviewers. Nothing
   depends on one after it expires.
8. **Raw evidence that a release depends on** is preserved in git while it fits
   the cap and in the metadata archive of that release. It is never kept in CI
   artifacts alone.

## Options considered

| Option | For | Against |
|---|---|---|
| Commit everything, as today | One clone holds all data, and `git diff` is the reproducibility check | Ends at a few thousand functions |
| **Commit manifests, publish large data as release assets** | Git stays small and reviewable; no new service | A large dataset cannot be reviewed as a diff; between releases it exists only as a rebuild |
| Git LFS | The same workflow as today | Storage and bandwidth are billed beyond the included quota, and removing history is hard |
| A separate data repository | Keeps code clones small | The same file and repository limits |
| External dataset host for everything | No release approval, larger files | A second service with its own credentials, availability and pins |

## Consequences

- Review of a large dataset moves from its diff to its statistics, digests and
  inputs.
- Rebuilding depends on the upstream archives staying available, because pins
  alone do not restore them.
- The metadata of one target needs more than one archive from about 160,000
  functions on.
- On acceptance, `DATA_POLICY.md`, `REPRODUCIBILITY.md`, the reproducibility
  workflow and `cargo xtask validate` change. Until then nothing does.
- What is already in git history stays. No history is rewritten.

## Not decided

- Whether to mirror upstream source archives, and where.
- Which external host, if one is used.
- How to split a large metadata archive: by library or by domain.
