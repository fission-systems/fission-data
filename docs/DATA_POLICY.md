# Data policy

## Provenance and licenses

Every dataset in `catalog/functions.toml`, `catalog/types.toml` and
`catalog/semantics.toml` references a record in `catalog/provenance.toml`,
which references an entry in `catalog/licenses.toml`. Upstream source archives
and build toolchains are pinned by size and SHA-256 or image digest in
`catalog/sources.toml`.

Provenance status values:

- `verified` — upstream, license and build basis are confirmed. Eligible for
  release.
- `identified` — the upstream repository is identified, but the license of the
  generated data has not been confirmed. Not eligible for release.
- `unknown` — upstream has not been identified. Not eligible for release.

Current status:

| Datasets | Count | Provenance | License | Release |
|---|---:|---|---|---|
| FunctionDB `zlib` 1.3.1 (`O0`, `O2`, `Os`) | 3 datasets | `zlib-1.3.1` (`verified`) | `Zlib` | allowed |
| TypeDB `zlib` 1.3.1 (`O0`, `O2`, `Os`) | 3 datasets | `zlib-1.3.1` (`verified`) | `Zlib` | allowed |
| SemanticDB `zlib` 1.3.1 | 1 dataset | `zlib-1.3.1` (`verified`) | `Zlib` | allowed (facts ship `unverified`) |

The release workflow runs `cargo xtask validate --release` and fails if any
shipped dataset lacks verified provenance or a resolved license, or if the full
text of a used license is missing from `NOTICE`. The `functiondb-*` bundle holds
only `signatures/*`, `SHA256SUMS.*` and `NOTICE`, so `NOTICE` carries the full
Apache-2.0 and Zlib texts and remains the license-bearing archive member.
Native FunctionDB and TypeDB datasets are built from the pinned zlib 1.3.1
source archive in the digest-pinned `gcc:13.3.0` container, with full build
flags and outputs recorded in `catalog/sources.toml`, `catalog/functions.toml`
and `catalog/types.toml`.
`NOASSERTION` remains defined for future unresolved datasets.

### Knowledge base datasets

`cargo xtask validate --release` also checks the FKB datasets under
`datasets/fkb/`:

- every library record binds a licence that is an SPDX expression, is verified
  in `catalog/licenses.toml`, has its text there and in `NOTICE` (an empty text
  is none), and is one the dataset holds evidence of; `dataset.json` names a
  library that is bound;
- a library of another project comes from a source that
  `catalog/provenance.toml` records as verified under the same licence; what
  this repository holds itself is under its own licence;
- every claim has the origin `source_verified`, and every evidence record is of
  a pinned source: a `[[source]]` of `catalog/sources.toml`, a file under
  `fixtures/`, a licence text, or a toolchain of `toolchains/toolchains.toml`;
- the licences of the toolchain pins are SPDX expressions;
- the `FKB libraries` section of `NOTICE` lists exactly the libraries that the
  datasets hold;
- nothing of FreshBench is in the data of the repository or in the files that a
  release is made of: neither the name of the project nor the corpus directory
  and the revisions and digests that Fission pins. Documentation may name the
  project, but not its data;
- none of those directories and files is a symbolic link or holds one.

Dangling references are rejected by every run of `cargo xtask validate`. The
identifiers of an SPDX expression are not checked against the SPDX license
list; only the form of the expression is.

## Maintenance status

Provenance records carry `maintenance = "active"` (keeps growing) or
`"frozen"` (preserved, no new data). Every current dataset is active. The
legacy FID corpus was removed from the main branch rather than kept frozen; its
`fid-1` release stays published. See [`STATUS.md`](STATUS.md) for the distinction between
implemented, merged, released and installed-by-default states.

## Reproducibility

A reproducible dataset records:

1. upstream source URL, version or commit;
2. exact tool/compiler versions and build command;
3. raw input files or a content-addressed fetch specification;
4. output digests (per table and per release archive).

All four are present for every dataset. See
[`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) for the pipeline.

## Size and release policy

- Fission's single-binary policy is unchanged. Only optional or large resources
  belong here; resources embedded in `fission_cli` are not moved without an
  explicit decision in Fission.
- Members of the `functiondb-*` bundle stay limited to `signatures/*`,
  `SHA256SUMS.*` and `NOTICE`, the list that the installer of Fission releases
  up to `v1.2.0` accepts. Full license texts therefore live in `NOTICE`.
- Catalog and schema files describe the data and may change independently of
  the runtime archive.
- The release job depends on the reproducibility workflow for the same commit,
  so a tag cannot publish without a byte-for-byte rebuild passing first.

## Contribution requirements

New data must include its provenance and license record, a reproducible build
description, output hashes, pinned inputs, and validation coverage. Unlicensed
data, data of unknown origin, and FreshBench evaluation samples are rejected.
