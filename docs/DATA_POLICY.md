# Data policy

## Provenance and licenses

Every dataset in `catalog/manifest.toml` references a record in
`catalog/provenance.toml`, which references an entry in
`catalog/licenses.toml`.

Provenance status values:

- `verified` — upstream, license and build basis are confirmed. Eligible for
  release.
- `identified` — the upstream repository is identified, but the license of the
  generated data has not been confirmed. Not eligible for release.
- `unknown` — upstream has not been identified. Not eligible for release.

Current status:

| Datasets | Count | Provenance | License | Release |
|---|---:|---|---|---|
| `vs2012_*`, `vs2015_*`, `vs2017_*`, `vs2019_*`, `vsOlder_*` | 10 | `ghidra-msvc` (`verified`) | `Apache-2.0` | allowed |
| `gcc-*`, `libc-*`, `el6.*`, `el7.*`, `qt5-el7-*`, `sigmoid-openssl-*`, `libsodium-*`, `SDL-el-*`, `teskalabs-*` | 47 | `threatrack-fidb-repo` (`identified`) | `NOASSERTION` | blocked until resolved |

The 47 legacy community databases match the Threatrack `ghidra-fidb-repo`
by name, and that repository and its generator are MIT-licensed. Their records
were generated from third-party packages (glibc, GCC, OpenSSL, Qt and others)
whose licenses vary, so redistribution of the generated data has not been
independently cleared. Freeze or replace them until provenance is resolved; do
not add new datasets with `NOASSERTION` or non-verified provenance.

The release workflow runs `python3 tools/validate.py --release` and fails while
any shipped dataset is not cleared. This is intentional: a release must either
carry verified data or exclude the uncleared datasets explicitly.

## Reproducibility

A reproducible dataset records:

1. upstream source URL, version or commit;
2. exact tool/compiler versions and build command;
3. raw input files or a content-addressed fetch specification;
4. output digests (per table and per release archive).

`SHA256SUMS.fid`, `catalog/manifest.toml` and FPK header digests tie the
current outputs together, but they do not yet reproduce the data from upstream
inputs. See [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) for the current gaps.

## Size and release policy

- Fission's single-binary policy is unchanged. Only optional or large resources
  belong here; resources embedded in `fission_cli` are not moved without an
  explicit decision in Fission.
- Release archive members stay limited to `signatures/*`, `SHA256SUMS.*` and
  `NOTICE` until Fission's installer is taught to accept more.
- Catalog and schema files describe the data and may change independently of
  the runtime archive.

## Contribution requirements

New data must include its provenance and license record, a reproducible build
description, output hashes, and validation coverage. Unlicensed data, data of
unknown origin, and FreshBench evaluation samples are rejected.
