# Data policy

## Provenance and licenses

Every dataset in `catalog/manifest.toml` references a record in
`catalog/provenance.toml`, which references an entry in
`catalog/licenses.toml`. Upstream input files and the packer toolchain are
pinned by size and SHA-256 in `catalog/sources.toml`.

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
| `gcc-*`, `libc-*`, `el6.*`, `el7.*`, `qt5-el7-*`, `sigmoid-openssl-*`, `libsodium-*`, `SDL-el-*`, `teskalabs-*` | 47 | `threatrack-fidb-repo` (`verified`) | `MIT` | allowed |
| FunctionDB `zlib` 1.3.1 (`O0`, `O2`, `Os`) | 3 datasets | `zlib-1.3.1` (`verified`) | `Zlib` | allowed |
| TypeDB `zlib` 1.3.1 (`O0`, `O2`, `Os`) | 3 datasets | `zlib-1.3.1` (`verified`) | `Zlib` | allowed |

The 10 MSVC databases are the `.fidbf` files shipped in the Ghidra 12.0.4
release archive (Apache-2.0). The 47 community databases match the Threatrack
`ghidra-fidb-repo` at commit `aaa36e3331d4b34a99741dcc8daec80d8e3acdeb`, whose
`LICENSE` declares MIT (text kept at `licenses/threatrack-fidb-repo.LICENSE`).
They were generated from third-party packages (glibc, GCC, OpenSSL, Qt and
others); upstream distributes the generated database files under MIT. This
status records the upstream declaration and byte-exact rebuild, not an
independent legal audit of the original library rights. Every raw input is
pinned in `catalog/sources.toml` and rebuilding from those inputs reproduces
the committed FPK tables byte for byte.

The release workflow runs `python3 tools/validate.py --release` and fails if any
shipped dataset lacks verified provenance or a resolved license, or if the full
text of a used license is missing from `NOTICE`. Fission's resource installer
accepts only `signatures/*`, `SHA256SUMS.*` and `NOTICE`, so `NOTICE` carries
the full Apache-2.0 and MIT texts and remains the license-bearing archive
member. Native FunctionDB and TypeDB datasets are built from the pinned zlib
1.3.1 source archive in the digest-pinned `gcc:13.3.0` container, with full
build flags and outputs recorded in `catalog/sources.toml`,
`catalog/functions.toml` and `catalog/types.toml`.
`NOASSERTION` remains defined for future unresolved datasets.

## Maintenance status

Provenance records carry `maintenance = "frozen"` for the legacy FID corpus
and `maintenance = "active"` for native FunctionDB. Frozen data remains
available and reproducible, but receives no new datasets; new work goes to
FunctionDB. See [`STATUS.md`](STATUS.md) for the distinction between
implemented, merged, released and installed-by-default states.

## Reproducibility

A reproducible dataset records:

1. upstream source URL, version or commit;
2. exact tool/compiler versions and build command;
3. raw input files or a content-addressed fetch specification;
4. output digests (per table and per release archive).

All four are now present for the FID corpus. See
[`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) for the pipeline and its boundary:
it rebuilds FPK tables from pinned upstream `.fidb`/`.fidbf` artifacts, not the
upstream Ghidra databases from their original static-library packages.

## Size and release policy

- Fission's single-binary policy is unchanged. Only optional or large resources
  belong here; resources embedded in `fission_cli` are not moved without an
  explicit decision in Fission.
- Release archive members stay limited to `signatures/*`, `SHA256SUMS.*` and
  `NOTICE` until Fission's installer is taught to accept more. Full license
  texts therefore live in `NOTICE`.
- Catalog and schema files describe the data and may change independently of
  the runtime archive.
- The release job depends on the reproducibility workflow for the same commit,
  so a tag cannot publish without a byte-for-byte rebuild passing first.

## Contribution requirements

New data must include its provenance and license record, a reproducible build
description, output hashes, pinned inputs, and validation coverage. Unlicensed
data, data of unknown origin, and FreshBench evaluation samples are rejected.
