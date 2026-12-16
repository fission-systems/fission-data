# fission-data

**Open, reproducible, and versioned knowledge resources for binary analysis and
reverse engineering.**

`fission-data` holds resources for [Fission](https://github.com/fission-systems/Fission)
that are **not** compiled into `fission_cli`
([ADR 0022](https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md)),
and native analysis knowledge. It currently contains:

- the Function ID (FID) database corpus: 57 databases as 228 packed tables,
  65 MB, naming library functions in **statically linked** binaries;
- the first native **FunctionDB** datasets built from zlib 1.3.1 with a pinned
  Linux x86_64 GCC 13.3.0 toolchain at `O0`, `O2` and `Os`, consumed by
  Fission's `identify` and `decomp` paths (100% identify recall on stripped
  O0/O2/Os binaries and automatic decompiler naming with zero wrong names;
  see [`docs/FISSION_INTEGRATION.md`](docs/FISSION_INTEGRATION.md));
- **TypeDB** datasets from the same pinned zlib DWARF at `O0`/`O2`/`Os`,
  covering named structs/unions, typedefs, enums and function prototypes with
  structural/layout hashes and FunctionDB cross-references
  ([`docs/TYPEDB.md`](docs/TYPEDB.md));
- **SemanticDB** for zlib 1.3.1: all 94 public API entries with FunctionDB and
  TypeDB references, 16 functions with per-fact behavior summaries (effects,
  memory, return values, lifecycle) that cite pinned source lines by SHA-256.
  Every fact stays `unverified` and blocked from analysis until an independent
  human review approves it ([`docs/SEMANTICDB.md`](docs/SEMANTICDB.md),
  [`docs/SEMANTIC_MODEL.md`](docs/SEMANTIC_MODEL.md)).

The legacy FID corpus is **frozen** as a compatibility resource: existing
data and `fid-1` stay available, but new data goes to native FunctionDB. See
[`docs/STATUS.md`](docs/STATUS.md) for implemented/merged/released/installed
status, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/FUNCTIONDB.md`](docs/FUNCTIONDB.md) and
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## Install

From a Fission checkout or release archive:

```sh
scripts/install-resources.sh          # macOS, Linux
```

```powershell
scripts/install-resources.ps1         # Windows
```

The script reads `resources.lock` in the Fission tree, downloads the archive it
names from this repository's releases, checks the SHA-256 pinned there, and
unpacks it into the per-user bundle:

| OS | Destination |
|---|---|
| macOS | `~/Library/Application Support/fission/resources/` |
| Linux | `${XDG_DATA_HOME:-~/.local/share}/fission/resources/` |
| Windows | `%LOCALAPPDATA%\fission\resources\` |

`fission_cli resources status` then lists `fid_dir` under that directory. An
explicit `--resource-root` still takes precedence.

## Layout

```text
signatures/fid/<stem>.{fn,lib,rel,dom}.fpk   packed FID tables (fission-signatures FPK format)
SHA256SUMS.fid                               per-file digests of the above
source/fid/                                  Ghidra's notes and common-symbol lists
databases/functions/<library>/<version>/<target>/<opt>/functions.{jsonl,fpk,stats.json}
                                             native FunctionDB records and FPK tables
databases/types/<library>/<version>/<target>/<opt>/types.{jsonl,fpk,stats.json}
                                             native TypeDB records and FPK tables
databases/semantics/<library>/<version>/semantics.{jsonl,fpk,stats.json}
                                             native SemanticDB records and FPK tables
source/semantics/                            SemanticDB annotations and human review records
catalog/manifest.toml                        generated FID dataset/table inventory with hashes
catalog/functions.toml                       generated FunctionDB dataset inventory with hashes
catalog/types.toml                           generated TypeDB dataset inventory with hashes
catalog/semantics.toml                       generated SemanticDB dataset inventory with hashes
catalog/provenance.toml                      upstream, status and provenance per dataset family
catalog/licenses.toml                        license records referenced by provenance
catalog/sources.toml                         pinned upstream inputs and build toolchains
catalog/frozen-fid.lock                      legacy FID freeze guard
licenses/                                    upstream license texts
schemas/                                     public JSON Schemas for catalog and FunctionDB records
tools/                                       catalog generator, validator, source fetcher, rebuilders
scripts/functiondb-build.sh                  builds FunctionDB in the pinned container
scripts/typedb-build.sh                      builds TypeDB in the pinned container
tests/                                       validator tests
docs/                                        architecture, FunctionDB, data model, policy, reproducibility, roadmap
benchmarks/                                  FunctionDB effectiveness evaluation and report
```

Each `.fpk` carries a SHA-256 of its payload in its header. Fission's test
suite verifies every installed pack against it (`FpkReader::verify_digests`).
`tools/fpk.py` performs the same structure and digest checks in CI.

## Validate

Requires Python 3.11+ (standard library only; no third-party packages).

```sh
python3 tools/validate.py              # FID + FunctionDB catalogs, FPK digests, input pins, schemas
python3 tools/validate.py --release    # also enforces policy and license texts in NOTICE
python3 tools/schema_check.py          # catalog TOML vs public JSON Schemas
python3 -m unittest discover -s tests -v
```

After changing packs or provenance records, regenerate the manifest:

```sh
python3 tools/generate_catalog.py
```

## Reproduce

All 228 FPK tables are rebuilt from pinned upstream inputs and compared
byte-for-byte:

```sh
python3 tools/fetch_sources.py --dest upstream/inputs
# build Fission pack_fid at the commit pinned in catalog/sources.toml
python3 tools/rebuild.py --inputs upstream/inputs \
  --packer upstream/Fission/target/debug/pack_fid --out upstream/output
```

Native FunctionDB datasets are rebuilt from the pinned zlib source archive in
the pinned `gcc:13.3.0` container:

```sh
python3 tools/fetch_sources.py --dest upstream/inputs
scripts/functiondb-build.sh
scripts/typedb-build.sh
python3 tools/build_semanticdb.py build
python3 tools/generate_catalog.py
```

See [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md),
[`docs/FUNCTIONDB.md`](docs/FUNCTIONDB.md) and
[`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) for the full steps and data model.
`.github/workflows/reproducibility.yml` runs both rebuilds automatically, and
`.github/workflows/evaluate.yml` runs the effectiveness evaluation.

## Releases

Pushing a tag `fid-<n>` runs `.github/workflows/release.yml`. The release job
depends on the reproducibility workflow for the same commit (full upstream
rebuild must match), validates the catalog and redistribution policy, builds
`fission-fid-<n>.tar.gz` deterministically (sorted names, fixed mtime and owner)
together with its `.sha256`, and attaches both to the release. The archive
carries the full Apache-2.0 and MIT license texts in `NOTICE` while keeping the
member allowlist accepted by Fission's installer. Fission pins the version and
digest in its `resources.lock`. Updating the data means a new tag here, then a
lock bump there.

Pushing a tag `functiondb-<n>` runs `.github/workflows/functiondb-release.yml`,
which depends on the same reproducibility gate and builds two deterministic
archives plus their `.sha256` files:

- `fission-functiondb-<n>.tar.gz`: runtime-only installer-compatible bundle
  with `signatures/functions/**/functions.fpk` and
  `signatures/types/**/types.fpk`, their `SHA256SUMS.functions` /
  `SHA256SUMS.types`, and `NOTICE`;
- `fission-functiondb-<n>-metadata.tar.gz`: JSONL sources, FPK, stats,
  catalogs, schemas, license texts and docs for other consumers.

No `functiondb-*` release has been cut yet; see
[`docs/STATUS.md`](docs/STATUS.md) and
[`docs/FISSION_INTEGRATION.md`](docs/FISSION_INTEGRATION.md).

## Provenance and licenses

See [NOTICE](NOTICE), [`catalog/provenance.toml`](catalog/provenance.toml) and
[`catalog/licenses.toml`](catalog/licenses.toml). The repository's own text and
scripts are Apache-2.0 ([LICENSE](LICENSE)). The data keeps its upstream
licenses: 10 MSVC databases are Apache-2.0 from Ghidra 12.0.4, and 47 community
databases are MIT from the pin-pointed Threatrack FIDB repository. Native
FunctionDB datasets are derived from zlib 1.3.1 under the Zlib license. All
datasets are `verified` and cleared by the release policy. Full license texts
are reproduced in `NOTICE` and included in release archives. The license
records capture upstream declarations and byte-exact rebuilds, not an
independent legal audit of the original library rights.
