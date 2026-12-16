# fission-data

**Open, reproducible, and versioned knowledge resources for binary analysis and
reverse engineering.**

`fission-data` holds resources for [Fission](https://github.com/fission-systems/Fission)
that are **not** compiled into `fission_cli`
([ADR 0022](https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md)).
Today that is the Function ID (FID) database corpus: 57 databases as 228 packed
tables, 65 MB. They name library functions in **statically linked** binaries and
do not match dynamically linked ones.

The repository is evolving from a FID distribution repository into an
independent, versioned knowledge repository for binary analysis. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and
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
catalog/manifest.toml                        generated dataset/table inventory with hashes
catalog/provenance.toml                      upstream, status and provenance per dataset family
catalog/licenses.toml                        license records referenced by provenance
schemas/                                     public JSON Schemas for the catalog data models
tools/                                       dependency-free catalog generator and validator
tests/                                       validator tests
docs/                                        architecture, data policy, reproducibility, roadmap
```

Each `.fpk` carries a SHA-256 of its payload in its header. Fission's test
suite verifies every installed pack against it (`FpkReader::verify_digests`).
`tools/fpk.py` performs the same structure and digest checks in CI.

## Validate

Requires Python 3.11+ (standard library only; no third-party packages).

```sh
python3 tools/validate.py              # checksums, FPK digests, catalog consistency
python3 tools/validate.py --release    # also enforces the redistribution policy
python3 -m unittest discover -s tests -v
```

After changing packs or provenance records, regenerate the manifest:

```sh
python3 tools/generate_catalog.py
```

## Releases

Pushing a tag `fid-<n>` runs `.github/workflows/release.yml`. It validates the
catalog and redistribution policy, builds `fission-fid-<n>.tar.gz`
deterministically (sorted names, fixed mtime and owner) together with its
`.sha256`, and attaches both to the release. Fission pins the version and digest
in its `resources.lock`. Updating the data means a new tag here, then a lock bump
there.

The release workflow fails while any shipped dataset lacks verified provenance
and a resolved license. Currently 47 legacy community databases are in that
state. See [`docs/DATA_POLICY.md`](docs/DATA_POLICY.md).

## Provenance and licenses

See [NOTICE](NOTICE) and [`catalog/provenance.toml`](catalog/provenance.toml).
The repository's own text and scripts are Apache-2.0 ([LICENSE](LICENSE)). The
data keeps its upstream licenses. 10 MSVC databases are Apache-2.0 from Ghidra;
47 community databases are identified but not yet cleared for redistribution.
