# fission-data

Resources for [Fission](https://github.com/fission-systems/Fission) that are
**not** compiled into `fission_cli`
([ADR 0022](https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md)).
Today that is the Function ID (FID) databases: 57 databases as 228 packed tables,
65 MB. They name library functions in **statically linked** binaries. They do not
match anything in dynamically linked ones.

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
signatures/fid/<stem>.{fn,lib,rel,dom}.fpk   packed FID tables (fission-signatures fpk format)
SHA256SUMS.fid                               per-file digests of the above
source/fid/                                  Ghidra's notes and common-symbol lists used to build FID DBs
```

Each `.fpk` also carries a SHA-256 of its payload in its header. Fission's test
suite verifies every installed pack against it (`FpkReader::verify_digests`).

## Releases

Pushing a tag `fid-<n>` runs `.github/workflows/release.yml`. It builds
`fission-fid-<n>.tar.gz` deterministically (sorted names, fixed mtime and
owner) together with its `.sha256`, and attaches both to the release. Fission
pins the version and digest in its `resources.lock`. Updating the data means a
new tag here, then a lock bump there.

## Provenance and licenses

See [NOTICE](NOTICE). The repository's own text and scripts are Apache-2.0
([LICENSE](LICENSE)). The data keeps its upstream licenses.
