# fission-data

**Open, reproducible, and versioned knowledge resources for binary analysis and
reverse engineering.**

`fission-data` is the Fission knowledge base: native, reproducible databases
for [Fission](https://github.com/fission-systems/Fission) that are **not**
compiled into `fission_cli`
([ADR 0022](https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md)).
It currently contains:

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
- **Fission Knowledge Base (FKB) v2** internal slices under `datasets/fkb/`:
  the same zlib 1.3.1 `O0`/`O2`/`Os` data migrated to envelope v2 across nine
  domains (functions, types, semantics, symbols, libraries, compilers,
  provenance, runtime, patterns) in FPK2 tables, assembled into one generation
  ([`docs/KNOWLEDGE_BASE_DESIGN.md`](docs/KNOWLEDGE_BASE_DESIGN.md),
  [`docs/PHASE1_ZLIB.md`](docs/PHASE1_ZLIB.md)). FKB v2 is not released yet;
  the public release unit will be `fkb-1.0.0`.
- **`fission-kb`**, the reference Rust reader and `KnowledgeResolver` for FKB
  v2 generations ([`rust/fission-kb`](rust/fission-kb/README.md)); Fission's
  `fission-knowledge` crate depends on it by git revision.

The Ghidra-derived Function ID (FID) corpus is no longer kept or shipped here.
The `fid-1` release stays published for compatibility, and Fission keeps its
FID reader, so FID can still be installed optionally; see
[Legacy FID](#legacy-fid). See [`docs/STATUS.md`](docs/STATUS.md) for
implemented/merged/released/installed status, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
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

`fission_cli resources status` then lists the installed resource directories
under that directory. An explicit `--resource-root` still takes precedence.

## Layout

```text
databases/functions/<library>/<version>/<target>/<opt>/functions.{jsonl,fpk,stats.json}
                                             native FunctionDB records and FPK tables
databases/types/<library>/<version>/<target>/<opt>/types.{jsonl,fpk,stats.json}
                                             native TypeDB records and FPK tables
databases/semantics/<library>/<version>/semantics.{jsonl,fpk,stats.json}
                                             native SemanticDB records and FPK tables
datasets/fkb/<library>/<version>/<target>/<opt>/<domain>.{jsonl,fpk}, dataset.json
                                             FKB v2 envelope records and FPK2 tables per domain
datasets/fkb/<library>/<version>/<target>/generation*.{json,jsonl}
                                             FKB v2 generation manifest, entity and alias indexes
datasets/fkb/compilerdb/                     FKB v2 compiler records measured with pinned toolchains
fixtures/compilerdb/                         compiler probe programs and what they measured
fixtures/                                    pinned Phase 0/1 fixture sources and captured raw evidence,
                                             and the programs of `cargo xtask names-eval`
rust/fission-kb/                             reference Rust reader and resolver for FKB v2
source/semantics/                            SemanticDB annotations and human review records
catalog/functions.toml                       generated FunctionDB dataset inventory with hashes
catalog/types.toml                           generated TypeDB dataset inventory with hashes
catalog/semantics.toml                       generated SemanticDB dataset inventory with hashes
catalog/provenance.toml                      upstream, status and provenance per dataset family
catalog/licenses.toml                        license records referenced by provenance
catalog/sources.toml                         pinned upstream sources and build toolchains
toolchains/                                  pinned compiler toolchains and held-out versions
licenses/                                    upstream license texts
schemas/                                     public JSON Schemas for catalogs and records
rust/fission-data/                           data tooling: validation, FKB v2 rules and builders
xtask/                                       repository automation (`cargo xtask`)
scripts/musl-names-build.sh                  builds what `cargo xtask names-eval` measures
tests/golden/                                golden vectors that the Rust tests check
docs/                                        architecture, data model, per-database docs, policy, reproducibility, roadmap
benchmarks/                                  FunctionDB effectiveness and TypeDB accuracy evaluations
```

Each `.fpk` carries a SHA-256 of its payload in its header;
`cargo xtask validate` checks structure and digests in CI.

## Validate

Validation and the builders need the Rust toolchain pinned in
`rust-toolchain.toml`; the native dataset builds also need Docker. Some
measurements under `benchmarks/` are still Python scripts.

```sh
cargo xtask validate                   # catalogs, native datasets, FPK digests, schemas, toolchain pins, CompilerDB
cargo xtask validate --release         # also enforces policy and license texts in NOTICE
cargo xtask validate --inputs upstream/inputs        # also checks SemanticDB citations
cargo test --locked --all-features     # reader, data tooling and their tests
```

The Rust tests also cover the FKB v2 datasets under `datasets/fkb/`, which
`cargo xtask build-zlib` and `cargo xtask build-generation` rebuild (see
[`docs/PHASE1_ZLIB.md`](docs/PHASE1_ZLIB.md)). `cargo xtask names-eval` (needs
Docker) measures what a names-only image of musl names in stripped static
programs ([`docs/FKB_NAMES_ELF.md`](docs/FKB_NAMES_ELF.md)).
`cargo xtask collect` downloads the packages that a manifest pins and builds
names-only images from their static libraries
([`docs/FKB_COLLECT.md`](docs/FKB_COLLECT.md)); the downloads and images stay
local. The Rust reader is checked against the same committed tables:

```sh
cd rust/fission-kb
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

After changing datasets or provenance records, regenerate the catalogs:

```sh
cargo xtask generate-catalog
```

## Reproduce

Every dataset is rebuilt from the pinned zlib source archive (FunctionDB and
TypeDB in the pinned `gcc:13.3.0` container) and compared byte for byte:

```sh
cargo xtask fetch-sources --dest upstream/inputs
cargo xtask build-functiondb --inputs upstream/inputs
cargo xtask build-typedb --inputs upstream/inputs
cargo xtask semantics build
cargo xtask generate-catalog
```

The CompilerDB records are rebuilt from committed measurements with
`cargo xtask compilerdb build`, and measured again in the pinned containers
with `cargo xtask compilerdb probe --check` (see
[`docs/COMPILERDB.md`](docs/COMPILERDB.md)).

See [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md),
[`docs/FUNCTIONDB.md`](docs/FUNCTIONDB.md) and
[`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) for the full steps and data model.
`.github/workflows/reproducibility.yml` runs every rebuild automatically, and
`.github/workflows/evaluate.yml` runs the effectiveness evaluation.

## Releases

Pushing a tag `functiondb-<n>` runs `.github/workflows/release.yml`, which
depends on the reproducibility workflow for the same commit and builds two
deterministic archives plus their `.sha256` files:

- `fission-functiondb-<n>.tar.gz`: runtime-only installer-compatible bundle
  with `signatures/functions`, `signatures/types` and `signatures/semantics`
  FPK tables, their `SHA256SUMS.functions` / `SHA256SUMS.types` /
  `SHA256SUMS.semantics`, and `NOTICE`;
- `fission-functiondb-<n>-metadata.tar.gz`: JSONL sources, FPK, stats,
  catalogs, schemas, license texts and docs for other consumers.

`functiondb-1` (FunctionDB and TypeDB) is published; Fission does not install
it by default yet. See [`docs/STATUS.md`](docs/STATUS.md) and
[`docs/FISSION_INTEGRATION.md`](docs/FISSION_INTEGRATION.md).

## Legacy FID

This repository used to ship 57 Ghidra-derived Function ID
databases (228 FPK tables, about 65 MB) for statically linked MSVC, GCC/glibc
and other libraries. They were removed from the main branch so that
reproducibility, licensing and distribution cover only the native databases.

- The `fid-1` release and its archive `fission-fid-1.tar.gz` stay published
  unchanged; Fission's `resources.lock` pins it by SHA-256, so existing
  installs keep working.
- Fission keeps its FID reader for compatibility, so FID can still be
  installed optionally from `fid-1`.
- Native FunctionDB covers zlib only so far; libraries that only FID covered
  are not identified without the optional FID install.
- The data, catalogs and rebuild pipeline remain in this repository's git
  history up to the commit before their removal.

## Provenance and licenses

See [NOTICE](NOTICE), [`catalog/provenance.toml`](catalog/provenance.toml) and
[`catalog/licenses.toml`](catalog/licenses.toml). The repository's own text and
scripts are Apache-2.0 ([LICENSE](LICENSE)). The native FunctionDB, TypeDB
and SemanticDB datasets are derived from zlib 1.3.1 under the Zlib license. Their
provenance record (`zlib-1.3.1` in `catalog/provenance.toml`) has status
`verified` (upstream, license and build basis confirmed) and is cleared by the
release policy; this is separate from the per-fact review status of SemanticDB
facts, which stay `unverified` until reviewed. Full license texts
are reproduced in `NOTICE` and included in release archives. The license
records capture upstream declarations and byte-exact rebuilds, not an
independent legal audit of the original library rights.
