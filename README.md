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
- **SemanticDB** for zlib 1.3.1: all 94 public API entries, 88 of them with
  FunctionDB and TypeDB references and per-fact behavior summaries (1,406 facts
  about effects, memory, return values, lifecycle and more) that cite pinned
  source lines by SHA-256. The other six are macros or a Windows-only name.
  Every fact is AI-assisted, `unverified` and blocked from analysis until an
  independent human review approves it
  ([`docs/SEMANTICDB.md`](docs/SEMANTICDB.md),
  [`docs/SEMANTIC_MODEL.md`](docs/SEMANTIC_MODEL.md)).
- **Fission Knowledge Base (FKB) v2** internal slices under `datasets/fkb/`:
  the same zlib 1.3.1 `O0`/`O2`/`Os` data migrated to envelope v2 across nine
  domains (functions, types, semantics, symbols, libraries, compilers,
  provenance, runtime, patterns) in FPK2 tables, assembled into one generation
  ([`docs/KNOWLEDGE_BASE_DESIGN.md`](docs/KNOWLEDGE_BASE_DESIGN.md),
  [`docs/PHASE1_ZLIB.md`](docs/PHASE1_ZLIB.md)). FKB v2 is not released yet;
  the public release unit will be `fkb-1.0.0`.
- **`fission-kb`**, the reference Rust reader and `KnowledgeResolver` for FKB
  v2 generations and for [FPK3](docs/FPK3_SPEC.md) images, the single-file
  runtime format, with the image writer
  ([`rust/fission-kb`](rust/fission-kb/README.md)); Fission's
  `fission-knowledge` crate depends on it by git revision. No image is
  published.

The Ghidra-derived Function ID (FID) corpus is no longer kept or shipped here,
and Fission has removed its FID engine from its main branch. The `fid-1` release
stays published for older Fission releases; see [Legacy FID](#legacy-fid). See
[`docs/STATUS.md`](docs/STATUS.md) for
implemented/merged/released/installed status, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/FUNCTIONDB.md`](docs/FUNCTIONDB.md) and
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## Use with Fission

Fission has no resource installer any more: its main branch removed
`scripts/install-resources.sh`, `install-resources.ps1` and `resources.lock`
together with the FID engine. No Fission release reads the native databases of
this repository yet. A build of Fission's main branch reads them as follows.

**FunctionDB and TypeDB.** Download `fission-functiondb-1.tar.gz` and its
`.sha256` file from the `functiondb-1` release, check the digest, unpack the
archive into an empty directory and name that directory as the resource root:

```sh
sha256sum --check fission-functiondb-1.tar.gz.sha256   # macOS: shasum -a 256 -c
mkdir fission-data-resources
tar -xzf fission-functiondb-1.tar.gz -C fission-data-resources
fission_cli --resource-root fission-data-resources resources status
```

**FKB.** Build an FPK3 image and name it with `FISSION_FKB_GENERATION`
([`rust/fission-kb`](rust/fission-kb/README.md)).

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
datasets/fkb/detection/                      FKB v2 records of the rules that identify a binary's compiler
catalog/detection-rules.json                 the detection rules, written by hand
fixtures/detection/                          fixture programs, cases and the facts captured from their builds
fixtures/compilerdb/                         compiler probe programs and what they measured
fixtures/                                    pinned Phase 0/1 fixture sources and captured raw evidence,
                                             and the programs of `cargo xtask names-eval`
                                             and `names-eval-rust`
rust/fission-kb/                             reference Rust reader, resolver and FPK3 image writer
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
scripts/rust-std-names-build.sh              builds what `cargo xtask names-eval-rust` measures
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
cargo xtask validate                   # catalogs, native datasets, FPK digests, schemas, toolchain pins, FKB datasets, detection rules
cargo xtask validate --release         # also enforces the release policy (licences, provenance, NOTICE)
cargo xtask validate --inputs upstream/inputs        # also checks SemanticDB citations
cargo test --locked --all-features     # reader, data tooling and their tests
```

`cargo xtask validate` also checks every FKB v2 dataset and generation under
`datasets/fkb/`: digests, FPK2 tables against the JSONL files, the record
envelope, references and recomputed trust. The directory must be exactly what
the builders (`cargo xtask build-zlib`, `build-generation` and
`compilerdb build`) write from the committed inputs, so a record edited by hand
is rejected even when all its digests are consistent (see
[`docs/PHASE1_ZLIB.md`](docs/PHASE1_ZLIB.md)). With `--release` it also applies
the release policy of the knowledge base datasets (see
[`docs/DATA_POLICY.md`](docs/DATA_POLICY.md)). `cargo xtask names-eval` (needs
Docker) measures what a names-only image of musl names in stripped static
programs, and `cargo xtask names-eval-rust` what an image of the Rust standard
library names in stripped Rust programs
([`docs/FKB_NAMES_ELF.md`](docs/FKB_NAMES_ELF.md)). `cargo xtask
names-eval-pe` measures what an image of the Microsoft runtime names in Windows
programs, from your own image, programs and linker maps
([`docs/FKB_NAMES_PE.md`](docs/FKB_NAMES_PE.md)). `cargo xtask collect`
downloads the packages that a manifest pins and builds names-only images from
their static libraries ([`docs/FKB_COLLECT.md`](docs/FKB_COLLECT.md)); the
downloads and images stay local. The Rust reader is checked against the same
committed tables:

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

Every dataset under `databases/` is rebuilt from the pinned zlib source archive
(FunctionDB and TypeDB in the pinned `gcc:13.3.0` container) and compared byte
for byte. The FKB v2 datasets under `datasets/fkb/` are re-packaged from those
records and captured fixture evidence ([`docs/PHASE1_ZLIB.md`](docs/PHASE1_ZLIB.md)).

```sh
cargo xtask fetch-sources --dest upstream/inputs
cargo xtask build-functiondb --inputs upstream/inputs
cargo xtask build-typedb --inputs upstream/inputs
cargo xtask semantics build
cargo xtask generate-catalog
cargo xtask capture-fixtures --inputs upstream/inputs --check   # zlib fixtures of the FKB slice
```

The CompilerDB records are rebuilt from committed measurements with
`cargo xtask compilerdb build`, and measured again in the pinned containers
with `cargo xtask compilerdb probe --check` (see
[`docs/COMPILERDB.md`](docs/COMPILERDB.md)).

The detection rules that `fission-kb` embeds are rebuilt from committed fixtures
with `cargo xtask build-detection`, and the fixtures are captured again in the
pinned containers with `cargo xtask capture-detection --check` (see
[`docs/DETECTION_RULES.md`](docs/DETECTION_RULES.md)). What the rules get wrong
or miss on the fixtures is listed in
[`docs/DETECTION_REPORT.md`](docs/DETECTION_REPORT.md).

See [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md),
[`docs/FUNCTIONDB.md`](docs/FUNCTIONDB.md) and
[`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) for the full steps and data model.
`.github/workflows/reproducibility.yml` runs these rebuilds automatically, and
`.github/workflows/evaluate.yml` runs the effectiveness evaluation.

## Releases

Pushing a tag `functiondb-<n>` runs `.github/workflows/release.yml`, which
depends on the reproducibility workflow for the same commit and builds two
deterministic archives plus their `.sha256` files:

- `fission-functiondb-<n>.tar.gz`: runtime-only bundle
  with `signatures/functions`, `signatures/types` and `signatures/semantics`
  FPK tables, their `SHA256SUMS.functions` / `SHA256SUMS.types` /
  `SHA256SUMS.semantics`, and `NOTICE`;
- `fission-functiondb-<n>-metadata.tar.gz`: JSONL sources, FPK, stats,
  catalogs, schemas, license texts and docs for other consumers.

`functiondb-1` (FunctionDB and TypeDB) is published. Fission neither downloads
nor installs it; see [Use with Fission](#use-with-fission),
[`docs/STATUS.md`](docs/STATUS.md) and
[`docs/FISSION_INTEGRATION.md`](docs/FISSION_INTEGRATION.md).

## Legacy FID

This repository used to ship 57 Ghidra-derived Function ID
databases (228 FPK tables, about 65 MB) for statically linked MSVC, GCC/glibc
and other libraries. They were removed from the main branch so that
reproducibility, licensing and distribution cover only the native databases.

- The `fid-1` release and its archive `fission-fid-1.tar.gz` stay published
  unchanged. Fission `v0.7.0` to `v1.2.0` pin it by SHA-256 in their
  `resources.lock` and install it with their install scripts.
- Fission's main branch removed the FID engine, so builds of it cannot use
  `fid-1` (Fission ADR 0040).
- Native FunctionDB covers zlib only so far; libraries that only FID covered
  are not identified by any published data.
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
