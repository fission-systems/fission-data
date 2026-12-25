# Reproducibility

## What is reproducible today

Every dataset starts from a pinned source archive, not a prebuilt database, and
is rebuilt byte for byte:

1. `catalog/sources.toml` pins the zlib 1.3.1 source archive (SHA-256 and byte
   length) and the digest-pinned `gcc:13.3.0` container image.
2. `tools/fetch_sources.py` downloads the archive and verifies it.
3. The FunctionDB, TypeDB and SemanticDB builders regenerate every JSONL, FPK
   and stats file, and `tools/generate_catalog.py` regenerates the catalogs.
4. `cargo xtask validate --release --inputs upstream/inputs` validates schemas,
   hashes, FPK structure and digests, catalog consistency, SemanticDB citation
   hashes and the redistribution policy.

`.github/workflows/reproducibility.yml` runs these steps on branch push, pull
request, manual dispatch and a weekly schedule, and fails if `git diff` shows
any change. It is also a reusable workflow: `release.yml` calls it as a
dependency of the release job, so an archive can only be published after the
same commit's rebuild succeeds. `validate --release` also requires the full
text of every used license in `NOTICE`, the only license-bearing archive member
accepted by Fission's installer.

Local reproduction (requires Python 3.11+, the pinned Rust toolchain, Docker and
network):

```sh
python3 tools/fetch_sources.py --dest upstream/inputs
scripts/functiondb-build.sh
scripts/typedb-build.sh
python3 tools/build_semanticdb.py build
python3 tools/generate_catalog.py
git diff --exit-code
cargo xtask validate --release --inputs upstream/inputs
```

## Native FunctionDB rebuild

FunctionDB starts from a pinned source archive, not a prebuilt database:
`catalog/sources.toml` pins the zlib 1.3.1 tarball (SHA-256, bytes) and the
`gcc:13.3.0` container image digest. `scripts/functiondb-build.sh` runs
`tools/build_functiondb.py` inside that container, compiles the library at
`O0`/`O2`/`Os`, extracts ELF symbols/code/relocations and DWARF source lines,
and writes deterministic JSONL and FPK1 (kind `20`, zlib+row) outputs.
`tools/generate_catalog.py` then regenerates `catalog/functions.toml`, and
`cargo xtask validate` checks schema, hashes, record ordering and FPK/JSONL
equivalence. `tools/build_typedb.py` extracts DWARF types/prototypes from the
same pinned build into `databases/types` and `catalog/types.toml`; the
reproducibility workflow rebuilds both databases and fails if `git diff` shows
any change.

## Rust FunctionDB builder

`cargo xtask compile-native --inputs upstream/inputs --out <dir>` is the Rust
compile stage of the FunctionDB builds. It verifies the pinned archive and
rejects unsafe members, then runs the pinned image only to unpack, configure
and build the library; the image needs no Python or Rust, and the containers
have no network. Each build gets a directory named after its id with the built
tree and `compile.json`, which records the toolchain, the flags and the size
and SHA-256 of every object. The command prints those digests, and the
reproducibility workflow compares two clean compiles.

`cargo xtask build-functiondb --inputs upstream/inputs [--out-root <dir>]`
replaces `tools/build_functiondb.py`: it runs the compile stage in a temporary
directory, parses the ELF objects itself and runs `addr2line` from the pinned
image on them. Its output is byte-identical to the committed
`databases/functions`; the reproducibility workflow builds with both and
compares. The Python builder stays until a later change removes it.

## CompilerDB

The CompilerDB dataset has two steps. `cargo xtask compilerdb probe` measures a
pinned toolchain in its container and writes an observation; `cargo xtask
compilerdb build` turns the committed observations into records and FPK2
tables. The second step is byte-identical without Docker and is checked by
`cargo xtask validate`. The first is checked only by running `cargo xtask
compilerdb probe --check`, which no workflow does (see
[`COMPILERDB.md`](COMPILERDB.md)).

## Detection rules

The detection dataset also has two steps. `cargo xtask capture-detection` builds
the small programs under `fixtures/detection/sources/` in the pinned
toolchains, with no network, and keeps of each binary only the strings that a
rule condition can match. `cargo xtask build-detection` turns
`catalog/detection-rules.json` and those fixtures into the records, the FKB image,
its root digest and `docs/DETECTION_REPORT.md`, and the second step is
byte-identical without Docker: it is
checked by `cargo xtask validate` and by the tests. The first is checked only by
running `cargo xtask capture-detection --check`, which no workflow does. A
fixture records the SHA-256 of the binary it was taken from, so that command also
tells whether the binaries are still the same. The GNU linker and `strip` write
the time of the build into a PE header, so the cases that run them set
`SOURCE_DATE_EPOCH` (see [`DETECTION_RULES.md`](DETECTION_RULES.md)).

## Boundary of the guarantee

Rebuilds are byte-identical for the pinned compiler, flags and container. They
say nothing about other compilers, versions or platforms; that generalization
is an evaluation question (see `benchmarks/`). SemanticDB reproducibility
covers the build from annotations, not the accuracy of the facts, which comes
from independent review (`docs/SEMANTICDB.md`).

The Ghidra-derived FID corpus, which was rebuilt from pinned `.fidb`/`.fidbf`
artifacts with Fission's `pack_fid`, was removed from the main branch together
with that pipeline; the `fid-1` release and git history keep it.
