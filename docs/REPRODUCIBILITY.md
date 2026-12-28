# Reproducibility

## What is reproducible today

Every dataset starts from a pinned source archive, not a prebuilt database, and
is rebuilt byte for byte:

1. `catalog/sources.toml` pins the zlib 1.3.1 source archive (SHA-256 and byte
   length) and the digest-pinned `gcc:13.3.0` container image.
2. `cargo xtask fetch-sources` downloads the archive and verifies it.
3. The FunctionDB, TypeDB and SemanticDB builders regenerate every JSONL, FPK
   and stats file, and `cargo xtask generate-catalog` regenerates the catalogs.
4. `cargo xtask validate --release --inputs upstream/inputs` validates schemas,
   hashes, FPK structure and digests, catalog consistency, SemanticDB citation
   hashes and the redistribution policy.

`.github/workflows/reproducibility.yml` runs these steps on branch push, pull
request, manual dispatch and a weekly schedule, and fails if `git diff` shows
any change. It removes the FunctionDB and TypeDB files before it rebuilds them,
so a file that a builder no longer writes is such a change. It is also a
reusable workflow: `release.yml` calls it as a
dependency of the release job, so an archive can only be published after the
same commit's rebuild succeeds. `validate --release` also requires the full
text of every used license in `NOTICE`, the only license-bearing member of the
runtime bundle.

Local reproduction (requires the pinned Rust toolchain, Docker and network):

```sh
cargo xtask fetch-sources --dest upstream/inputs
cargo xtask build-functiondb --inputs upstream/inputs
cargo xtask build-typedb --inputs upstream/inputs
cargo xtask semantics build
cargo xtask generate-catalog
git diff --exit-code
cargo xtask capture-fixtures --inputs upstream/inputs --check
cargo xtask capture-packs --check
cargo xtask validate --release --inputs upstream/inputs
```

## Native FunctionDB rebuild

FunctionDB starts from a pinned source archive, not a prebuilt database:
`catalog/sources.toml` pins the zlib 1.3.1 tarball (SHA-256, bytes) and the
`gcc:13.3.0` container image digest. `cargo xtask compile-native --inputs
upstream/inputs --out <dir>` is the compile stage on its own. It verifies the
pinned archive and rejects unsafe members, then runs the pinned image only to
unpack, configure and build the library at `O0`/`O2`/`Os`; the image needs no
Rust, and the containers have no network. Each build gets a directory named
after its id with the built tree and `compile.json`, which records the
toolchain, the flags and the size and SHA-256 of every object. The command
prints those digests, and the reproducibility workflow compares two clean
compiles.

`cargo xtask build-functiondb --inputs upstream/inputs [--out-root <dir>]` runs
that compile stage in a temporary directory, parses the ELF objects itself,
runs `addr2line` from the pinned image on them and writes deterministic JSONL
and FPK1 (kind `20`, zlib+row) outputs. `cargo xtask generate-catalog` then
regenerates `catalog/functions.toml`, and `cargo xtask validate` checks schema,
hashes, record ordering and FPK/JSONL equivalence.

## Native TypeDB rebuild

`cargo xtask build-typedb --inputs upstream/inputs [--out-root <dir>]` uses the
same compile stage, runs `readelf` from the pinned image on every object and
reads the dumps itself. It takes the FunctionDB ids from
`<dir>/databases/functions`, so FunctionDB is built first. The reproducibility
workflow rebuilds both databases and fails if `git diff` shows any change.

## Zlib fixture captures

`cargo xtask capture-fixtures --inputs upstream/inputs` builds the zlib library
of each optimization level as FunctionDB does, runs the runtime fixture linked
with it twice in the pinned container, builds the programs that the pattern
rules are checked against with that toolchain and with gcc 14.4.0, and looks up
the code of every function in a build of the knowledge base. It writes the
captures and the check results under `fixtures/phase1/`, which the FKB builders
read. With `--check` it writes nothing and fails if a file differs; the
reproducibility workflow runs that. A runtime capture holds the measured exit
status, standard output, standard error, executable digest and environment of
the run. What each check requires is in
[`PHASE1_ZLIB.md`](PHASE1_ZLIB.md#executed-checks).

## Language pack captures

The C++, Rust and Go vertical-slice packs have two steps. `cargo xtask
capture-packs` builds each program under `fixtures/packs/` in its pinned
toolchain with no network (`gcc-13.3.0`; the `rustc-1.100.1` and `go-1.25.14`
archives in the image of `gcc-14.4.0`), runs it twice and writes
`fixtures/packs/<language>/capture.json`: the symbols as `nm` and the ELF reader
of this repository give them, the functions that the debug information names at
those addresses, and the layouts of the types the program printed, as the debug
information (C++, Rust) or the Go runtime type metadata states them. With
`--check` it writes nothing and fails if a capture differs; the reproducibility
workflow runs that. `cargo xtask build-packs` turns the captures into records and
FPK2 tables under `datasets/fkb/packs/`. The second step is byte-identical
without Docker and is checked by `cargo xtask validate`.

A record is attested only where two things obtained separately agree on it: the
two symbol readers; the symbol table and the debug information; the demangler
and the debug information, for type arguments; the type metadata and the running
program, for layouts; and the two runs. The packs hold no semantic facts and no
pattern rules. They are committed and validated but are not part of the release
generation, so the coverage ledger does not count them.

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
