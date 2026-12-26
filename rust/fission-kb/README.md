# fission-kb (Rust reference reader)

Reference Rust consumer for the Fission Knowledge Base (FKB) v2 artifacts
produced by `fission-data`:

- FPK2 binary container reader, structural/deep validation, named indexes,
  lazy row-block loading and bounded LRU cache (`src/fpk2.rs`);
- FKB canonical JSON profile `fission-fkb-json/1`, parsing and SHA-256 hashing
  (`src/canonical.rs`);
- Generation manifest, entity/alias index reader, composite
  `(dataset_id, legacy_id)` alias resolution, `ShardReader` (manifest/FPK2
  digest + JSONL equality checks) and `VerifiedGeneration` (logical index
  checked against physical shard claims) (`src/generation.rs`);
- KnowledgeResolver API (`src/resolver.rs`): real function identification by
  code hash/fingerprint and type/prototype layout recovery with target
  applicability filtering and per-candidate trust policy decisions
  (`TrustDecision::is_analysis_usable` gates analysis use). It also resolves
  SemanticDB records with a trust decision per fact (`resolve_semantics`),
  PatternDB metadata-tier toolchain rules against a binary section
  (`detect_toolchain`), LibraryDB/SymbolDB membership of a symbol
  (`library_membership`) and RuntimeDB observations (`runtime_observations`);
- toolchain and library detection from facts the caller has read from a binary
  (`src/detection.rs`, `detect_binary`,
  [`docs/DETECTION_RULES.md`](../../docs/DETECTION_RULES.md)): a rule file
  format, a matcher that bounds untrusted input, and candidates with their
  evidence from PatternDB `binary-detection` records. Rules for GCC, Clang, Go,
  Rust and glibc on x86_64 ELF and for Go, Rust and MinGW on x86_64 PE are
  compiled into the crate (`KnowledgeResolver::embedded_detection`), so they
  need no file and no environment variable;
- Target Context validation/matching and fail-closed trust
  projection/policy resolution with pinned golden vectors
  (`src/target.rs`, `src/trust.rs`, `tests/golden/fkb_trust_vectors.json`);
- absolute FPK2 parser resource limits (`ResourceLimits`) for file size,
  record count, section count, uncompressed section bytes and index entries.
- release manifests (`src/release.rs`): strict types for `fission-kb.json`
  and the distribution manifest, their canonical `manifest_sha256`, and the
  image entry with its root digest.

FPK3 runtime images (`docs/FPK3_SPEC.md`, FKB-PERF-04) live in `src/fpk3/`:

- the image writer (`src/fpk3/writer/`), behind the `writer` cargo feature so
  that readers do not compile it, and the `fpk3` binary that runs it:

  ```sh
  cargo run --release --features writer --bin fpk3 -- \
    build ../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 zlib.fpk3
  ```

  Output is byte-identical for the same generation, writer version, layout
  parameters and `miniz_oxide` version (pinned exactly in `Cargo.toml`).
  `ImageBuilder` takes records one at a time and can keep their payloads in a
  scratch file, for images larger than memory. The `scale_image` example uses it
  to write synthetic images of up to a million functions
  (`docs/FKB_PERF_08_SCALE.md`).
- the `Deep` validator and build-time equivalence check (`src/fpk3/deep/`),
  an independent implementation of the spec that shares no layout code with
  the writer. `fpk3 verify <image> [--generation <dir>]` runs them. The
  hand-built golden image and corruption tests are in `tests/fpk3_deep.rs`,
  and the `cargo-fuzz` target and its committed seeds are in `fuzz/`.
- the reader (`src/fpk3/reader/`, FKB-PERF-05), with an in-memory `Bytes`
  source and a `PagedFile` source that reads ahead and verifies each page
  before its first use.
  `KnowledgeResolver::open_fpk3` answers the same queries as
  `KnowledgeResolver::open` from the image's hot segments; with a pinned root
  the state is `ReleaseAuthenticated`, otherwise the image is `Deep`-validated
  first and the state is `StructurallyValid`. `tests/fpk3_differential.rs`
  compares every query with the generation backend
  (`docs/FKB_PERF_05_READER.md`, `docs/FKB_PERF_06_QUERIES.md`,
  `docs/FKB_PERF_07_LAYOUT.md`, `docs/FKB_PERF_07_TYPES.md`).

## Release manifests

`src/release.rs` holds the two manifests of a knowledge base release
(ADR 0005, `docs/KNOWLEDGE_BASE_DESIGN.md` section 12):

| File | Where | What it digests |
|---|---|---|
| `fission-kb.json` | in each runtime archive | every other member: the image, `NOTICE` and `SHA256SUMS` |
| `fission-kb-X.Y.Z-distribution.json` | beside the archives | the archives, and each release manifest and image root |

Digests go one way, so neither file holds a digest of itself, of a file that
contains it or of one computed later. Parsing is strict: no duplicate keys or
floating-point numbers, a known schema, exactly the fields of that schema and
checked values. A new field needs a new schema version. `manifest_sha256` is
the SHA-256 of the canonical form ([`docs/CANONICALIZATION.md`](../../docs/CANONICALIZATION.md)),
so it does not depend on formatting.

The JSON Schemas are `schemas/release-manifest.schema.json` and
`schemas/distribution-manifest.schema.json`. A domain's `record_count` is the
number of its entities in the image; for `provenance`, which the image only
refers to, it is the number of its records in the generation.

## Installing releases

The `install` cargo feature (off by default, Unix and Windows) adds
`fission_kb::install::Store` (`src/install/`), which installs, verifies,
activates and rolls back releases (ADR 0005, section 4). It takes a runtime
archive as a local file together with the SHA-256 that the caller pinned, and has
no network access. Fetching the archive, keeping the pin and the command line
belong to the consumer. The feature adds `fs4`, `tar` and `zstd`; the default
features and their dependencies do not change. It compiles libzstd, so it needs
a C compiler.

```text
<data root>/<target>/
  current.json          the active release and the one before it
  releases/fkb-X.Y.Z/   installed releases, never modified
  staging/              the install in progress
  lock                  held while the store is changed
```

An install checks, in this order: the archive's SHA-256, and again on a private
copy of it, which is all it decodes; that the copy is one zstd frame holding a
tar file of regular files with safe relative paths and bounded sizes; the
release manifest, its target and any pinned version or image root;
that every listed member is there with its size and digest, that no other member
is, and that `SHA256SUMS` agrees; and that the image opens with the manifest's
root, every page verified, was compiled from the manifest's generation and holds
the listed number of entities in each domain. Only then is the release directory
renamed into place and `current.json` replaced, so a failed or interrupted
install leaves the active release as it was.

- Installing the active archive again verifies it and writes nothing.
  `rollback` activates the previous release; both `rollback` and `activate`
  verify a release in full before they switch to it, and `verify` does the same
  without switching. `status` is cheap and does not read the image.
- Open `Release::image` with `Release::root_sha256` as the expected root. That
  authenticates the image against the installed release, not against a
  publisher: a consumer that pins releases has to compare
  `Release::root_sha256` with its pinned image root, because verification checks
  that one against the image. `Release::archive_sha256` alone proves nothing:
  the store keeps no archive, so it only reads back what it recorded, and
  whoever can write the data root can put another release under it.
- A damaged release is reported (`InstallError::Corrupt`) and never replaced.
  To repair it, delete its directory and install it again.
- A `current.json` that cannot be read stops install, verification, activation
  and rollback. Delete it and install the active archive again; which release
  to roll back to is then forgotten.
- Old releases are not removed.

**The decoder** is libzstd, the reference implementation, through the `zstd`
crate. `zstd-sys` builds it from the C sources it ships, unless the build asks
for the system's libzstd (`ZSTD_SYS_USE_PKG_CONFIG` or the `pkg-config`
feature). The crate's default features are off, which leaves out the dictionary
builder and the formats older than zstd 0.8; another dependency of a consumer
can turn them on, so the installer itself accepts only the standard format. An
archive does not decide how much memory decoding takes:

- the window that a frame header asks for is limited to 64 MiB, set explicitly,
  and a frame that asks for more is refused before the window is allocated;
- a block cannot decode to more than 128 KiB, or than the window if that is
  smaller, and libzstd refuses one that would.

The decoder therefore holds the window and a few buffers of a block's size,
under 65 MiB, however far the archive expands. What is written is bounded apart
from that, by `Limits`: the archive, the unpacked stream, each member, the
manifest and the number of members.

Whoever builds a runtime archive has to keep to what the installer accepts:
regular files only (no directory entries, no PAX or GNU long-name headers), in
one zstd frame with nothing before or after it, not even a skippable frame, and
with a window of at most 64 MiB. Levels up to 21 stay within it; level 22 and
`--long` can exceed it.

```sh
cargo test --locked --features install,writer --test install --test install_memory
```

## Names-only images

`fpk3 names` (feature `writer`, `src/names/`) builds an image from libraries
that you already have, so that Fission can name their functions in the programs
that link them: x86-64 COFF libraries, such as the static MSVC runtime, for
Windows programs, and ELF objects and static archives, such as musl's `libc.a`
or Rust rlibs, for x86-64 and AArch64 Linux programs
([`docs/FKB_NAMES_ELF.md`](../../docs/FKB_NAMES_ELF.md)).
Symbols are tagged as Rust, C++ (MSVC or Itanium) or C, and the names of every
language are offered to C, C++ and Rust programs.

```sh
cargo run --release --features writer --bin fpk3 -- names --output msvc.fpk3 \
  libcmt@14.44.17.14=libcmt.lib libucrt@10.0.26100=libucrt.lib
FISSION_FKB_GENERATION=msvc.fpk3 fission_cli ...
```

The image holds names and digests of function bytes; it holds no types and no
semantics. Beside it the command writes `<image>.records.jsonl` and
`<image>.provenance.jsonl`, and it prints the root digest, which can be pinned
with `FISSION_FKB_IMAGE_ROOT`. The target of the image comes from the
libraries, and libraries of two targets are refused.
Fission also has to query the knowledge base for the program at hand: versions
that query it only for ELF ignore a Windows image, and versions that query it
only for x86-64 C programs on Linux ignore the rest of a Linux image.

- Knowledge read from a binary is `identified`, so it reaches `hint` at most
  ([ADR 0003](../../docs/adr/0003-identified-origin-reaches-hint.md)). A
  function is `tested` only after a self-identification test: its own bytes,
  looked up in the built image, give its name and no other.
- Functions with too little code to tell apart are left out
  (`identifies_by_bytes`; 12 bytes at least on AArch64; no bare system call on
  Linux). Functions whose code is the same under several names, such as many
  template instantiations, stay in the image but are blocked. The report counts
  them as `confusable`.
- Import entries, objects of link-time code generation and LLVM bitcode hold no
  code to read; they, and functions that cannot be read, are counted under
  `skipped`.
- The image is derived from your libraries and their license applies to it. This
  repository publishes no such image.

The crate has no Fission analysis or decompiler code.
Integration tests consume the committed FPK2 tables and generation artifacts,
which `cargo xtask` builds with `rust/fission-data`, and the pinned golden
vectors under the repository root, so that the builder and the reader stay
compatible. The golden vectors were produced by the Python implementation that
this repository no longer contains.

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked --all-features
```

`benches/read_path.rs` is a read-path benchmark binary (`harness = false`).
Plain `cargo bench` runs a short phase and query benchmark on the committed
zlib generation. `cargo xtask bench` runs one process per measurement with it
and writes a report; see
[`benchmarks/README.md`](../../benchmarks/README.md). The `open-fpk3` and
`open-fpk3-bytes` modes, and `queries --fpk3 IMAGE` or `--fpk3-bytes IMAGE`
(with `--page-cache-mib N`), measure the FPK3 reader. `cold-probes` and `cold`
measure the first queries of a fresh process, and `image-queries` needs no
generation.
