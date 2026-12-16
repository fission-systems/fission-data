# Reproducibility

## What is reproducible today

The full FID corpus is rebuilt from pinned upstream inputs:

1. `catalog/sources.toml` pins:
   - the Fission `pack_fid` source (`fission-systems/Fission` at commit
     `284ce5ac2a7a47ea520b0782328e6f38ccc24322`), crate, binary and Rust version;
   - the Ghidra 12.0.4 release archive (`ghidra_12.0.4_PUBLIC_20260303.zip`,
     SHA-256 and byte length);
   - the Threatrack `ghidra-fidb-repo` commit and URL template;
   - every raw `.fidbf`/`.fidb` input with its byte length and SHA-256.
2. `tools/fetch_sources.py` downloads and verifies those inputs and writes them
   as `<stem>.fidbf` for the packer.
3. The workflow builds `pack_fid` from the pinned Fission commit with the pinned
   Rust toolchain.
4. `tools/rebuild.py` runs `pack_fid` over all 57 inputs and requires all 228
   output tables to match `signatures/fid/` and `catalog/manifest.toml` byte for
   byte.
5. `tools/validate.py --release` validates checksums, FPK structure and
   digests, catalog consistency, pinned inputs and the redistribution policy.

`.github/workflows/reproducibility.yml` runs these steps on branch push, pull
request, manual dispatch and a weekly schedule, and is also a reusable workflow.
`release.yml` calls it as a dependency of the release job, so the deterministic
archive can only be built and published after the same commit's byte-for-byte
rebuild succeeds. `validate.py --release` also requires the full Apache-2.0
and MIT license texts to be present in `NOTICE`, the only license-bearing
archive member accepted by Fission's installer.

Local reproduction (requires Python 3.11+, git, Rust via rustup, and network):

```sh
python3 tools/fetch_sources.py --dest upstream/inputs

git init upstream/Fission
git -C upstream/Fission remote add origin https://github.com/fission-systems/Fission
git -C upstream/Fission fetch --depth 1 origin 284ce5ac2a7a47ea520b0782328e6f38ccc24322
git -C upstream/Fission checkout --detach FETCH_HEAD
(cd upstream/Fission && cargo build --locked -p fission-signatures --bin pack_fid)

python3 tools/rebuild.py \
  --inputs upstream/inputs \
  --packer upstream/Fission/target/debug/pack_fid \
  --out upstream/output
python3 tools/validate.py --release
```

The rebuild was verified to reproduce all 228 committed FPK tables
byte-identically.

## Native FunctionDB rebuild

FunctionDB starts from a pinned source archive, not a prebuilt database:
`catalog/sources.toml` pins the zlib 1.3.1 tarball (SHA-256, bytes) and the
`gcc:13.3.0` container image digest. `scripts/functiondb-build.sh` runs
`tools/build_functiondb.py` inside that container, compiles the library at
`O0`/`O2`/`Os`, extracts ELF symbols/code/relocations and DWARF source lines,
and writes deterministic JSONL and FPK1 (kind `20`, zlib+row) outputs.
`tools/generate_catalog.py` then regenerates `catalog/functions.toml`, and
`tools/validate.py` checks schema, hashes, record ordering and FPK/JSONL
equivalence. `tools/build_typedb.py` extracts DWARF types/prototypes from the
same pinned build into `databases/types` and `catalog/types.toml`; the
reproducibility workflow rebuilds both databases and fails if `git diff` shows
any change.

## Boundary of the guarantee

The pipeline starts from the upstream `.fidb`/`.fidbf` artifacts. It does not
rebuild those upstream Function ID databases from their original static-library
packages with Ghidra: the Threatrack generator's CentOS/Debian/RPM inputs and
its full build environment are not pinned here. Ghidra's own `building_fid.txt`
and common-symbol notes are kept under `source/fid/` for reference. New native
datasets (FunctionDB, TypeDB, SemanticDB) should pin and rebuild from their
upstream sources or build farm rather than only from prebuilt databases.
