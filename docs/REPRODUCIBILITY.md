# Reproducibility status

## What is reproducible today

- FPK tables can be produced from Ghidra `.fidbf` databases with Fission's
  `pack_fid` binary (offline, record-preserving, round-trip checked).
- `SHA256SUMS.fid` pins every committed FPK file.
- Each FPK stores the SHA-256 of its payload and optional hash index. Fission's
  runtime verifies those digests; `tools/fpk.py` verifies the same structure
  and digests in CI.
- `catalog/manifest.toml` is deterministically regenerated from the committed
  packs and `catalog/provenance.toml` by `tools/generate_catalog.py`.
- On a release tag, `.github/workflows/release.yml` builds the archive
  deterministically (sorted names, fixed mtime and owner) after validation.

## Gaps

The current release still does **not** rebuild the FPK tables from upstream
inputs:

1. Raw `.fidbf` inputs are not stored or content-addressed here. They lived
   under Fission's gitignored `utils/source/fid/` and are not in this repository.
2. `catalog/provenance.toml` leaves upstream revisions unpinned for both the
   Ghidra-distributed and community databases.
3. The Ghidra version used to build the MSVC databases and the exact Threatrack
   generator/repository commits are not pinned.
4. Fission's `pack_fid` is a separate tool in another repository; its version
   is not pinned here.

## Target pipeline

Each dataset family should become reproducible from a declarative recipe:

```text
upstream pin (URL + commit/tag + digest)
        -> fetch/extract (deterministic)
        -> compile or import (pinned toolchain image or tool version)
        -> Ghidra FIDB build (pinned Ghidra version)
        -> Fission pack_fid (pinned Fission commit)
        -> validate (round-trip + catalog + hashes)
        -> deterministic release archive
```

`reproducibility.yml` should run this pipeline, rebuild the artifacts, and fail
if any digest differs from the committed FPK files. Until the inputs are
available, CI can only verify internal consistency, not upstream
reproducibility. Do not describe the corpus as fully reproducible before this
workflow exists.
