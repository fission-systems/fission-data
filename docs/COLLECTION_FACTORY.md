# FKB collection factory — planning contract

The first factory increment separates a collection recipe from generated
knowledge and its trust state. It is a **read-only planner**, not a generic
build executor. Existing catalogs remain the source of truth for upstream
archive size/SHA-256, revision, provenance, license, and digest-pinned
toolchain. The planner does not download or execute code.

`catalog/collection.toml` contains qualified adapter recipes and unqualified
library nominations. A nomination has no release or trust implication.
A recipe binds a complete target context, language, compiler, optimization
matrix and SemanticDB input to the existing source/build catalogs. Unknown
adapters, unpinned sources/toolchains, inconsistent native build identities,
unverified provenance or unresolved licenses are rejected.

## Usage

```sh
python3 tools/plan_collection.py --recipe zlib-linux-x86_64-gcc
python3 tools/fetch_sources.py --source-id zlib-1.3.1 --dest upstream/inputs
```

The first command emits a canonical JSON plan and its SHA-256 (computed
without the digest field). Each variant's input identity binds its source
pin, target and native build settings; it is a planning key, **not a complete
artifact cache key**. The second command is an independent, explicit fetch:
the existing downloader checks the archive size and digest. It does not
approve a library or execute any build. Selected archive filenames must be
unique; future libraries with the same archive filename need separate
destination namespaces.

Only the existing zlib 1.3.1 Linux x86-64 GCC 13.3.0 O0/O2/Os adapter is
qualified for planning. It rebuilds the existing nine-domain vertical slice
and compatibility table. Follow [PHASE1_ZLIB.md](PHASE1_ZLIB.md) and
[REPRODUCIBILITY.md](REPRODUCIBILITY.md) for actual build, capture, validation,
and generation assembly. This change leaves those builders and generated
data unchanged.

## Expansion gates

1. Qualify an upstream source/version, license text, immutable source digest
   and toolchain; separate nominated libraries from approved inputs.
2. Implement an allowlisted builder adapter and isolated build/capture worker.
   Record exact commands, environment and all input/output digests.
3. Extract function, type, symbol, library, compiler and provenance records
   from source/objects; derive runtime/pattern observations from approved
   fixtures. Semantic claims remain blocked until independently verified.
4. Validate all nine domains, reference closure and trust, then assemble the
   generation. Keep artifact caches keyed by source, toolchain, extractor
   revision, complete flags, dependencies, and fixture/annotation inputs.
5. Qualify the actual Fission consumer and FreshBench holdout metrics; keep
   corpus overlap explicit.

C/C++/Rust/Go candidates are intentionally not runnable. This plan does not
claim that a generic extractor, managed collection execution adapter, new
dataset or unified FKB release has been implemented. Existing trust policy,
release gates and generation format are unchanged.
