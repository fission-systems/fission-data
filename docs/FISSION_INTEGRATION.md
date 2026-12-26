# Fission integration

## Current state

The first FunctionDB and TypeDB consumer paths are implemented on Fission's
main branch. No Fission release contains them yet. The main branch has since
removed the FID engine and the resource installer (Fission ADR 0040). Nothing in
it, and no Fission release, downloads or installs a `functiondb-*` archive.

- `PathConfig::detect` resolves `functions_dir` from an explicit resource root
  (`<root>/databases/functions`), workspace `databases/functions`, an
  ambient bundle root, or a bundle's `signatures/functions` directory, and
  discovers `*.fpk` recursively. `types_dir` resolves the matching
  `databases/types` or `signatures/types` locations. `resources status`
  reports `functions_dir`/`functions_present` and `types_dir`/`types_present`.
- `fission_signatures::functiondb::FunctionDatabase` opens FPK1 kind `20`
  tables, validates `symbol|<json>` records and indexes code hashes,
  normalized hashes, sizes and symbols. `identify_bytes` tries the raw code
  SHA-256 first and then applies each same-size record's relocation mask
  (offset/width list from the JSONL record) before comparing the normalized
  SHA-256.
- `fission_decompiler::functiondb::FunctionDbIdentifier` loads every
  discovered table and matches loaded binaries' functions by address and
  symbol size.
- `fission_cli identify` reports FunctionDB matches additively:
  `functiondb_considered`, `functiondb_matched`, `functiondb_matches`,
  `functiondb_databases`, `functiondb_functions`, plus
  `functiondb_matched`/`functiondb_matches` on `--function`.
- `FactStore` ingests FunctionDB name facts with provenance
  `StrongFunctionDb` (below PDB and import/export names, above `BinarySymbol`),
  so single and batch decompilation automatically restore names; ambiguous code
  with several symbol names is left unnamed instead of guessing, and PDB/export
  names stay authoritative. Decompiled code bodies and `decomp` records use
  the resolved name.
- `fission_signatures::typedb::TypeDatabase` opens FPK1 kind `21` tables,
  validates `type_id|<json>` records and indexes prototypes by symbol and
  named structs/unions by qualified name.
- `StrongFunctionDb` name facts update generic loader names in `decomp --all`
  records as well as rendered code signatures.
- The decompiler consumes TypeDB prototypes as function-signature hints for
  FunctionDB-identified functions and library call targets. User and debug
  signatures retain precedence; TypeDB fills missing parameter names/types,
  return type and variadic arity before inferred/structural hints. Named
  TypeDB struct/union records are passed to the decompiler as aggregate
  field-name hints after binary DWARF/PDB inferred types, intended to recover
  field names for pointer parameters typed from a prototype such as
  `z_stream *`.
- Known gaps, measured on Fission `16f167215` with the stripped zlib fixture
  binaries (same output from the legacy TypeDB and FKB v2 paths):
  - typedefs render with wrong underlying types (`Bytef` as
    `unsigned long long`, `uLong` as `long long`, `z_streamp` as
    `long long *`) although the TypeDB records are correct
    ([Fission #2758](https://github.com/fission-systems/Fission/issues/2758));
  - no `z_stream` field name appears in any output, so the aggregate
    field-name hints have no visible effect yet; member accesses still render
    as indexing or byte offsets
    ([Fission #2759](https://github.com/fission-systems/Fission/issues/2759)).
  - [Fission #2784](https://github.com/fission-systems/Fission/pull/2784)
    (merged 2026-12-23) changed this after the measurement above. By its own
    `O2` figures `Bytef` is now right in `compress2` and `z_stream` field names
    appear, while `uLong` and `z_streamp` are still wrong in some functions.

Packaging remains separate: FunctionDB and TypeDB are released together in the
`functiondb-*` archive under `signatures/functions` and `signatures/types`.
Nothing installs that archive. A user unpacks it and passes the directory with
`--resource-root` (see the [README](../README.md#use-with-fission)).

## FKB v2 consumer

Fission's `fission-knowledge` crate depends on this repository's
`rust/fission-kb` crate by git revision and wraps its `KnowledgeResolver`
(Fission PR #2632). `FISSION_FKB_GENERATION` names a generation directory or,
since [FKB-PERF-09](FKB_PERF_09_FISSION.md), an FPK3 image, and
`FISSION_FKB_IMAGE_ROOT` names the root digest that the image must have.
Without a root the image is `Deep`-validated when it is opened. FKB v2 is
opt-in: nothing installs it and no image is published. Function identification
and type/prototype resolution return only candidates whose trust decision is
usable for analysis.

Fission queries the knowledge base for C programs on Linux x86-64 (ELF64),
shared libraries included, and for C or C++ programs on Windows x86-64 (PE);
a program whose language is not detected counts as C (Fission PRs #2832, #2841
and #2849). The Windows case serves names-only images that users build from
their own COFF libraries with `fpk3 names`
([`rust/fission-kb`](../rust/fission-kb/README.md)). Other targets get nothing
from FKB. Fission PR #2648
carries the resolver's knowledge provenance (generation manifest digest,
original shard claims, evidence and attestation refs, trust decision) through
`FactStore` into `decomp` JSON, and PR #2662 adds an opt-in
(`FISSION_KNOWLEDGE_PROVENANCE_LEGACY=1`) to report legacy FunctionDB/TypeDB
application records alongside it.

The resolver also answers SemanticDB (`resolve_semantics`, with a trust
decision per fact), PatternDB toolchain detection (`detect_toolchain`),
LibraryDB/SymbolDB membership (`library_membership`) and RuntimeDB
(`runtime_observations`) queries. Fission does not consume these yet. A local
experiment against the zlib fixtures found:

- **Call-site prototypes.** Feeding TypeDB prototypes into call sites changed
  the output most: the "inferred from calls" extern declarations dropped from
  95 to 35 at `O2` (Fission #2761).
- **Related gaps.** A tail-call thunk drops call arguments (#2762), and callee
  parameter types are not propagated back into callers (#2763).
- **SemanticDB call effects** changed no function body. Fission's own callee
  preview overwrites them for callees whose body is in the binary (#2764).

## Measured effectiveness

`benchmarks/functiondb_effectiveness.py` builds zlib 1.3.1 `O0`, `O2` and `Os`
binaries (unstripped and stripped) from the pinned source archive in the
pinned GCC container, derives object-file ground truth with `nm` (independent
of the FunctionDB dataset), then runs `identify --json` and `decomp --all
--json` on the stripped binaries with this repository as `--resource-root`.

Stripped x86_64 ELF results (same pinned GCC 13.3.0 build):

| Variant | Ground truth pairs | Identify recall | Candidate precision | F1 | Ambiguous extra candidates | Out-of-scope matches | Decompiler restored / unique expected | Decompiler wrong | FID baseline |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `O0` | 152 | 100% | 0.950 | 0.974 | 8 | 0 | 144 / 144 | 0 | 0 / 181 |
| `O2` | 130 | 100% | 0.890 | 0.942 | 16 | 0 | 116 / 116 | 0 | 1 / 151 |
| `Os` | 137 | 100% | 0.958 | 0.979 | 6 | 0 | 133 / 133 | 0 | 0 / 148 |

The FID baseline column was measured while this repository still contained the
legacy FID corpus. Since its removal the benchmark runs the pinned Fission
commit with no FID tables under the resource root and reports a FID baseline of
zero. The pinned commit (`catalog/sources.toml`) is not on Fission's main branch
and predates the removal of FID there.

Candidate precision counts every returned candidate record: identical-code
addresses with two valid symbol names lower strict precision (ambiguous extra
candidates) even though they contain the correct name. The benchmark reports
precision, recall, F1, ambiguity, out-of-scope matches and unidentified rate
separately; decompiler restored/unique figures mean zero wrong names and all
unambiguous matches restored. Current results have zero unexpected false
positives and zero unidentified target pairs.

Scope notes: the stripped binaries retain `.eh_frame` FDE function boundaries
and sizes; FunctionDB tables for all three variants are loaded and matching
chooses the compatible code. Compiler/version combinations other than the
pinned GCC 13.3.0 build and binaries without unwind/function-size information
are not yet evaluated. The benchmark is separate from FreshBench evaluation
data.

## Consumer contract

The FunctionDB artifact contract is:

- `catalog/functions.toml` describes each dataset build (library, version,
  target, compiler, optimization, flags, source/FPK hashes and record counts).
- `databases/functions/<library>/<version>/<target>/<opt>/functions.jsonl`
  contains canonical JSONL records validated by `schemas/function.schema.json`.
- `databases/functions/<library>/<version>/<target>/<opt>/functions.fpk` is an
  FPK1 table with header kind `20`, zlib+row codec, sorted by symbol.
  Each record is `symbol|<compact canonical JSON>` and decodes to the exact
  JSONL line.
- `functions.stats.json` records extraction coverage and omissions for the
  dataset.

The TypeDB artifact contract is:

- `catalog/types.toml` describes each TypeDB dataset build (library, version,
  target, compiler, optimization, flags, source/FPK hashes and record counts).
- `databases/types/<library>/<version>/<target>/<opt>/types.jsonl` contains
  canonical JSONL records validated by `schemas/type.schema.json`.
- `databases/types/<library>/<version>/<target>/<opt>/types.fpk` is an FPK1
  table with header kind `21`, zlib+row codec, sorted by `type_id`. Each
  record is `type_id|<compact canonical JSON>` and decodes to the exact JSONL
  line.
- `types.stats.json` records extraction coverage and omissions for the
  dataset.
- Runtime archive path is `signatures/types/**/types.fpk` with sibling
  `SHA256SUMS.types`, alongside `signatures/functions`.

A Fission consumer:

1. discovers FunctionDB tables under a resource root;
2. opens kind `20` FPK tables through the `FpkReader` path;
3. looks functions up by symbol and by code fingerprint (`code_sha256` /
   `normalized_code_sha256`).

## Integration stages

1. **Packaging** — done in the release workflow: FunctionDB and TypeDB ship in
   the `signatures/functions` and `signatures/types` trees. A user unpacks them;
   Fission does not install them.
2. **Reader** — done: Fission-side readers open FPK kind `20` and kind `21`
   tables and resolve symbols, prototypes and named aggregates.
3. **Matching and type recovery** — partly done: FunctionDB identifies
   library code and restores names, and TypeDB supplies prototype hints
   during decompilation, keeping user and debug info authoritative. Typedef
   rendering and aggregate field-name recovery are incomplete (Fission
   #2758, #2759; partly addressed by #2784).
4. **Accuracy evaluation** — done for the pinned zlib builds: FunctionDB
   effectiveness and TypeDB C `_Static_assert` layout checks run in independent
   CI jobs (`functiondb-effectiveness` and `typedb-accuracy`), with their JSON
   reports preserved as artifacts even on failure. The pinned evaluation
   Fission commit includes both FunctionDB and TypeDB consumers. Cross-toolchain,
   cross-version and prototype-accuracy generalization remain open evaluation
   items.

The TypeDB extractor tests (`rust/fission-data/tests/native/typedb.rs`) cover
DWARF alignment provenance,
canonical structural hashing, schema validity and duplicate merging. The
Fission TypeDB reader and hint conversions have unit tests; `decomp` receives
the same prototypes and struct hints as any other signature source. No
end-to-end check yet asserts that struct field names appear in decompiled
output; the `typedb-accuracy` job checks layouts against the compiler, not
Fission's rendering.

## Non-goals here

- FreshBench evaluation corpora must not be imported into FunctionDB.
- Fission's embedded resource policy (ADR 0022) stays unchanged; FunctionDB is
  an optional resource that a user adds until a separate decision says
  otherwise.
