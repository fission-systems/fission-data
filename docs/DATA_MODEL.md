# Cross-database data model

The native databases share one identity and provenance envelope so records can
be cross-referenced without coupling to a storage format (JSONL, FPK, Parquet,
SQLite).

## Common identifiers

Each dataset remains a build variant:

- Dataset id: `functions/<library>/<version>/<platform>/<compiler-opt>`
- Platform: `<os>-<architecture>` (for example `linux-x86_64`)
- Target/build: compiler, version, optimization and flags
- Provenance and license: referenced from `catalog/provenance.toml` and
  `catalog/licenses.toml`

Cross-database entity ids are stable within a library version and platform and
do not depend on the optimization level:

- Function: `function:<library>:<version>:<platform>:<object>:<symbol>`
  (already emitted as `function_id` in FunctionDB records)
- Type: `type:<library>:<version>:<platform>:<kind>:<qualified-name>`
  (`<kind>` is one of `struct`, `enum`, `union`, `typedef`, `prototype`)
- Semantic record: `semantic:<library>:<version>:<symbol>` (platform- and
  optimization-independent; applicability is a record field) and fact
  `<semantic_id>#<fact_key>[@<condition_tag>][~<build_conditions>]`; see
  [`SEMANTIC_MODEL.md`](SEMANTIC_MODEL.md)

Type records reference FunctionDB entries through `associated_function_ids`
using the same `function:` namespace.

## TypeDB record contract (implemented for zlib 1.3.1)

TypeDB records are JSONL with the same envelope as FunctionDB records:

```json
{
  "schema_version": 1,
  "dataset": "types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
  "type_id": "type:zlib:1.3.1:linux-x86_64:struct:z_stream",
  "library": {"name": "zlib", "version": "1.3.1", "license": "Zlib"},
  "target": {"architecture": "x86_64", "os": "linux", "abi": "sysv",
             "endianness": "little", "pointer_bits": 64},
  "build": {"compiler": "gcc", "compiler_version": "13.3.0",
            "optimization": "O2", "flags": ["-g", "-O2"]},
  "kind": "struct",
  "qualified_name": "z_stream",
  "layout": {"size": 112, "alignment": 8, "alignment_source": "dwarf"},
  "fields": [
    {"name": "next_in", "type": "Bytef*", "canonical_type": "ptr(u8)",
     "offset": 0, "size": 8}
  ],
  "associated_function_ids": [
    "function:zlib:1.3.1:linux-x86_64:deflate.o:deflateInit_"
  ],
  "structural_sha256": "<platform-independent canonical structure hash>",
  "layout_sha256": "<target-and-build-specific layout hash>",
  "provenance": "zlib-1.3.1"
}
```

Two hashes keep structural identity separate from layout. `structural_sha256`
uses canonical types (typedef aliases expanded, integer/float base types
reduced to signedness and width), ignores member/enumerator names and layout,
and compares field/parameter type order, enum values and prototype shape. It
is a canonical definition comparison hash, not a complete nominal/recursive
type-equivalence procedure. `layout_sha256` captures ABI-specific offsets,
sizes, alignment and canonical member types. `layout.alignment_source`
records whether alignment came explicitly from DWARF (`dwarf`) or was inferred
from member/type rules (`inferred`).

## Database boundaries

- FunctionDB: code identities, symbols, source lines, fingerprints.
- TypeDB: named types, members, prototypes, structural and layout identities.
- SemanticDB: function effects, memory behavior, return semantics, aliasing,
  resource lifecycle and contracts as individually verified facts; references
  FunctionDB `function_id` and TypeDB prototype `type_id` values and never
  copies their content.
- CompilerDB/RuntimeDB/LibraryDB/PatternDB/SymbolDB: exist so far only as FKB
  v2 domains under `datasets/fkb/`, with the envelope and identity namespaces of
  [`KNOWLEDGE_BASE_DESIGN.md`](KNOWLEDGE_BASE_DESIGN.md); there is no v1
  `databases/` tree for them.
- No ABIDB: calling conventions, registers and argument passing are Fission's
  SLEIGH/CSPEC responsibility (`docs/ARCHITECTURE.md`).

FreshBench evaluation data remains outside this model and repository.
