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
- Type: `type:<library>:<version>:<platform>:<kind>:<qualified-name>` (planned
  for TypeDB; `<kind>` is one of `struct`, `enum`, `union`, `typedef`,
  `prototype`, `alias`)

Type records will reference FunctionDB entries through `function_ids`
(or `function_id` in `function_pointer`/prototype roles) using the same
`function:` namespace.

## TypeDB record contract (planned)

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
  "layout": {"size": 112, "alignment": 8},
  "fields": [
    {"name": "next_in", "type": "Bytef*", "offset": 0, "size": 8}
  ],
  "associated_function_ids": [
    "function:zlib:1.3.1:linux-x86_64:deflate.o:deflateInit_"
  ],
  "structural_sha256": "<platform-independent canonical structure hash>",
  "layout_sha256": "<target-and-build-specific layout hash>",
  "provenance": "zlib-1.3.1"
}
```

Two hashes keep structural identity separate from layout: structural equality
(types/fields/names after target-independent canonicalization) can match across
architectures, while `layout_sha256` captures ABI-specific offsets, sizes and
alignment.

## Database boundaries

- FunctionDB: code identities, symbols, source lines, fingerprints.
- TypeDB: named types, members, prototypes, structural and layout identities.
- SemanticDB: function effects, side effects, memory behavior, references to
  `function_id`.
- ABIDB/CompilerDB/RuntimeDB/LibraryDB/PatternDB/SymbolDB: future databases
  that reuse the common envelope and identity namespaces.

FreshBench evaluation data remains outside this model and repository.
