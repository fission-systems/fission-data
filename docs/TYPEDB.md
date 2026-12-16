# TypeDB

TypeDB is the native type and prototype knowledge database. It reuses the
common identity envelope from [`DATA_MODEL.md`](DATA_MODEL.md).

## Current corpus: zlib 1.3.1

`tools/build_typedb.py` runs inside the pinned Linux x86_64 GCC 13.3.0
container, extracts DWARF type and subprogram DIEs from the same library
objects used for FunctionDB, and writes:

```text
databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/<opt>/
  types.jsonl
  types.fpk          # FPK kind 21, zlib+row, record = type_id|<json>
  types.stats.json
```

Variants: `O0`, `O2`, `Os`. Records cover named `struct`, `union`, `enum`,
`typedef` and `prototype` entries; anonymous structs/unions and external
system-header types are excluded and counted in `types.stats.json`. Anonymous
enums referenced by a typedef are attached as `enumerators` on that typedef
record (for example zlib's `block_state`).

Each record carries:

- `type_id`: `type:<library>:<version>:<platform>:<kind>:<qualified-name>`
- shared library/target/build envelope and source file/line;
- layout (`size`, `alignment`), fields (`offset`, `size`, `type`, optional
  bitfield metadata), enumerators, typedef underlying type, or prototype
  return/parameter types;
- `associated_function_ids` referencing FunctionDB `function_id` values;
- `structural_sha256` (name/layout-independent structural equality) and
  `layout_sha256` (ABI layout equality).

## Reproduce

```sh
python3 tools/fetch_sources.py --dest upstream/inputs
scripts/functiondb-build.sh
scripts/typedb-build.sh
python3 tools/generate_catalog.py
python3 tools/validate.py --release
```

The reproducibility workflow rebuilds TypeDB in the pinned container and
requires byte-identical `databases/types` and `catalog/types.toml` outputs.
Validation checks schemas, canonical JSONL ordering, identity/layout
invariants, hash recomputation, FunctionDB cross-references and FPK/JSONL
equivalence. TypeDB release consumption is not yet wired into Fission; it is
distributed in the FunctionDB metadata archive.
