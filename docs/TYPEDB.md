# TypeDB

TypeDB is the native type and prototype knowledge database. It reuses the
common identity envelope from [`DATA_MODEL.md`](DATA_MODEL.md).

## Current corpus: zlib 1.3.1

`cargo xtask build-typedb` compiles the same library as for FunctionDB in the
pinned Linux x86_64 GCC 13.3.0 container, reads the DWARF type and subprogram
DIEs of its objects with that image's `readelf`, and writes:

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
- layout (`size`, `alignment`, `alignment_source` = `dwarf`/`inferred`/`none`),
  fields (`offset`, `size`, `type`, `canonical_type`, optional bitfield
  metadata), enumerators, typedef underlying type, or prototype
  return/parameter types;
- `associated_function_ids` referencing FunctionDB `function_id` values;
- `structural_sha256` (canonicalized definition structure: typedef aliases
  expanded to `canonical_type`, field/enumerator names and layout excluded;
  named aggregate references still use qualified names) and `layout_sha256`
  (ABI layout equality).

## Limits of the DWARF reading

The builder reads the dumps of `readelf`, and these follow from how it does so.
None of them occurs in the zlib builds; changing one changes the data, so each
waits for the change that generalizes the extraction.

- Only DWARF 5 file tables are understood. With DWARF 4 the table has two more
  columns, no file matches the library and the dataset is empty.
- A `struct`, `union` or `enum` declared and then defined in one compilation
  unit gives two records whose members differ, and the build stops with
  `conflicting definitions`. Type units (`-fdebug-types-section`) end the same
  way.
- An entry whose tag is not lowercase (`DW_TAG_GNU_*`) is not read, and its
  attributes are taken for the entry before it.

## Accuracy evaluation

`benchmarks/typedb_accuracy.py` generates C `_Static_assert` checks from
TypeDB struct records (`sizeof`, `_Alignof`, every named field's `offsetof`)
and compiles them with the pinned GCC container against the pinned zlib
headers. Header-defined structs are checked; structs defined only in `.c`
files are reported as skipped.

Current O0/O2/Os result: 7 checked structs and 129 field offsets pass per
variant; `config_s` and `static_tree_desc_s` are skipped because they are
defined in `.c` files. Prototype accuracy is not part of this benchmark yet.
`.github/workflows/evaluate.yml` runs TypeDB accuracy as its own
`typedb-accuracy` job, independent of the `functiondb-effectiveness` job, and
uploads `typedb-accuracy-report` with `if: always()` so the JSON report is kept
even when the assertion step fails.

## Reproduce

```sh
cargo xtask fetch-sources --dest upstream/inputs
cargo xtask build-functiondb --inputs upstream/inputs
cargo xtask build-typedb --inputs upstream/inputs
cargo xtask generate-catalog
cargo xtask validate --release
```

The reproducibility workflow rebuilds TypeDB in the pinned container and
requires byte-identical `databases/types` and `catalog/types.toml` outputs.
Validation checks schemas, canonical JSONL ordering, identity/layout
invariants, hash recomputation, FunctionDB cross-references and FPK/JSONL
equivalence.

## Runtime distribution and Fission consumption

The `functiondb-*` release bundle carries runtime TypeDB tables under
`signatures/types/**/types.fpk` with `SHA256SUMS.types` beside
`signatures/functions` and `SHA256SUMS.functions`. Fission's main branch has no
resource installer any more; a user unpacks the bundle and names that directory
as the resource root (see the README). The metadata archive also includes JSONL,
catalogs, schemas and docs.

Fission's `PathConfig` resolves `types_dir` from an explicit resource root
(`<root>/databases/types`), the workspace, an ambient bundle, or a bundle's
`signatures/types` directory; `resources status` reports `types_dir` and
`types_present`. `fission_signatures::typedb::TypeDatabase` reads FPK kind
`21` tables and indexes prototypes by symbol and aggregates by name. The
decompiler consumes prototypes as function-signature hints for
FunctionDB-identified functions (after user/DWARF signatures, before inferred
hints) and named struct/union records as aggregate field-name hints after
binary debug info. On the zlib fixture binaries the prototype hints take
effect. Typedef rendering and struct field names were missing when measured and
have since been partly fixed (Fission
[#2758](https://github.com/fission-systems/Fission/issues/2758),
[#2759](https://github.com/fission-systems/Fission/issues/2759),
[#2784](https://github.com/fission-systems/Fission/pull/2784); see
[`FISSION_INTEGRATION.md`](FISSION_INTEGRATION.md)).
