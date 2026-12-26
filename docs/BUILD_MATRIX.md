# Build matrix

`catalog/matrix.toml` is the single declaration of which library is built
with which toolchain, for which target and at which optimization level. It is
the source of the native FunctionDB and TypeDB builds; `catalog/sources.toml`
holds only the pinned upstream sources, the legacy toolchain pins and the
SemanticDB declarations. The schema is `schemas/matrix.schema.json`.

## Entries

A `[[target]]` names a build target:

| Field | Meaning |
|---|---|
| `id` | Name used by `[[library]].targets` and `[[exclude]].target` |
| `platform` | Platform in dataset and build ids, e.g. `linux-x86_64` |
| `container_platform` | Docker platform of the toolchain container, `linux/amd64` or `linux/arm64` |
| `triples` | Target triples that a toolchain platform may build for this target |
| `architecture`, `os`, `abi`, `endianness`, `pointer_bits` | Target description written into every FunctionDB and TypeDB record |

A `[[library]]` declares one library version:

| Field | Meaning |
|---|---|
| `name`, `version` | Library identity |
| `language` | `c`, `c++`, `rust` or `go`; the toolchain must compile it |
| `source` | Id of a pinned `[[source]]` in `catalog/sources.toml` |
| `datasets` | `functions`, `types`, or both; `types` requires `functions` |
| `toolchains` | Ids of pinned toolchains in `toolchains/toolchains.toml` |
| `targets` | Ids of `[[target]]` entries |
| `optimizations` | `O0`, `O1`, `O2`, `O3`, `Os` or `Oz` |
| `flags` | Compiler flags; `{optimization}` becomes the level of the cell |
| `configure` | Configure command as an argument list; `{flags}` becomes the flags |
| `make` | Build command as an argument list; `{flags}` becomes the flags |
| `archive` | Static library that `make` leaves, relative to the source tree |
| `unpack_exclude` | Paths of the source archive that the build does not need, such as `tests`; no link is unpacked below them |

The lists are combined as a product: every toolchain, target and optimization
level of a library is one cell. A cell's build name is
`library/version/platform-compiler-version/optimization`. The build id prefixes
`functions/` or `types/`, and its outputs live below
`databases/<kind>/<build>/`.

Either `configure` or `make` must receive `{flags}`, so that the records can
state the flags that compiled the code. Every other placeholder is an error.
Paths must stay inside the source tree.

An `[[exclude]]` removes cells from the product and must give a `reason`:

```toml
[[exclude]]
library = "musl"
toolchain = "clang-20.1.8"
optimization = "Os"
reason = "not measured"
```

Every field except `library` and `reason` is a selector; an exclusion that
matches no declared build is an error. Because the exclusion is explicit, the
plan lists it with its reason instead of silently dropping it.

## Checks

Expanding the matrix refuses:

- a key that the schema does not know;
- a source that is not a pinned `[[source]]` of `catalog/sources.toml`, or
  whose archive, length or commit is not pinned;
- a source without a verified provenance record and a verified licence text;
- a toolchain id that is not a pinned toolchain, a toolchain pin that violates
  `toolchains/toolchains.toml` (including a held-out compiler version), or a
  toolchain that does not build for the target on its container platform or
  cannot compile the library language;
- a recipe with an unknown placeholder, neither command receiving `{flags}`,
  a path outside the source tree, or `types` without `functions`;
- a build declared twice, a target declared twice, or an exclusion that
  excludes no build.

A new cell, library, toolchain combination or target is data: add the entry
to `catalog/matrix.toml`, pin its source and licence records, and no Rust code
changes.

## Commands

`cargo xtask plan` prints every build and exclusion:

```text
zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2 toolchain=gcc-13.3.0 datasets=functions,types
zlib/1.3.1/linux-x86_64-gcc-13.3.0/Os toolchain=gcc-13.3.0 datasets=functions,types
excluded zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0: not measured
2 builds, 1 excluded
```

`cargo xtask build-functiondb`, `build-typedb`, `compile-native`,
`generate-catalog` and `validate` read the builds from the matrix. A
toolchain that is a release archive (`archive_toolchain = true`) is recorded
in the plan but the compile stage refuses to run it yet.
