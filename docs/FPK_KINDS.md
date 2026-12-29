# FPK table kind numbers

Every FPK1 and FPK2 table states a 16-bit **kind** in its header. The number
names what the rows are, so one number must never mean two things, in this
repository or in [Fission](https://github.com/fission-systems/Fission), which
reads both containers. This document records who uses which number. The FKB
registry, [`schemas/fpk-kinds.toml`](../schemas/fpk-kinds.toml), defines the
indexes of the FKB kinds.

FPK3 has its own segment types and domain codes
([`FPK3_SPEC.md`](FPK3_SPEC.md) sections 3 and 4). They are not kinds.

## Allocation

| Kind | Owner | Contents | Container |
|---|---|---|---|
| 1 | Fission | Embedded tables with pipe-delimited text records | FPK1 |
| 2 | Fission | Embedded tables with JSON line records | FPK1 |
| 3–9 | unallocated | | |
| 10 | retired | Function ID libraries | FPK1 |
| 11 | retired | Function ID functions | FPK1 |
| 12 | retired | Function ID relations | FPK1 |
| 13 | retired | Function ID domain paths | FPK1 |
| 14–19 | unallocated | | |
| 20 | shared | FunctionDB | FPK1, FPK2 |
| 21 | shared | TypeDB | FPK1, FPK2 |
| 22 | shared | SemanticDB | FPK1, FPK2 |
| 23 | FKB | SymbolDB | FPK2 |
| 24 | FKB | LibraryDB | FPK2 |
| 25 | FKB | CompilerDB | FPK2 |
| 26 | FKB | ProvenanceDB | FPK2 |
| 27 | FKB | RuntimeDB | FPK2 |
| 28 | FKB | PatternDB | FPK2 |
| 29 | FKB | Compatibility aliases | FPK2 |
| 30 and up | unallocated | | |

Rules:

- **20–29 belong to FKB.** Fission allocates nothing in this range on its own.
- Retired numbers are never used again: the published `fid-1` release holds
  tables with kinds 10–13.
- A new kind is added to this table before the first table that uses it is
  committed or released, whichever repository creates it.

## Audit of 2026-12-25

fission-data at `ce6e19b`, Fission `origin/main` at `e3b5641da`.

**Committed tables**, read from the header of every committed `.fpk` file:

| Repository | Container | Kind | Files | Where |
|---|---|---|---:|---|
| fission-data | FPK1 | 20, 21 | 3 each | `databases/functions/`, `databases/types/` |
| fission-data | FPK1 | 22 | 1 | `databases/semantics/` |
| fission-data | FPK2 | 20–29 | 3 each | `datasets/fkb/` |
| Fission | FPK1 | 1 | 11 | `crates/fission-resources/data/signatures/` |
| Fission | FPK1 | 2 | 1 | `crates/fission-resources/data/signatures/typeinfo/win32/` |
| Fission | FPK2 | 20, 21, 25 | 2 each | FKB test fixtures of `fission-cli` and `fission-knowledge` |

**Constants in code:**

| Repository | Constant | Value |
|---|---|---|
| Fission | `KIND_PIPE_TEXT`, `KIND_JSON_LINES` (`fission-signatures`) | 1, 2 |
| Fission | `FUNCTION_FPK_KIND`, `TYPE_FPK_KIND` (`fission-signatures`) | 20, 21 |
| fission-data | `FUNCTION_FPK_KIND` (`tools/build_functiondb.py`) | 20 |
| fission-data | `TYPE_FPK_KIND` (`tools/typedb.py`, `rust/fission-data`) | 21 |
| fission-data | `SEMANTIC_FPK_KIND` (`tools/semanticdb.py`, `rust/fission-data`) | 22 |
| fission-data | domain tables and `COMPATIBILITY_KIND` (`rust/fission-data/src/kb/zlib.rs`) | 20–29 |

**History.** Fission's Function ID reader defined `KIND_FID_LIBRARY`,
`KIND_FID_FUNCTION`, `KIND_FID_RELATION` and `KIND_FID_DOMAIN_PATH` as 10–13
(`crates/fission-signatures/src/fidbf/fpk_store.rs`, removed in `5bfd58cdb`).
This repository shipped 57 tables of each until `19d5cb6`.

**Result.** Apart from FKB, which it reads through `fission-kb`, Fission has no
reader, writer or committed table of kinds 22–29. Kinds 23–29 are free and
reserved for FKB, and the registry marks them `allocated`. The audit was repeated
on 2026-12-29 at Fission `c8251c17c` with the same result: constants 1, 2, 20
and 21, and committed tables of kinds 1, 2, 20, 21 and 25 (FKB test fixtures).

To repeat the audit, run in each repository:

```sh
git grep -n -E 'const [A-Z_]*KIND[A-Z_0-9]*: *u16' origin/main -- '*.rs'
git grep -l -e '' origin/main -- '*.fpk'
```

Then read the kind of each listed file from its header: a little-endian `u16`
at offset 4 in FPK1 and at offset 8 in FPK2.

## Not done yet

- Fission has no list of its own kind numbers and no check against this one.
