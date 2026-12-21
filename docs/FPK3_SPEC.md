# FPK3 format specification (draft)

Status: **Draft** (FKB-PERF-03), format version `1`. Nothing implements it
yet. It is meant to be reviewed before the writer (`tools/fpk3.py`) and the
Rust reader are built. The normative keywords *must*, *must not* and *may*
apply once the draft is accepted.

FPK3 is a single-file, read-only runtime image of one FKB generation. Readers
open it in time proportional to its directory, not its content. They look
records up through typed fixed-width tables and integer references, without
building JSON trees, and verify integrity page by page on first touch.

## 0. Why

The FKB-PERF-00 baseline (`docs/FKB_PERFORMANCE_BASELINE.md`) measured today's
read path, which uses the generation JSONL, the per-shard JSONL and the FPK2
tables.

| Finding | Consequence for the format |
|---|---|
| `Value` trees take 40–43% of open time; retained heap is 41.9 KiB per entity (10.2 GiB at 60k impls) | Records must be readable in place: fixed-width rows and integer references, with no parse at open |
| Every FPK2 file is hashed three times; digests are 21–30% of open | Hash every byte at most once, and only when it is first read |
| 25–28% of open re-decodes FPK2 to compare it with JSONL already parsed; cross-verification runs on every open | Prove equivalence and cross-shard invariants once, at build and release time, and bind the result by digest |
| About 55% of retained heap is shard records no query reads | Physical shard records are not part of the runtime image |
| Byte identification scans the whole size bucket, linear in corpus size (579 µs per miss at 60k) | Group candidates by relocation mask so a lookup costs one hash per distinct mask, not one per candidate |
| 59,917 impls is the ceiling: one row per FPK2 block overflows 65,535 sections | Sections are per table, not per block; their count does not grow with data |

The data itself is highly redundant. Measured on the committed zlib generation
(1,764 entities, 10.4 MB of JSONL):

- 171,734 string values reduce to 2,937 distinct strings (115 KB) plus 15,214
  distinct SHA-256 digests (487 KB as raw bytes);
- there are 7 distinct applicability objects;
- trust scopes have 12 distinct shapes once attestation references and scope
  IDs are left out.

### Goals

1. Open cost is O(segment directory + page digest table), independent of
   the number of records.
2. Point lookups read only the pages they touch, and allocate nothing per
   record on the hot path.
3. Integrity is never skipped. Every byte a reader uses is covered by a digest
   chain rooted in a digest that the installed release manifest pins.
4. The reader core needs no `unsafe`. Memory mapping is optional and isolated.
5. Output is deterministic: the same canonical generation and writer
   parameters always give the same bytes.
6. The format does not depend on the identity scheme, so it works with
   today's IDs and with the version-free IDs that ADR 0001 proposes.

### Non-goals

- **Replacing JSONL.** JSONL stays the canonical interchange and review
  format, and FPK3 is derived from it.
- **Mutation or in-place update.** FPK3 is write-once. Incremental and layered
  generations are left open (section 16).
- **Replacing FPK2 in the release at the same time.** During the transition
  the release keeps shipping its JSONL and FPK2 artifacts for audit and older
  consumers.

## 1. Conventions

- Integers are little-endian and unsigned unless stated otherwise.
- `NONE` is `0xFFFF_FFFF` in any `u32` reference field.
- Typed references are all `u32` indexes into one table:
  - `StrId` into `STRINGS`
  - `DigestId` into `DIGESTS`
  - `RefIx` into `REFS`
  - `EntityIx` into `ENTITIES`
  - `ListId`, a word offset into `LISTS`
  - `TargetIx`, `ApplicabilityIx`, `TrustIx`, `ScopeIx`, `DatasetIx`, `ImplRow` and `GroupIx` into their tables

  They are local to one file. Consumers **must not** persist them or compare them across files.
- SHA-256 digests are stored as 32 raw bytes.
- Strings are UTF-8 with no terminator; their lengths come from offset tables.
- A **row table** is a segment of `row_count` rows of `row_size` bytes each.
  - `row_size` is a power of two from 8 to 256.
  - Segments start on a page boundary, so a row never straddles a page.
- Padding and reserved bytes are zero, and readers reject non-zero values.
- "Sorted" means strictly ascending with no duplicates, unless a section
  says otherwise. Integer tuples compare element by element. Bytes compare
  unsigned and lexicographically.

## 2. File layout

```text
+----------------------------------+ 0
| Header (128 bytes)               |
+----------------------------------+ 128
| Segment directory                | segment_count * 64 bytes
+----------------------------------+ padded to page_size
| Segment 0 (META)                 | each segment starts on a page boundary
| Segment 1 (PAGE_DIGESTS)         |
| Hot segments (pools, tables,     |
|   indexes, payloads)             |
| Cold segments (block-compressed) |
+----------------------------------+ total_file_size
```

Segments are ordered by `(segment_type, name)`. Segment type numbers are
assigned so that hot data comes before cold data, which keeps the hot working
set physically contiguous.

### 2.1 Header (128 bytes)

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `FPK3` |
| 4 | 2 | `format_version` | `1` |
| 6 | 2 | `header_size` | `128` |
| 8 | 4 | `flags` | `0` in version 1 |
| 12 | 4 | `segment_count` | 2 to 1,024 |
| 16 | 4 | `page_size` | power of two, 4,096 to 1,048,576 |
| 20 | 4 | `reserved0` | 0 |
| 24 | 8 | `total_file_size` | exact file length |
| 32 | 8 | `entity_count` | rows in `ENTITIES`; less than `NONE` |
| 40 | 32 | `directory_sha256` | SHA-256 of the segment directory bytes |
| 72 | 32 | `page_table_sha256` | SHA-256 of the `PAGE_DIGESTS` segment's stored bytes |
| 104 | 24 | `reserved` | zero |

The file's **root digest** is the SHA-256 of the 128 header bytes. The header
commits to the directory and to the page digest table, and the page table
commits to every page of every other segment. The root digest therefore covers
the whole file. Release manifests bind FPK3 files by their root digest
(section 9).

### 2.2 Segment directory entry (64 bytes)

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 2 | `segment_type` | section 3 |
| 2 | 2 | `codec` | `0` raw, `1` zlib blocks, `2` reserved for zstd blocks (FKB-PERF-07) |
| 4 | 4 | `segment_flags` | bit 0 `required`, bit 1 `cold`; other bits zero |
| 8 | 8 | `offset` | absolute, multiple of `page_size` |
| 16 | 8 | `stored_len` | bytes on disk |
| 24 | 8 | `row_count` | row tables only, otherwise 0 |
| 32 | 4 | `row_size` | row tables only, otherwise 0 |
| 36 | 4 | `name` | `StrId` of the segment name for named segments (`KEY_INDEX`), otherwise `NONE` |
| 40 | 8 | `first_page` | index of this segment's first entry in `PAGE_DIGESTS` |
| 48 | 8 | `page_count` | `ceil(stored_len / page_size)`; 0 for `PAGE_DIGESTS` |
| 56 | 8 | `reserved` | zero |

Directory rules:

- Segments must not overlap, and the gaps between them must be zero.
- Row tables must satisfy `row_count * row_size == stored_len`.
- Pages are numbered consecutively across segments in directory order.
- A reader must reject a segment type it does not know if that segment has
  `required` set. It may ignore an unknown optional segment.

### 2.3 Pages

A segment's stored bytes are split into `page_size` chunks, counted from the
segment's own offset; the last chunk may be shorter. `PAGE_DIGESTS` holds one
32-byte SHA-256 for each page, in page-number order. A page is the unit of
verification (section 8) and of I/O for a paging reader.

## 3. Segment types

| Type | Name | Kind | Hot or cold | Content |
|---:|---|---|---|---|
| 1 | `META` | raw JSON | hot (read at open) | section 4 |
| 2 | `PAGE_DIGESTS` | rows of 32 B | hot (read at open) | section 2.3 |
| 10 | `STRINGS` | pool | hot | section 5.1 |
| 11 | `DIGESTS` | rows of 32 B | hot | section 5.2 |
| 12 | `REFS` | rows of 16 B | hot | section 5.3 |
| 13 | `LISTS` | `u32` pool | hot | section 5.4 |
| 14 | `TARGETS` | rows of 32 B | hot | section 6.3 |
| 15 | `DATASETS` | rows of 16 B | hot | section 6.4 |
| 20 | `ENTITIES` | rows of 64 B | hot | section 6.1 |
| 21 | `APPLICABILITY` | rows of 16 B | hot | section 6.2 |
| 22 | `TRUST` | rows of 16 B | hot | section 7 |
| 23 | `TRUST_SCOPES` | rows of 64 B | hot | section 7 |
| 30 | `FUNCTION_IMPLS` | rows of 64 B | hot | section 10.1 |
| 31 | `RELOCATIONS` | rows of 8 B | hot | section 10.1 |
| 32 | `MASK_GROUPS` | rows of 32 B | hot | section 10.2 |
| 33 | `MASK_MEMBERS` | rows of 8 B | hot | section 10.2 |
| 40 | `KEY_INDEX` (named) | rows of 8 B | hot | section 11 |
| 50 | `PAYLOADS` | pool | warm | section 12 |
| 51 | `ALIASES` | rows of 16 B | warm | section 13 |
| 60 | `COLD_RECORDS` | zlib blocks | cold | section 14 |

Version 1 requires all of these segments, and none of them may be empty.
Exception: `FUNCTION_IMPLS`, `RELOCATIONS`, `MASK_GROUPS` and `MASK_MEMBERS`
may have zero rows when a generation has no function implementations.

## 4. META

`META` is the generation's canonical JSON (JCS), stored raw, and is at most
1 MiB. It is the only JSON a reader parses at open.

```json
{
  "schema": "fission-kb/fpk3-meta/1",
  "generation_id": "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0",
  "source": {
    "generation_manifest_sha256": "…",
    "entity_index_sha256": "…",
    "alias_index_sha256": "…",
    "shards": [{"dataset_id": "…", "manifest_sha256": "…"}]
  },
  "rulesets": {"identity": "1.0.0", "layout": "1.0.0", "kind_registry": "…"},
  "enums": {
    "domain": {"function": 1, "type": 2, "semantic": 3, "symbol": 4, "library": 5,
               "compiler": 6, "provenance": 7, "runtime": 8, "pattern": 9},
    "record_kind": {"function": {"definition": 1, "instance": 2, "implementation": 3}, "…": {}},
    "sharing": {"shared": 1, "build_scoped": 2}
  },
  "indexes": [{"name": "symbol.name", "key": "str", "value": "entity"}],
  "writer": {"name": "tools/fpk3.py", "version": "…", "page_size": 65536, "cold_block_target": 65536},
  "counts": {"entities": 1764, "strings": 2937, "digests": 15214}
}
```

- **Fields:** `source` ties the image to the canonical generation it was
  compiled from. `enums` must equal the reader's compiled copy of the kind
  registry (`schemas/fpk-kinds.toml`), or the reader rejects the file.
- **Adding a kind:** a new record kind is a registry change, not a format
  change.
- **No cycle:** the generation manifest does not record the FPK3 digest. The
  runtime archive manifest does (section 9).

## 5. Pools

### 5.1 STRINGS

```text
u64 count
u64 offsets[count + 1]   // relative to the start of bytes; offsets[0] == 0
u8  bytes[offsets[count]]
```

- Strings are valid UTF-8 and sorted bytewise.
- `StrId` is a string's position in the sorted order. A reader looks a string
  up by binary search.
- The empty string is allowed and, if present, is `StrId 0`.
- Each string is at most 16 MiB.

### 5.2 DIGESTS

Rows of 32 bytes, sorted. `DigestId` is the row index, and a reader finds a
digest by binary search. The pool holds every SHA-256 value the image refers
to: code hashes, content, claim and record digests, and the digest tails of
references.

### 5.3 REFS: identifier encoding

Every identifier-like string (entity IDs, evidence and attestation refs,
build refs) is stored once as a reference row:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `prefix` (`StrId`) |
| 4 | 4 | `digest` (`DigestId`, or `NONE`) |
| 8 | 4 | `entity` (`EntityIx` if this reference names an entity in the image, otherwise `NONE`) |
| 12 | 4 | reserved |

**Split rule:**
- If an identifier is longer than 64 bytes and ends in 64 lowercase hex
  characters, it is stored as `prefix = text[..len-64]` and
  `digest = those 64 hex characters decoded`.
- Otherwise `prefix` holds the whole text and `digest` is `NONE`.

Because the split is canonical, the encoding is a bijection, and the text of a
reference is always `STR(prefix) + lowercase_hex(DIGEST(digest))`.

The rule does not parse the ID grammar, so ADR 0001's version-free IDs encode
just as today's IDs do. Rows are sorted by `(prefix, digest)` as `u32` pairs.
Looking up an ID by its text takes three binary searches (string, digest,
reference); the result gives the `EntityIx` directly.

### 5.4 LISTS

`LISTS` is a pool of `u32` words:
- Word 0 is `0`, which is the empty list, so `ListId 0` always means empty.
- A list at word offset `w` is `words[w] = n` followed by `n` items.
- What the items reference (`StrId`, `RefIx`, `EntityIx`, `TargetIx`,
  `ScopeIx`, `DatasetIx`) is fixed by the field that points to the list.

Identical lists are stored once. Distinct non-empty lists are laid out in
ascending lexicographic order of their item sequences. Unless a field says
otherwise, items keep the order of the canonical JSON array they come from.

## 6. Entities and shared descriptors

### 6.1 ENTITIES (64-byte rows)

Rows are sorted by `ref` (`RefIx`), so `EntityIx` order follows `REFS` order.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `ref` (`RefIx` of `entity_id`) |
| 4 | 1 | `domain` (META enum) |
| 5 | 1 | `record_kind` (META enum) |
| 6 | 1 | `sharing` (META enum) |
| 7 | 1 | reserved |
| 8 | 4 | `language` (`StrId`) |
| 12 | 4 | `library` (`EntityIx` of `library_ref`, or `NONE`) |
| 16 | 4 | `applicability` (`ApplicabilityIx`) |
| 20 | 4 | `trust` (`TrustIx`) |
| 24 | 4 | `datasets` (`ListId` of `DatasetIx`) |
| 28 | 4 | `content_sha256` (`DigestId`) |
| 32 | 4 | `claim_sha256` (`DigestId`; `NONE` for shared entities) |
| 36 | 4 | `record_sha256` (`DigestId`; `NONE` for shared entities) |
| 40 | 4 | `evidence_refs` (`ListId` of `RefIx`) |
| 44 | 4 | `attestation_refs` (`ListId` of `RefIx`) |
| 48 | 4 | `legacy_ids` (`ListId` of `StrId`) |
| 52 | 4 | `typed_row` (row in the record kind's typed table, for example `FUNCTION_IMPLS`; `NONE` if the kind has none) |
| 56 | 8 | reserved |

Shared-entity `members` and `projection`, and any field not listed here, live
only in `COLD_RECORDS`.

### 6.2 APPLICABILITY (16-byte rows, interned)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `languages` (`ListId` of `StrId`) |
| 4 | 4 | `targets` (`ListId` of `TargetIx`) |
| 8 | 4 | `build_refs` (`ListId` of `EntityIx`) |
| 12 | 4 | `conditions` (`ListId` of `StrId`) |

Rows are sorted as `u32` tuples.

### 6.3 TARGETS (32-byte rows, interned)

The fields are `architecture`, `os`, `binary_format`, `abi_ref`, `data_model`
and `endianness`, all `StrId`, followed by `pointer_width` (`u32`) and a
reserved `u32`. Rows are sorted as tuples. A reader resolves the consumer's
target context to `TargetIx` values once, so target matching is an integer
comparison.

### 6.4 DATASETS (16-byte rows)

The fields are `dataset_id` (`StrId`), `manifest_sha256` (`DigestId`),
`locator` (`StrId`) and a reserved word. Rows are sorted by `dataset_id`.

## 7. Trust

`TRUST` holds 16-byte rows, interned: `origin` (`StrId`), `derivation`
(`StrId`), `scopes` (`ListId` of `ScopeIx`) and a reserved word.

`TRUST_SCOPES` holds 64-byte rows, interned:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `verification` (`StrId`) |
| 4 | 4 | `consumer_policy` (`StrId`) |
| 8 | 4 | `languages` (`ListId` of `StrId`) |
| 12 | 4 | `targets` (`ListId` of `TargetIx`) |
| 16 | 4 | `build_refs` (`ListId` of `EntityIx`) |
| 20 | 4 | `conditions` (`ListId` of `StrId`) |
| 24 | 4 | `attestation_refs` (`ListId` of `RefIx`) |
| 28 | 4 | `conflict_refs` (`ListId` of `RefIx`) |
| 32 | 4 | `scope_id` (`DigestId`) |
| 36 | 28 | reserved |

**Trust evaluation stays exactly as it is today.** It produces the same
decision as `trust::resolve_trust`: exactly one matching scope, otherwise
`blocked` as `unmatched` or `ambiguous`.

What changes is how it is computed:
- It runs over integer tables instead of JSON.
- A reader may memoize decisions per `(TrustIx, consumer context)`.
- A reader must not cache a decision across consumer contexts or files.

SemanticDB facts carry their own trust (section 12), and the same evaluation
applies to them.

## 8. Integrity and verification

### 8.1 Digest chain

```text
release manifest --pins--> root digest = SHA-256(header)
  header --commits--> directory_sha256, page_table_sha256
    PAGE_DIGESTS --commits--> SHA-256 of every page of every other segment
```

### 8.2 Opening a file

1. Read the 128-byte header and check magic, version, sizes, flags and the
   reserved bytes.
2. Compute the root digest and compare it with the expected root that the
   caller passes in from the verified release manifest.
3. Read the directory and check `directory_sha256` and every directory rule
   (section 2.2).
4. Read `PAGE_DIGESTS` and check `page_table_sha256` and the page counts.
5. Read and verify `META`'s pages. Parse `META` and check its enums against
   the reader's registry.

Steps 1–5 read about `128 + 64 × segments + 32 × pages` bytes, plus `META`.
At a 64 KiB page size the page table is 0.05% of the file.

### 8.3 Verification modes

| Mode | Work | Use |
|---|---|---|
| `Lazy` (default) | Open as above. Each page is verified the first time it is read, and an atomic bitset records verified pages | Production, when an expected root is supplied |
| `Full` | `Lazy`, then verify every page at open in a single pass | Paranoid or offline use |
| `Deep` | `Full` plus every structural invariant: sort orders, every reference in range, list bounds, UTF-8, `row_size` rules, block decompression, `typed_row` and `ENTITIES` consistency, index ordering | Release validation, fuzzing, and any open without an expected root |

### 8.4 Why Lazy is safe

`Lazy` mode does not re-check structural invariants such as sortedness. It
depends on the root digest naming a file that passed `Deep` validation and the
equivalence check (section 15) at release time. Two rules follow:

- **Without an expected root, a reader must run `Deep`.** Otherwise it must
  mark every result as unverified.
- **A corrupt file must never cause undefined behaviour or a panic, in any
  mode.** Every access is bounds-checked, and every violation is a typed
  format error (`Fpk3Error`). At worst a binary search over an unverified,
  unsorted table returns not-found or an error. It never returns a record that
  fails the page digest check, because the page is verified before use.

## 9. Binding to the release

- **Not in the generation manifest.** `generation.json` must not contain the
  FPK3 digest, because the image commits to `generation.json` (META `source`).
- **In the archive manifest.** The runtime archive manifest (`fission-kb.json`,
  design section 8) lists the image, for example
  `signatures/generation.fpk3`, with `root_sha256`, `file_sha256` and
  `format_version`.
- **At install time:** the installer verifies `file_sha256` once, as it does
  for every artifact today.
- **When opening:** the consumer passes `root_sha256` from the installed,
  verified manifest as the expected root.

## 10. FunctionDB hot tables

### 10.1 FUNCTION_IMPLS (64-byte rows) and RELOCATIONS (8-byte rows)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `entity` (`EntityIx`) |
| 4 | 4 | `instance` (`EntityIx` of `instance_ref`) |
| 8 | 4 | `symbol` (`EntityIx` of `symbol_ref`) |
| 12 | 4 | `build` (`EntityIx` of the build) |
| 16 | 4 | `size` |
| 20 | 4 | `code_sha256` (`DigestId`) |
| 24 | 4 | `normalized_code_sha256` (`DigestId`) |
| 28 | 4 | `relocs_start` (row in `RELOCATIONS`) |
| 32 | 4 | `relocs_count` |
| 36 | 4 | `mask_group` (`GroupIx`) |
| 40 | 4 | `object` (`StrId`) |
| 44 | 4 | `binding` (`StrId`) |
| 48 | 8 | `address` |
| 56 | 4 | `source_file` (`StrId`, or `NONE`) |
| 60 | 4 | `source_line` (0 if absent) |

Rows are sorted by `entity`. `ENTITIES.typed_row` points back to the row.

A `RELOCATIONS` row is `offset u32`, `width u8`, a reserved `u8` and
`type u16`. Each implementation's relocations are contiguous and keep the
payload's order.

### 10.2 Relocation-mask groups: byte identification

Today `normalized_code_sha256` is the SHA-256 of the code bytes with every
relocation's `[offset, offset + width)` set to zero.

- **What a mask is:** an implementation's **mask** is the sorted, de-duplicated
  set of its `(offset, width)` pairs. Two implementations with the same `size`
  and the same mask normalize any input in the same way.
- **What a group is:** a mask group is one `(size, mask)` pair.

| Table | Row | Content |
|---|---|---|
| `MASK_GROUPS` | 32 B | `size u32`, `relocs_start u32`, `relocs_count u32` (the mask, stored as `RELOCATIONS` rows with `type = 0`), `members_start u32`, `members_count u32`, 12 reserved bytes; sorted by `(size, mask)` with the mask compared as a sequence of `(offset, width)` |
| `MASK_MEMBERS` | 8 B | `normalized_code_sha256 DigestId`, `impl ImplRow`; contiguous per group, sorted by `(DigestId, ImplRow)` within each group |

Identifying input bytes `b` of length `n`:

1. Hash `b` once, find the digest in `DIGESTS`, then look it up in the
   `function.code_sha256` index (section 11). This finds raw hits.
2. Find the groups with `size == n` by binary search on `MASK_GROUPS`. For
   each group, zero its mask in a scratch copy of `b`, hash it once, and look
   the digest up among that group's members.

The cost is `1 + (distinct masks of size n)` hashes plus `O(log N)` searches,
independent of how many candidates share the size. Matching semantics are
unchanged: a raw hash is never compared with a normalized one.

## 11. KEY_INDEX: named secondary indexes

Each named index is its own segment with 8-byte rows `(key u32, value u32)`,
sorted by `(key, value)`. Duplicate keys are allowed and come back in `value`
order. `META.indexes` declares each index's key kind (`str`, `digest`, `ref`,
`entity`, `enum`) and value kind (`entity`, `impl_row`).

Version 1 defines the indexes the resolver builds in memory today
(`ResolverIndex`):

| Name | Key | Value | Replaces |
|---|---|---|---|
| `function.code_sha256` | digest | impl_row | size-bucket scan, raw hash path |
| `function.normalized_code_sha256` | digest | impl_row | size-bucket scan, normalized path |
| `entity.kind` | enum `(domain << 8) \| record_kind` | entity | `aggregate_structural_ids`, `toolchain_patterns`, `runtime_observations`, `function_impls` |
| `type.name` | str | entity | `structural_by_name` |
| `type.layout_by_type` | entity | entity | `layouts_by_type_ref` |
| `symbol.name` | str | entity | `symbols_by_name` |
| `semantic.symbol` | str | entity | `semantic_by_symbol` |

`resolve_aggregates` reads the `entity.kind` range for structural types and
checks each candidate's category. Adding an index is a registry change and
does not change the format version.

## 12. PAYLOADS

```text
u64 count             // == entity_count
u64 offsets[count + 1]
u8  bytes[...]        // canonical compact JSON (JCS) of each entity's payload field, in EntityIx order
```

Payloads are stored raw in version 1. Domains without typed tables keep their
payloads here:
- SemanticDB facts, including per-fact trust and scope;
- type members and parameters;
- symbol, library, compiler, runtime and pattern details.

A query parses **only the payloads of the entities it returns**, at query
time. That costs microseconds per entity instead of the whole generation at
open.

Typed tables for TypeDB and SemanticDB may be added later as optional
segments, guided by FKB-PERF-04 measurements. Whether payloads should be
block-compressed is decided in FKB-PERF-07.

## 13. ALIASES (16-byte rows)

The fields are `dataset` (`StrId`), `legacy_id` (`StrId`), `entity`
(`EntityIx`) and a reserved word. Rows are sorted by `(dataset, legacy_id)`.
Together they hold exactly the alias index the generation manifest commits to
(`alias_index_sha256`).

## 14. COLD_RECORDS

The segment is block-compressed (`codec = 1`):

```text
u64 block_count
block entries[block_count]   // 32 bytes each:
  u64 stored_offset          // relative to segment start
  u32 stored_len
  u32 raw_len
  u32 first_entity           // EntityIx
  u32 entity_count
  u64 reserved
compressed blocks...
```

- **What a block holds:** decompressed, a block is the exact
  `generation-entities.jsonl` line of each entity in
  `[first_entity, first_entity + entity_count)`, in `EntityIx` order, each line
  ending in `\n`. Cold data therefore keeps every field (`members`,
  `projection`, `applicability_scopes` and anything new) byte for byte.
- **Block size:** blocks are filled greedily up to `writer.cold_block_target`
  raw bytes. A record larger than the target gets a block of its own.
- **Limits:** the FPK2 expansion-ratio guard applies, and a block's raw length
  is at most 16 MiB.
- **Use:** explanation and provenance APIs and the equivalence check use
  `COLD_RECORDS`. No hot query may depend on it.

## 15. Build-time validation and equivalence

The release pipeline (`tools/validate.py --release`) must, for every FPK3
image:

1. run `Deep` verification;
2. reconstruct `generation-entities.jsonl` from `COLD_RECORDS` by sorting the
   lines in canonical JSONL order. Check that its SHA-256 equals
   `files.entities.sha256` and its JCS digest equals `entity_index_sha256`;
3. re-derive every hot field from each record's canonical JSON and compare it
   with the stored rows and pools:
   - the `ENTITIES` columns, applicability, trust, `FUNCTION_IMPLS`, relocations,
     mask groups, every `KEY_INDEX` and the `PAYLOADS` bytes;
   - so the typed tables are checked projections of the canonical records,
     never an independent source;
4. run the cross-shard checks that `VerifiedGeneration::load` runs today on
   every open, once, against the shard JSONL and FPK2 artifacts. These cover
   entity-set equality, shared-claim and build-scoped digest matches, and
   alias membership. Record the shard manifest digests in META `source`.

The Rust reader exposes `Deep` mode. Release CI runs both the Python and the
Rust implementations, and they must agree.

## 16. Deterministic writer rules

Given the same canonical generation, kind registry, writer version and the
parameters `page_size` and `cold_block_target`, the writer must produce
byte-identical output:

- pools and interned tables are sorted as specified, and lists use the order
  in section 5.4;
- segments are ordered by `(segment_type, name)`, every segment starts on a
  page boundary, and padding is zero;
- zlib blocks use level 9 with the default wrapper, as in FPK2;
- the image contains no timestamps, host data or absolute paths.

The reference writer is `tools/fpk3.py`. `page_size` defaults to 65,536; tests
may use 4,096.

## 17. Reader contract

- **Public API.** The consumer-facing API (`KnowledgeResolver` and its query
  methods) stays the same. FPK3 is a new backend, and query results must be
  identical to the JSONL and FPK2 backend for the same generation; a
  differential test enforces this.
- **Byte sources.** The core reader works on an abstract page source:

  | Source | `unsafe` | Copying | Use |
  |---|---|---|---|
  | `Bytes` (owned buffer) | none | zero-copy | tests and small images |
  | `PagedFile` (positional reads via `FileExt::read_exact_at` / `seek_read`, bounded LRU of verified pages) | none | one copy per page, amortized | default |
  | `Mmap` (cargo feature `mmap`) | one isolated module | zero-copy | large images |

  `Mmap` requires an immutability contract: files sit in an immutable,
  atomically activated generation directory and are opened read-only. To make
  that possible, the crate lint changes from `unsafe_code = "forbid"` to
  `"deny"`, with a single `#[allow(unsafe_code)]` module documenting the
  contract.
- **No per-record allocation on hot paths.** Rows are read through checked
  `from_le_bytes` accessors over borrowed slices. Strings are borrowed `&str`
  that have been UTF-8 checked; `Deep` validates them, and `Lazy` checks them
  on access.
- **Memory.** After open, retained memory is the directory, the page table,
  `META`, the verified-page bitset and bounded caches: the page LRU, the
  cold-block LRU and the trust memo. It does not grow with the entity count.
- **Concurrency.** Readers are `Send + Sync`. Page verification is idempotent,
  so two threads verifying the same page is harmless.
- **Default limits** (configurable):
  - file ≤ 64 GiB;
  - segments ≤ 1,024;
  - each pool ≤ `u32` indexes;
  - a single string, payload or cold block ≤ 16 MiB.

## 18. Versioning and coexistence

- `FPK3` magic plus `format_version = 1` identify this specification. An
  incompatible change needs a new `format_version`.
- Adding optional segments or `KEY_INDEX` entries is compatible.
- FPK2 readers reject `FPK3` magic. FPK3 does not replace FPK2 tables inside
  a release during the transition. A release ships the image alongside its
  JSONL and FPK2 artifacts, and a consumer picks FPK3 when its manifest lists
  one.
- **Relation to ADR 0001.** The `REFS` split rule makes the binary layout
  independent of the identity scheme. Integer IDs are local to each file, so
  ADR 0001 needs no FPK3 revision. With version-free IDs, the `REFS`,
  `STRINGS` and `DIGESTS` pools simply deduplicate across versions.

## 19. Expected effect (estimates to be measured)

The figures below are estimates for FKB-PERF-08, which will measure them with
the FKB-PERF-00 harness. They are not results.

**Open cost**
- With `Lazy` verification, open reads the header, directory, page table and
  `META`. That is under 1 MB even for an image of 1 GB.
- The baseline at 60k implementations was 50 s and 10.2 GiB of retained heap.
- The target is milliseconds and a retained heap independent of the number of
  entities.

**Image size**

Estimates from the zlib pool statistics in section 0:
- hot core (pools, entities, trust, function tables, indexes): about 1–2 MB;
- `PAYLOADS`: about 3.5 MB raw;
- `COLD_RECORDS`: about 1.1–1.3 MB compressed.

For comparison, the open path reads 25 MB today.

**Byte identification**
- Cost is one hash per distinct mask in the size class, plus binary searches.
- The baseline was 579 µs per miss at 60k, growing linearly. The target is to
  stay flat as the corpus grows.

## 20. Open questions

1. **Digest algorithm.** Should pages keep SHA-256 or move to BLAKE3? SHA-256
   ran at 0.57 GB/s without `sha2/asm`, and lazy verification makes it matter
   less.
2. **Payload codec.** Raw, or zstd blocks with a dictionary (FKB-PERF-07)?
   Should zstd use a pure-Rust decoder for Windows installers?
3. **Faster ID lookup.** Should `REFS` lookup use a minimal perfect hash
   instead of three binary searches (FKB-PERF-04)?
4. **Typed tables.** When should TypeDB and SemanticDB get typed tables,
   judged by query profiles after Fission integration?
5. **Layered generations.** Should there be base plus delta images for the
   incremental generations ADR 0001 envisions? That needs a cross-file
   reference scheme, so it is deferred to format version 2.
6. **Shard records.** Do explanation APIs ever need physical shard records? If
   so, should they go into an optional cold segment, or stay in the release's
   JSONL artifacts?

## 21. Implementation plan

| Step | Work | Depends on |
|---|---|---|
| FKB-PERF-02 | Mask groups on the current in-memory resolver | none; can land first and proves section 10.2 |
| FKB-PERF-04 | `tools/fpk3.py` writer, `Deep` validator and equivalence check on zlib | this spec accepted |
| FKB-PERF-05 | Rust reader with `Bytes` and `PagedFile` sources; FPK3 resolver backend; differential test against the current backend | PERF-04 |
| FKB-PERF-06 | Hot/cold layout tuning, cold LRU, optional `Mmap` | PERF-05 |
| FKB-PERF-07 | Codec comparison for `PAYLOADS` and `COLD_RECORDS` | PERF-05 |
| FKB-PERF-08 | Re-run the PERF-00 harness at 10k, 60k, 100k and 1M | PERF-05 |
| FKB-PERF-09 | Fission integration and FreshBench A/B | PERF-08 |

The old FKB-PERF-01 (lazy generation reader) is folded into PERF-05. Moving
cross-verification to build time (section 15) removes most of what it would
have optimized.
