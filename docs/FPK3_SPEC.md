# FPK3 format specification (draft)

Status: **Accepted, revision 7** (FKB-PERF-08), format version `1`. The
writer and the `Deep` validator are implemented in the `fission-kb` crate
(section 15). The normative keywords *must*, *must not* and *may* apply.

Revision 7 leaves the raw records out of the image, which makes it 42% smaller
([results](FKB_PERF_08_SIZE.md), [ADR 0002](adr/0002-fpk3-distribution.md)). No
image has been released, so `format_version` stays `1`; a reader rejects images
of earlier revisions.
- `COLD_RECORDS`, the `cold` segment flag, `writer.cold_block_target` and
  `counts.cold_blocks` are gone. Section 14 is kept as the hot coverage rule;
- the equivalence check reads the records from the generation (section 15).

Revision 6 let a lookup by function bytes skip most hashes
([results](FKB_PERF_08_SAMPLES.md)):
- `MASK_MEMBERS` rows carry eight bytes of the code and are sorted by them;
- `MASK_GROUPS` says whether its members have them (section 10.2).

Revision 5 let type queries read no payloads
([results](FKB_PERF_07_TYPES.md)):
- the new `TYPE_LAYOUTS` holds one row per type layout (section 10.3);
- `ENTITIES` carries the names of structural types (section 6.1).

Revision 4 changed the layout so that a query touches fewer pages
([results](FKB_PERF_07_LAYOUT.md)):
- `ENTITIES` rows are grouped by the symbol or type they belong to
  (section 6.1), and `DIGESTS` rows by the entity that uses them
  (section 5.2);
- the new `DIGEST_INDEX` finds a digest by value (section 5.5);
- `ENTITIES` carries four payload fields that queries read (section 6.1);
- `PAYLOADS` is compressed in blocks (section 12) that share their layout
  with `COLD_RECORDS` (section 5.6).

Revision 3 recorded the decisions made while implementing the writer:
- the writer is Rust, not Python, and the `Deep` validator is an independent
  implementation of this text (section 15);
- the enum table and the exact `META` content are normative (section 4);
- a list field in `APPLICABILITY` and `TRUST_SCOPES` is `NONE` when its key is
  absent, because an absent key and a present list mean different things
  (section 5.4);
- the projection of absent and optional source fields is defined for every
  hot column (sections 6, 7, 10 and 12);
- the reference compressor is `miniz_oxide`, pinned to an exact version in
  the crate manifest (section 16).

Revision 2 addressed the first design review:
- the digest chain now covers every byte of the file, padding included;
- page verification is tied to the bytes a reader actually holds, not to
  page numbers;
- reads that cross a page boundary have a defined return contract;
- required segments may be empty;
- verification results carry an explicit validation state;
- relocation masks are canonical byte intervals;
- the zlib implementation is part of the determinism contract.

FPK3 is a single-file, read-only runtime image of one FKB generation. Opening
it reads only the header, the directory, the page digest table and `META`, so
open cost grows with file size at 32 bytes per page, not with the number of
records. Readers look records up through typed fixed-width tables and integer
references without building JSON trees, and they verify the bytes they use,
page by page.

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

1. Open cost is O(segment directory + page digest table): 32 bytes per page,
   which is 0.2% of the file at 16 KiB pages. It does not depend on the
   number of records.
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
  - `TargetIx`, `ApplicabilityIx`, `TrustIx`, `ScopeIx`, `ClaimIx`, `DatasetIx`, `ImplRow` and `GroupIx` into their tables

  They are local to one file. Consumers **must not** persist them or compare them across files.
- SHA-256 digests are stored as 32 raw bytes.
- Strings are UTF-8 with no terminator; their lengths come from offset tables.
- A **row table** is a segment of `row_count` rows of `row_size` bytes each.
  - `row_size` is a power of two from 8 to 256.
  - Segments start on a page boundary, so a row never straddles a page.
- A segment's **extent** is its `stored_len` rounded up to a whole number of
  pages, with zero bytes after the stored data. Extents are contiguous, so
  every byte of the file belongs to exactly one of three regions:
  - the header;
  - the directory extent;
  - one segment's extent.
- Padding and reserved bytes are zero, and readers reject non-zero values.
- "Sorted" means strictly ascending with no duplicates, unless a section
  says otherwise. Integer tuples compare element by element. Bytes compare
  unsigned and lexicographically.
- "Sorted as `u32` tuples" means the tuple of every non-reserved `u32` word
  of the row, in field order, flag words and `pointer_width` included.
- **Interned tables** (`TARGETS`, `APPLICABILITY`, `TRUST`, `TRUST_SCOPES`,
  `CLAIMS`) hold only rows that something in the image refers to.

## 2. File layout

```text
+----------------------------------+ 0
| Header (128 bytes)               |
+----------------------------------+ 128
| Segment directory                | segment_count * 64 bytes, then zero
|                                  | padding up to the first page boundary
+----------------------------------+ directory extent ends on a page boundary
| Segment 0 (META)                 | each segment extent is whole pages
| Segment 1 (PAGE_DIGESTS)         |
| Hot segments (pools, tables,     |
|   indexes, payloads)             |
+----------------------------------+ total_file_size (a multiple of page_size)
```

Segments are ordered by `(segment_type, name)`. Segment type numbers are
assigned so that the tables most queries read come before `PAYLOADS` and
`ALIASES`, which keeps the hot working set physically contiguous.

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
| 24 | 8 | `total_file_size` | exact file length, a multiple of `page_size` |
| 32 | 8 | `entity_count` | rows in `ENTITIES`; less than `NONE` |
| 40 | 32 | `directory_sha256` | SHA-256 of the directory extent: bytes `[128, first segment offset)`, padding included |
| 72 | 32 | `page_table_sha256` | SHA-256 of the `PAGE_DIGESTS` segment's extent, padding included |
| 104 | 24 | `reserved` | zero |

The file's **root digest** is the SHA-256 of the 128 header bytes. It covers
every byte of the file:
- the header is the root digest's own input;
- the header commits to the directory extent and the `PAGE_DIGESTS` extent;
- `PAGE_DIGESTS` commits to every page of every other segment extent,
  trailing zero padding included (section 2.3).

There are no unhashed gaps. Release manifests bind FPK3 files by their root
digest (section 9).

### 2.2 Segment directory entry (64 bytes)

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 2 | `segment_type` | section 3 |
| 2 | 2 | `codec` | `0` raw, `1` zlib blocks, `2` reserved for zstd blocks |
| 4 | 4 | `segment_flags` | bit 0 `required`; other bits zero |
| 8 | 8 | `offset` | absolute, multiple of `page_size` |
| 16 | 8 | `stored_len` | bytes of data; may be 0 |
| 24 | 8 | `row_count` | row tables only, otherwise 0 |
| 32 | 4 | `row_size` | row tables only, otherwise 0 |
| 36 | 4 | `name` | `StrId` of the segment name for named segments (`KEY_INDEX`), otherwise `NONE` |
| 40 | 8 | `first_page` | index of this segment's first entry in `PAGE_DIGESTS` |
| 48 | 8 | `page_count` | `ceil(stored_len / page_size)`; 0 for `PAGE_DIGESTS` |
| 56 | 8 | `reserved` | zero |

Directory rules:

- The first segment starts where the directory extent ends.
- Each later segment starts exactly where the previous segment's extent
  ends.
- The last extent ends at `total_file_size`.
- An empty segment (`stored_len = 0`) has an empty extent. It takes the
  offset where the next extent starts and has no pages.
- Row tables must satisfy `row_count * row_size == stored_len`.
- Pages are numbered consecutively across segments in directory order.
- A reader must reject a segment type it does not know if that segment has
  `required` set. It may ignore an unknown optional segment.
- `first_page` is the number of pages in the segments before it, for every
  segment, `PAGE_DIGESTS` included.
- Every segment of version 1 has `required` set. `codec` is 1 for `PAYLOADS`
  and 0 for every other segment.
- The row tables are the segments with a row size in section 3. `META`,
  `STRINGS`, `LISTS` and `PAYLOADS` are not row tables and
  have `row_count = 0` and `row_size = 0`. `PAGE_DIGESTS` is a row table with
  one row per page.

All of these rules can be checked from the directory alone. The bytes of the
padding are covered by digests: the directory extent digest, the page table
digest, and each segment's last page.

### 2.3 Pages

A segment's extent is split into `page_size` pages, counted from the
segment's offset. Every page is a full `page_size` bytes, and the last page
includes the zero padding after the stored data. `PAGE_DIGESTS` holds one
32-byte SHA-256 per page, in page-number order. A page is the unit of
verification (section 8) and of I/O for a paging reader.

## 3. Segment types

| Type | Name | Kind | Use | Content |
|---:|---|---|---|---|
| 1 | `META` | raw JSON | hot (read at open) | section 4 |
| 2 | `PAGE_DIGESTS` | rows of 32 B | hot (read at open) | section 2.3 |
| 10 | `STRINGS` | pool | hot | section 5.1 |
| 11 | `DIGESTS` | rows of 32 B | hot | section 5.2 |
| 12 | `REFS` | rows of 16 B | hot | section 5.3 |
| 13 | `LISTS` | `u32` pool | hot | section 5.4 |
| 14 | `TARGETS` | rows of 32 B | hot | section 6.3 |
| 15 | `DATASETS` | rows of 16 B | hot | section 6.4 |
| 16 | `DIGEST_INDEX` | rows of 8 B | hot | section 5.5 |
| 20 | `ENTITIES` | rows of 128 B | hot | section 6.1 |
| 21 | `APPLICABILITY` | rows of 16 B | hot | section 6.2 |
| 22 | `TRUST` | rows of 16 B | hot | section 7 |
| 23 | `TRUST_SCOPES` | rows of 64 B | hot | section 7 |
| 24 | `CLAIMS` | rows of 32 B | hot | section 6.5 |
| 30 | `FUNCTION_IMPLS` | rows of 64 B | hot | section 10.1 |
| 31 | `RELOCATIONS` | rows of 8 B | hot | section 10.1 |
| 32 | `MASK_GROUPS` | rows of 32 B | hot | section 10.2 |
| 33 | `MASK_MEMBERS` | rows of 16 B | hot | section 10.2 |
| 34 | `MASK_INTERVALS` | rows of 8 B | hot | section 10.2 |
| 35 | `TYPE_LAYOUTS` | rows of 32 B | hot | section 10.3 |
| 40 | `KEY_INDEX` (named) | rows of 8 B | hot | section 11 |
| 50 | `PAYLOADS` | zlib blocks | warm | section 12 |
| 51 | `ALIASES` | rows of 16 B | warm | section 13 |

"Required" and "non-empty" are separate properties:
- **Required.** Every segment type in this table, and every `KEY_INDEX` that
  `META.indexes` declares, must be present with `required` set. Generations
  with no legacy IDs, no relocations, no semantic records or no types are
  normal.
- **Allowed to be empty.** Any of these segments may hold no data:
  - row tables may have `row_count = 0`;
  - an empty `STRINGS` is `count = 0` with `offsets = [0]`;
  - an empty `LISTS` is the single word `0`;
  - an empty `PAYLOADS` is `block_count = 0`.

  `stored_len` is therefore never 0 for `STRINGS`, `LISTS` or `PAYLOADS`.
- **Never empty.** Only `META`, and `PAGE_DIGESTS` in any file that has
  pages.

## 4. META

`META` is a JSON object, stored raw in the crate's canonical JSON profile
`fission-fkb-json/1` (a subset of JCS). It is at most 1 MiB and is the only
JSON a reader parses at open.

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
  "enums": {
    "domain": {"function": 1, "type": 2, "…": 0},
    "record_kind": {"function": {"definition": 1, "instance": 2, "implementation": 3}, "…": {}},
    "sharing": {"shared": 1, "build_scoped": 2}
  },
  "indexes": [{"name": "symbol.name", "key": "str", "value": "entity"}],
  "writer": {
    "name": "fission-kb/fpk3",
    "version": "0.1.0",
    "compressor": {"name": "miniz_oxide", "version": "0.9.1", "level": 9, "strategy": "default"},
    "page_size": 16384,
    "payload_block_target": 16384
  },
  "counts": {"entities": 1764, "strings": 2937, "digests": 15214, "…": 0}
}
```

`META` holds exactly these seven top-level keys:
- **`source`.** Ties the image to the canonical generation it was compiled
  from:
  - `generation_manifest_sha256` is the SHA-256 of the `generation.json`
    bytes;
  - `entity_index_sha256` and `alias_index_sha256` are copied from it;
  - `shards` lists each shard's `dataset_id` and `manifest_sha256`, sorted by
    `dataset_id`.
- **`enums`.** Must equal the table in section 4.1. A reader rejects a file
  whose `enums` differ from its compiled copy.
- **`indexes`.** Lists every `KEY_INDEX` segment in segment order, each with
  `name`, `key` and `value` (section 11).
- **`writer`.** Records the writer, its compressor (section 16) and the two
  layout parameters. `page_size` must equal the header's `page_size`.
- **`counts`.** Holds the row or item count of `entities`, `strings`,
  `digests`, `digest_index`, `refs`, `targets`, `datasets`, `applicability`,
  `trust`, `trust_scopes`, `claims`, `function_impls`, `relocations`,
  `mask_groups`, `type_layouts`, `aliases` and
  `payload_blocks`, each equal to the matching segment's count.

Shard rulesets are not repeated in `META`. The shard manifests carry them, and
`source` binds those manifests by digest.

**No cycle.** The generation manifest does not record the FPK3 digest. The
runtime archive manifest does (section 9).

### 4.1 Enumerations

The enum values are normative for format version 1. Record kinds come from
the envelope domain profiles (`schemas/common/domain-profiles.toml`) and are
numbered within their domain.

| Domain | `domain` | `record_kind` values |
|---|---:|---|
| `function` | 1 | `definition` 1, `instance` 2, `implementation` 3 |
| `type` | 2 | `structural` 1, `layout` 2 |
| `semantic` | 3 | `record` 1, `fact` 2 |
| `symbol` | 4 | `symbol` 1, `definition` 2, `instance` 3 |
| `library` | 5 | `package` 1, `variant` 2 |
| `compiler` | 6 | `compiler` 1, `build` 2 |
| `provenance` | 7 | `evidence` 1, `attestation` 2 |
| `runtime` | 8 | `plan` 1, `observation` 2 |
| `pattern` | 9 | `rule` 1, `validation` 2 |

`sharing` is `shared` 1 or `build_scoped` 2.

- A writer rejects a record whose `domain`, `record_kind` or `sharing` is
  missing or not in this table.
- **Adding a kind** appends a value here and to the reader's compiled copy.
  Older readers then reject the image instead of misreading it. It does not
  change `format_version`.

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

Rows of 32 bytes, each digest once. `DigestId` is the row index. The pool
holds every SHA-256 value the image refers to: code hashes, content, claim
and record digests, and the digest tails of references.

**Order.** Rows are sorted by `(owner, digest)`. A digest's owner is the
lowest `EntityIx` that refers to it. Digests that no entity refers to, such
as the shard manifest digests in `DATASETS`, come last. An entity refers to:
- the digests in its own `ENTITIES` columns;
- the digest tails of its `ref`, `library_ref`, `record_id`,
  `definition_ref`, `evidence_refs` and `attestation_refs`;
- the `scope_id` of each of its trust scopes, and the tails of that scope's
  `attestation_refs` and `conflict_refs`;
- the two digests of each of its claims, and the tails of the claim's
  `record_id` and `attestation_refs`;
- `code_sha256` and `normalized_code_sha256` of its `FUNCTION_IMPLS` row;
- `layout_sha256` and `structural_sha256` of its `TYPE_LAYOUTS` row.

`build_refs` are not included. A result for one entity then reads its digests
from adjacent rows, while a lookup by value goes through `DIGEST_INDEX`
(section 5.5).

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

**Pool contents.** Each pool holds exactly the values the image refers to:
- `REFS` holds every `entity_id` and every identifier a `RefIx` field or list
  refers to;
- `STRINGS` holds every string a `StrId` refers to, including the prefixes in
  `REFS` and the `KEY_INDEX` segment names;
- `DIGESTS` holds every digest a `DigestId` refers to, including the digest
  tails in `REFS`.

The rule does not parse the ID grammar, so ADR 0001's version-free IDs encode
just as today's IDs do. Rows are sorted by `(prefix, digest)` as `u32` pairs.
Looking up an ID by its text takes three searches (`STRINGS`,
`DIGEST_INDEX`, `REFS`); the result gives the `EntityIx` directly.

### 5.4 LISTS

`LISTS` is a pool of `u32` words:
- Word 0 is `0`, which is the empty list, so `ListId 0` always means empty.
- A list at word offset `w` is `words[w] = n` followed by `n` items.
- What the items reference (`StrId`, `RefIx`, `EntityIx`, `TargetIx`,
  `ScopeIx`, `DatasetIx`) is fixed by the field that points to the list.

Identical lists of the same item kind are stored once. Unless a field says
otherwise, items keep the order of the canonical JSON array they come from.

**Absent versus empty.** A list field is `NONE` in two tables, `APPLICABILITY`
and `TRUST_SCOPES`, when its key is absent from the source object. There an
absent key means "unconstrained" and a present list constrains matching, so
the two must stay distinct. Every other list field is `ListId 0` both for an
absent key and for an empty array, and the record in the JSONL keeps the exact
shape.

**Construction order.** Integer IDs are positions in sorted tables, and
some sort keys contain `ListId` values. A writer therefore builds the pools
in stages, so that every key it sorts by is already final:

1. `STRINGS`, the order of `ENTITIES` (which depends only on the records),
   then `DIGESTS` (which depends on that order), `REFS`, `DIGEST_INDEX`,
   `TARGETS` and `DATASETS`.
2. Lists of the item kinds `StrId`, `RefIx`, `TargetIx`, `EntityIx` and
   `DatasetIx`.
3. `APPLICABILITY` rows, which contain only stage-2 lists, then the lists of
   `ApplicabilityIx`.
4. `TRUST_SCOPES` rows, which contain only stage-2 lists, then the lists of
   `ScopeIx`, then `TRUST` rows.
5. `CLAIMS` rows, which contain only stage-1 references and stage-2 lists,
   then the lists of `ClaimIx`.

In `LISTS`, lists are laid out grouped by item kind in this order: `StrId`,
`RefIx`, `TargetIx`, `EntityIx`, `DatasetIx`, `ApplicabilityIx`, `ScopeIx`,
`ClaimIx`. Within each group they are in ascending lexicographic order of
their item sequences, compared item by item with a prefix first
(`[1] < [1, 2] < [2]`); the count word takes no part. An empty list is always
`ListId 0` and is never stored again. Word 0 belongs to no group. A list has
exactly one item kind; two fields of different item kinds never share a
`ListId`. Because a list's word offset depends only on the lists
placed before it, and those lists use only earlier-stage IDs, the layout has
no circular dependency.

### 5.5 DIGEST_INDEX

Rows of 8 bytes that find a digest by its value:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `head`: the first four bytes of the digest, read as a big-endian number |
| 4 | 4 | `digest` (`DigestId`) |

There is one row for each digest that a reader looks up by value, and no
other:
- the digest tail of every `REFS` row;
- every key of a `KEY_INDEX` whose key kind is `digest`.

Rows are sorted by digest value, compared bytewise over all 32 bytes, so
`head` never decreases. A reader searches by `head` and reads `DIGESTS` only
where heads are equal. Interpolation works well, because SHA-256 values are
uniform, but a reader must bound its steps: an image can hold digests that
are not.

### 5.6 Compressed blocks

`PAYLOADS` is block-compressed (`codec = 1`) with this layout:

```text
u64 block_count
block entries[block_count]   // 32 bytes each:
  u64 stored_offset          // relative to segment start
  u32 stored_len
  u32 raw_len
  u32 first_entity           // EntityIx
  u32 entity_count
  u64 reserved
compressed blocks...         // one zlib stream each
```

- **Layout:** the compressed blocks follow the block table back to back, in
  block order. Block 0 starts at `8 + 32 × block_count`, and the last block
  ends at `stored_len`. Block 0 starts at entity 0, each block has at least
  one entity and starts where the previous one ends, and the blocks together
  cover all `entity_count` entities.
- **Block size:** blocks are filled greedily with whole entities up to a
  target raw length from `META.writer`. An entity that does not fit in an
  empty block gets a block of its own. So every block with more than one
  entity has `raw_len ≤ target`, and every block after the first starts with
  an entity that did not fit in the previous block.
- **Limits:** the FPK2 expansion-ratio guard applies:
  `raw_len ≤ (stored_len + 64) × 1024`. A block's raw length is at most
  16 MiB.

## 6. Entities and shared descriptors

### 6.1 ENTITIES (128-byte rows)

**Order.** Rows are grouped so that the entities one query reads are close
together. Each entity has an **anchor**: the entity named by its
`payload.symbol_ref`, or otherwise the one named by its `payload.type_ref`,
if that entity is in the image; or otherwise the entity itself. A field that
is not a string counts as absent. Rows are sorted by
`(anchor's entity_id, own entity_id)`. IDs compare in their split form
(section 5.3): by prefix, then by digest, with "no digest" last.

The order depends on payloads, so `Deep` does not check it; the equivalence
check does (section 15).

Every field that a resolver result needs must be in hot segments; this rule
is stated in section 14.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `ref` (`RefIx` of `entity_id`) |
| 4 | 1 | `domain` (META enum) |
| 5 | 1 | `record_kind` (META enum) |
| 6 | 1 | `sharing` (META enum) |
| 7 | 1 | `flags`: bit 0 = `applicability_scopes` present; other bits zero |
| 8 | 4 | `language` (`StrId`, or `NONE`) |
| 12 | 4 | `library_ref` (`RefIx`, or `NONE`) |
| 16 | 4 | `applicability` (`ApplicabilityIx`, or `NONE` when the record has no `applicability`) |
| 20 | 4 | `applicability_scopes` (`ListId` of `ApplicabilityIx`; `0` when flag bit 0 is clear) |
| 24 | 4 | `trust` (`TrustIx`, or `NONE` when the record has none) |
| 28 | 4 | `dataset_ids` (`ListId` of `DatasetIx`) |
| 32 | 4 | `content_sha256` (`DigestId`, or `NONE` when the record has none) |
| 36 | 4 | `claim_sha256` (`DigestId`, or `NONE`) |
| 40 | 4 | `record_sha256` (`DigestId`, or `NONE`) |
| 44 | 4 | `evidence_refs` (`ListId` of `RefIx`) |
| 48 | 4 | `attestation_refs` (`ListId` of `RefIx`) |
| 52 | 4 | `legacy_ids` (`ListId` of `StrId`) |
| 56 | 4 | `typed_row` (row in the record kind's typed table, `FUNCTION_IMPLS` or `TYPE_LAYOUTS`; `NONE` if the kind has none) |
| 60 | 4 | `schema` (`StrId`, or `NONE` when the record has none) |
| 64 | 4 | `record_id` (`RefIx`, or `NONE` when the record has none) |
| 68 | 4 | `dataset_id` (`DatasetIx`, or `NONE` when the record has none) |
| 72 | 4 | `claims` (`ListId` of `ClaimIx`; section 6.5) |
| 76 | 4 | `canonical_name` (`StrId`, or `NONE`) |
| 80 | 4 | `mangled` (`StrId`, or `NONE`) |
| 84 | 4 | `definition_ref` (`RefIx`, or `NONE`) |
| 88 | 4 | `kind` (`StrId`, or `NONE`) |
| 92 | 4 | `payload_block` (block in `PAYLOADS`, or `NONE` when the payload is empty) |
| 96 | 4 | `qualified_name` (`StrId`, or `NONE`) |
| 100 | 4 | `names` (`ListId` of `StrId`) |
| 104 | 24 | reserved |

**Projection from the canonical record.** Each column up to offset 72 comes
from the top-level field of the same name:
- **Type checks.** A field that is present must have the JSON type its column
  expects (string, digest string of 64 lowercase hex characters, array of
  strings, object). The writer rejects any other value, `null` included.
- **Required fields.** `entity_id`, `domain`, `record_kind` and `sharing` are
  required, with the enum values of section 4.1.
- **Optional scalars.** `language`, `schema`, `library_ref`, `record_id`,
  `dataset_id`, `trust`, `applicability`, `content_sha256`, `claim_sha256` and
  `record_sha256` are `NONE` when absent.
- **Lists.** `dataset_ids`, `evidence_refs`, `attestation_refs` and
  `legacy_ids` are `ListId 0` when absent (section 5.4).
- **Datasets.** Every `dataset_id` and `dataset_ids` entry must name a row in
  `DATASETS`.
- **Typed rows.** `typed_row` is the `FUNCTION_IMPLS` row for
  `function`/`implementation` records, the `TYPE_LAYOUTS` row for
  `type`/`layout` records and `NONE` for every other kind.
- **Applicability.** `applicability` and every `applicability_scopes` entry
  are applicability objects (section 6.2).

**Payload columns.** `canonical_name`, `mangled`, `definition_ref` and `kind`
copy the `payload` field of the same name for every record kind. They are
`NONE` when that field is absent or not a string. With them, a function
query and the scan of `resolve_aggregates` read no payload.

`qualified_name` and `names` are set for `type`/`structural` records only; for
every other kind they are `NONE` and `0`.
- `qualified_name` copies `payload.qualified_name`, or is `NONE` when that is
  absent or not a string.
- `names` lists the strings of `payload.names` in their order. Items that are
  not strings are left out. It is `0` when the field is absent or not an array.

**Target filtering** keeps today's semantics:
- if flag bit 0 is set, an entity matches when any of its
  `applicability_scopes` matches, and an empty list matches nothing;
- otherwise it matches when `applicability` matches;
- if `applicability` is `NONE`, it matches nothing.

`NONE` and an empty list are both kept distinct from a present value, so the
record's original shape can be recovered exactly. Fields that no resolver
result uses are not in the image (section 14), for example
`fact_attestation_refs` on members.

### 6.2 APPLICABILITY (16-byte rows, interned)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `languages` (`ListId` of `StrId`) |
| 4 | 4 | `targets` (`ListId` of `TargetIx`) |
| 8 | 4 | `build_refs` (`ListId` of `EntityIx`) |
| 12 | 4 | `conditions` (`ListId` of `StrId`) |

Rows are sorted as `u32` tuples.

An applicability object may contain only these four keys. Each list field is
`NONE` when its key is absent (section 5.4):
- `languages` and `conditions` are arrays of strings;
- `targets` is an array of target objects (section 6.3);
- `build_refs` is an array of entity IDs. Each must name an entity in the
  image; the writer rejects a dangling build reference.

### 6.3 TARGETS (32-byte rows, interned)

The fields are `architecture`, `os`, `binary_format`, `abi_ref`, `data_model`
and `endianness`, all `StrId`, followed by `pointer_width` (`u32`) and a
reserved `u32`. Rows are sorted as tuples. A reader resolves the consumer's
target context to `TargetIx` values once, so target matching is an integer
comparison.

A target object has exactly these seven keys and must pass the same
validation as a consumer target context (`TargetContext::validate`). The
writer rejects any other target object.

### 6.4 DATASETS (16-byte rows)

The fields are `dataset_id` (`StrId`), `manifest_sha256` (`DigestId`),
`locator` (`StrId`) and a reserved word. Rows are sorted by `dataset_id`.
There is one row per shard in `generation.json`. `locator` is the canonical
JSON (JCS) of the shard's `locator` object.

### 6.5 CLAIMS (32-byte rows)

Claims hold the per-claim provenance that resolver results return. A claim
comes from `projection.claims` for shared entities and from `members` for
build-scoped ones. Each row is stored faithfully, with absent fields as
`NONE`:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `dataset_id` (`DatasetIx`, or `NONE`; the writer rejects a dataset that is not in `DATASETS`) |
| 4 | 4 | `record_id` (`RefIx`, or `NONE`) |
| 8 | 4 | `claim_sha256` (`DigestId`, or `NONE`) |
| 12 | 4 | `record_sha256` (`DigestId`, or `NONE`) |
| 16 | 4 | `attestation_refs` (`ListId` of `RefIx`) |
| 20 | 4 | flags: bit 0 = `attestation_refs` present; other bits zero. `attestation_refs` is `0` when the bit is clear |
| 24 | 8 | reserved |

- **Source array.** A `shared` entity's claims are `projection.claims`, and
  there are none when `projection` is absent or `null`. A `build_scoped`
  entity's claims are `members`. Each claim is an object. Its `dataset_id`,
  `record_id`, `claim_sha256`, `record_sha256` and `attestation_refs` become
  the row. Any other key, for example `fact_attestation_refs`, is not in the
  image.
- **Order and identity.** Rows are interned and sorted as `u32` tuples. An
  entity's `claims` list holds its claims in the order of the source array.
- **Readers.** A reader applies the same fallbacks as today's resolver: a
  missing claim field falls back to the entity's own field, and an entity with
  no claims gets one claim built from the entity. The shard manifest digest
  comes from `DATASETS`.
- **Writers.** The writer stores the source data as it is. It does not
  pre-apply these fallbacks.

## 7. Trust

`TRUST` holds 16-byte rows, interned: `origin` (`StrId`), `derivation`
(`StrId`), `scopes` (`ListId` of `ScopeIx`) and a reserved word. Rows are
sorted as `u32` tuples of `(origin, derivation, scopes)`.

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

Rows are sorted as `u32` tuples over offsets 0–35 in field order. The lists
these rows refer to are built in stage 2, so the order is final before
`ScopeIx` values are assigned (section 5.4).

**Projection.**
- **Trust object.** It may contain only `origin`, `derivation` and `scopes`.
  `origin` and `derivation` are `NONE` when absent. `scopes` lists the scopes
  in source order and is `ListId 0` when absent.
- **Scope object.** It may contain only the nine fields of the row:
  - `verification` and `consumer_policy` are `NONE` when absent;
  - `scope_id` is a digest, `NONE` when absent;
  - the six list fields are `NONE` when absent (section 5.4);
  - `languages`, `targets`, `build_refs` and `conditions` follow the
    applicability rules (section 6.2).
- **Other keys.** The writer rejects any other key in a trust or scope
  object, so trust evaluation over the hot tables cannot silently lose a
  constraint.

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
  header --commits--> directory extent, PAGE_DIGESTS extent
    PAGE_DIGESTS --commits--> every page of every other segment extent
```

Every byte of the file is on this chain (section 2.1).

The installer's `file_sha256` check (section 9) is a separate, whole-file
check made once, at install time. Readers rely on the root digest.

### 8.2 Opening a file

1. Read the 128-byte header and check magic, version, sizes, flags and the
   reserved bytes.
2. Compute the root digest. If the caller supplied an expected root, compare
   the two.
3. Read the directory extent, check `directory_sha256`, and check every
   directory rule (section 2.2), including that the directory padding is
   zero.
4. Read the `PAGE_DIGESTS` extent and check `page_table_sha256` and the page
   counts.
5. Read and verify `META`'s pages. Parse `META` and check its enums against
   the reader's registry.

Steps 1–5 read about `page_size × 2 + 32 × pages` bytes plus `META`.

The FKB-PERF-05 reader also reads, at open, the `STRINGS` pages that hold the
`KEY_INDEX` names (to check them against `META.indexes`) and the first pages
of `STRINGS` and `PAYLOADS` (for their counts). That is three
verified pages on zlib and seven at 10k
([results](FKB_PERF_05_READER.md)). `PagedFile` serves these steps from one
read of the first 1 MiB where they fit
([results](FKB_PERF_06_COLD_START.md)).

### 8.3 Page verification is tied to the bytes a reader holds

Whether a page is "verified" is a property of a specific buffer of bytes the
reader holds, not of a page number. The rule differs by byte source
(section 17):

| Source | Rule |
|---|---|
| `Bytes` (immutable owned buffer) | A page is verified the first time it is read. A per-file bitset may then skip re-verification, because the buffer cannot change |
| `PagedFile` | Every page read from disk is verified before its first use. A page read ahead may wait in the cache unverified, but it carries that state and is never returned before its digest matches. A cached page stays verified for as long as it is cached. After eviction, the page must be read **and verified** again. No page-number bitset may outlive the buffer it describes |
| `Mmap` | Same as `Bytes`, but only under the immutability contract in section 17. This contract cannot be enforced against other processes that can write the file, so `Mmap` is opt-in and documented as trusting the local filesystem after first touch |

### 8.4 Verification modes and validation state

| Mode | Work |
|---|---|
| `Lazy` (default) | Open as in 8.2, then verify each page when it is used (8.3) |
| `Full` | `Lazy`, then verify every page at open in a single pass |
| `Deep` | `Full`, plus every structural invariant: sort orders, every reference in range, list bounds, UTF-8, `row_size` rules, the empty-segment forms, block decompression and expansion limits, `typed_row` and `ENTITIES` consistency, index ordering |

Integrity, structural validity and authenticity are different properties.
Every opened image carries a **validation state**:

```rust
enum ValidationState {
    /// Digests not checked against an expected root, structure not checked.
    Unverified,
    /// Self-consistent: digest chain intact and Deep validation passed.
    /// Proves nothing about who produced the file.
    StructurallyValid,
    /// The root digest equals the root pinned by a release manifest that the
    /// installer verified, and that release passed Deep validation and the
    /// equivalence check (section 15).
    ReleaseAuthenticated,
}
```

- **With an expected root from a verified manifest:** the reader opens in
  `Lazy` (or `Full`) mode and the state is `ReleaseAuthenticated`. Structural
  invariants are not re-checked; the pinned release already passed `Deep`.
- **Without an expected root:** the reader must run `Deep`, and the state is
  at most `StructurallyValid`. Anyone can produce a self-consistent file with
  its own digests, so `Deep` alone is not authentication.
- **Exposing the state:** the resolver reports the state with its results.
  The FKB-PERF-05 resolver holds one image and reports its state once,
  through `KnowledgeResolver::validation_state()`.
- **`Unverified` is not produced by open.** An image is opened either with
  a pinned root or after `Deep`, so the reader's `ValidationState` has the
  two other variants and is `#[non_exhaustive]`.
- **Effect on trust:** consumers must not treat knowledge from an image below
  `ReleaseAuthenticated` as analysis-usable unless the user opts in, for
  example for a locally built development generation. This sits on top of the
  per-entity trust policy (section 7) and never raises it.

### 8.5 Failure behaviour

A corrupt file must never cause undefined behaviour or a panic, in any mode
or state:
- every access is bounds-checked;
- every violation is a typed format error (`Fpk3Error`);
- a page whose digest does not match is never returned.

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
payload's order. Rows store their relocations in row order, so
`relocs_start` is the sum of `relocs_count` over earlier rows.

**Projection from `payload`:**
- **Size.** `size` is required and must fit in `u32`.
- **References.** `instance` and `symbol` are the entities named by
  `instance_ref` and `symbol_ref`. `build` is the single entry of
  `applicability.build_refs`. `instance` and `symbol` are `NONE` when the
  field is absent or does not name an entity in the image. `build` is `NONE`
  when `build_refs` does not have exactly one entry; a dangling build
  reference is already rejected (section 6.2).
- **Digests.** `code_sha256` and `normalized_code_sha256` are `NONE` when
  absent.
- **Location.** `object`, `binding` and `source.file` are `NONE` when absent.
  `address` and `source.line` are 0 when absent. `PAYLOADS` stays the
  authority for these fields.
- **Relocations.** `relocations` must be absent or an array of objects. Each
  object has exactly `offset` (`u32`), `width` (1 to 255) and `type` (`u16`).
  The writer rejects any other relocation list, and any mask that extends
  past `size` (section 10.2).
  Offset and width name the bytes that are zeroed, which a writer may make
  wider than the relocated field: names-only images from ELF libraries cover
  every byte that a linker may rewrite ([names from ELF](FKB_NAMES_ELF.md)).
- **Mask group.** `mask_group` is `NONE` when `relocations` or
  `normalized_code_sha256` is absent. Such an implementation can match by
  its raw hash only, as in the in-memory resolver. Otherwise its
  `(size, mask)` group lists it as a member; an empty mask is a group with no
  intervals.

### 10.2 Relocation-mask groups: byte identification

Today `normalized_code_sha256` is the SHA-256 of the code bytes with every
relocation's `[offset, offset + width)` set to zero.

- **What a mask is:** an implementation's **mask** is the canonical set of
  byte intervals that normalization zeroes:
  1. take every relocation's `[offset, offset + width)`;
  2. sort the intervals;
  3. merge any that overlap or touch;
  4. store the result as disjoint, non-adjacent intervals in ascending order.

  Two implementations with the same `size` and the same mask normalize any
  input identically, even if their relocation lists differ: they may
  overlap, repeat, or use different widths. The writer must reject a mask
  that extends past `size`.
- **What a group is:** a mask group is one `(size, mask)` pair.

| Table | Row | Content |
|---|---|---|
| `MASK_GROUPS` | 32 B | `size u32`, `intervals_start u32`, `intervals_count u32`, `members_start u32`, `members_count u32`, `sampled u32` (0 or 1), 8 reserved bytes; sorted by `(size, mask)` with the mask compared as a sequence of `(start, len)` |
| `MASK_INTERVALS` | 8 B | `start u32`, `len u32`; each group's intervals are contiguous and ascending |
| `MASK_MEMBERS` | 16 B | `sample [u8; 8]`, `normalized_code_sha256 DigestId`, `impl ImplRow`; contiguous per group, sorted by `(sample, DigestId, ImplRow)` within each group, with the sample compared as bytes |

Groups store their intervals and members in group order, so
`intervals_start` and `members_start` are the sums of the counts over earlier
groups, and every group has at least one member.

**Samples.** The sample of code under a mask is eight of the bytes that the
mask leaves. With `k` such bytes in ascending order, numbered from 0:
- if `k > 8`, sample byte `i` is number `floor((2i + 1) * k / 16)`, for `i`
  from 0 to 7;
- otherwise it is all `k` bytes, followed by zeros.

A linked copy of a function has the same sample as the object file. An image
holds no code, so the sample comes from the record's
`payload.normalized_code_sample`, 16 lowercase hex digits that the extractor
computed from the code.
- A group is `sampled` when every member's payload has the field. Otherwise all
  of its samples are zero.
- Two members with the same digest must have the same sample.

Identifying input bytes `b` of length `n`:

1. Hash `b` once, find the digest through `DIGEST_INDEX`, then look it up in the
   `function.code_sha256` index (section 11). This finds raw hits.
2. Find the groups with `size == n` by binary search on `MASK_GROUPS`. For
   each group:
   - compute the sample of `b` under the group's mask, or take zeros if the group
     is not sampled, and find the members with that sample by binary search;
   - if there are none, go on to the next group: no member can match;
   - otherwise zero the group's intervals in a scratch copy of `b`, hash it once,
     and look the digest up among the members found.

**Too little code.** Short functions, such as one that returns a constant or
calls through to another, occur in unrelated libraries. A resolver returns a
match for input bytes only when the implementation has at least 8 bytes, or, if
its mask covers any, at least 32 bytes outside it. An implementation without a
mask group has an empty mask. This filters the matches found above; the image
holds nothing about it ([measurements](FKB_IDENTIFICATION_LIMITS.md)).

**Cost.** Let `C_n` be the number of candidates of size `n` and `M_n` the
number of distinct masks among them.
- Today's resolver does `O(C_n · n)` hashing work.
- Mask groups without samples do `O((1 + M_n) · n)`, plus `O(log N)` searches
  and the cost of returning matches. Across 159 real static libraries, `M_n`
  [grows almost in proportion to the corpus](FKB_PERF_08_SCALE.md#identification-by-bytes-and-m_n)
  and is about half of `C_n`.
- With samples, each of the `M_n` groups costs one sample and one search, and only
  groups with a member of the same sample cost a hash. On the same libraries that
  is 1.9 hashes per lookup instead of 94, whatever the size of the corpus.

Matching semantics are unchanged: a raw hash is never compared with a
normalized one.

### 10.3 TYPE_LAYOUTS (32-byte rows)

One row for each `type`/`layout` entity, sorted by `entity`.
`ENTITIES.typed_row` points back to the row.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `entity` (`EntityIx`) |
| 4 | 4 | `type` (`EntityIx` named by `payload.type_ref`, or `NONE` when the image has no such entity) |
| 8 | 4 | `detail` (`StrId`) |
| 12 | 4 | `layout_sha256` (`DigestId`, or `NONE` when the payload has none) |
| 16 | 4 | `structural_sha256` (`DigestId`, or `NONE` when the payload has none) |
| 20 | 12 | reserved |

`detail` is a canonical JSON object (JCS) with the fields of the payload that a
type or prototype result returns: `enumerators`, `fields`, `layout`,
`parameters`, `return_type`, `return_type_canonical`, `underlying_type` and
`variadic`. It holds those that the payload has, with their values unchanged,
and no others; it is `{}` when the payload has none of them.

Layouts of the same type in different builds often have the same detail, and
`STRINGS` stores it once. The digests stay in columns because they would make
almost every detail distinct.

The writer rejects a `layout_sha256` or `structural_sha256` that is present but
is not a digest string.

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
does not change the format version. As with the enums of section 4.1,
`META.indexes` must equal the reader's compiled list, so an older reader
rejects an image with an index it does not know instead of ignoring it.

Every index in this table is present, even when it is empty. The entries
mirror `ResolverIndex::build`:
- **`function.code_sha256`, `function.normalized_code_sha256`.** One entry
  per `FUNCTION_IMPLS` row whose digest is not `NONE`.
- **`entity.kind`.** One entry per entity.
- **`type.name`.** For each `type`/`structural` entity, one entry per
  distinct string in `payload.names` plus `payload.qualified_name` when it is
  a non-empty string. Entries that are not strings are skipped.
- **`type.layout_by_type`.** For each `type`/`layout` entity whose
  `payload.type_ref` names an entity in the image, keyed by that entity. It
  follows from `TYPE_LAYOUTS`, so `Deep` checks it.
- **`symbol.name`.** For each `symbol`/`symbol` entity with a string
  `payload.canonical_name`.
- **`semantic.symbol`.** For each `semantic`/`record` entity with a string
  `payload.symbol`.

## 12. PAYLOADS

The segment holds each entity's `payload` field as canonical compact JSON
(JCS), in `EntityIx` order, in the compressed blocks of section 5.6. The fill
target is `writer.payload_block_target`. Decompressed, a block is:

```text
u32 ends[entity_count + 1]   // ends[0] == 0, not decreasing
u8  bytes[ends[entity_count]]
```

- The payload of the block's entity `i` is `bytes[ends[i] .. ends[i + 1]]`.
- `raw_len` is the length of both parts, so an entity adds 4 bytes plus its
  payload to the fill, and an empty block counts as 4 bytes.
- An entity with no `payload` field has a zero-length payload.
- `ENTITIES.payload_block` names the block, so a reader does not search the
  block table.

Function and type queries do not read this segment. It serves the domains
without typed tables:
- SemanticDB facts, including per-fact trust and scope;
- symbol, library, compiler, runtime and pattern details.

It holds the payloads of functions and types too, so that every entity's
payload can be read the same way.

A query parses **only the payloads of the entities it returns**, at query
time. That costs microseconds per entity instead of the whole generation at
open. A reader keeps a bounded cache of decompressed blocks (section 17).

A typed table for SemanticDB may be added later, guided by measurements.

## 13. ALIASES (16-byte rows)

The fields are `dataset` (`StrId`), `legacy_id` (`StrId`), `entity`
(`EntityIx`) and a reserved word. Rows are sorted by `(dataset, legacy_id)`.
`dataset` must name a `DATASETS` row.
Together they hold exactly the alias index the generation manifest commits to
(`alias_index_sha256`).

## 14. Hot coverage rule

An image holds what queries need and nothing else. The canonical records stay in
`generation-entities.jsonl`, which `META.source` binds by digest
(`entity_index_sha256`).

- Resolver query results must be computable from the image alone, including
  their `KnowledgeProvenance`, claims, trust and target context.
- A field enters the image when some query result needs it. A tool that needs
  any other field reads the JSONL.
- The differential test (section 17) compares complete results, provenance
  included, against the current backend, so a missing field fails the test.

Up to revision 6 the image also held every record as text, in `COLD_RECORDS`
(segment type 60). No query read it. Type 60 is not reused.

## 15. Build-time validation and equivalence

The release pipeline (`cargo xtask validate --release`) must, for every FPK3
image:

1. run `Deep` verification;
2. read `generation-entities.jsonl` from the generation that `META.source`
   names. Check that its SHA-256 equals `files.entities.sha256`, its JCS digest
   equals `entity_index_sha256`, and its records are exactly the entities of the
   image;
3. re-derive every stored field from each record's canonical JSON and compare it
   with the stored rows and pools:
   - the `ENTITIES` columns, applicability and applicability scopes, trust,
     `CLAIMS`, `FUNCTION_IMPLS`, relocations,
     mask groups, `TYPE_LAYOUTS`, every `KEY_INDEX`, the `ENTITIES` order and
     the `PAYLOADS` bytes;
   - so the typed tables are checked projections of the canonical records,
     never an independent source;
4. run the cross-shard checks that `VerifiedGeneration::load` runs today on
   every open, once, against the shard JSONL and FPK2 artifacts. These cover
   entity-set equality, shared-claim and build-scoped digest matches, and
   alias membership. Record the shard manifest digests in META `source`.

**Implementations.** The writer and the `Deep` validator both live in the
`fission-kb` crate:
- the writer sits behind the `writer` cargo feature, so consumers that only
  read do not compile it;
- the `fpk3` binary runs both.

Revision 2 planned a Python writer, so that a second language would catch
format bugs that a shared encoder and decoder would agree on. The Rust design
keeps that protection in three other ways:
- **No shared layout code.** The writer and the validator share no layout
  code or constants, only this text. A wrong offset or sort order in one is
  caught by the other.
- **Golden vectors.** Bytes are written out by hand from this text and pin
  the layout of a small image.
- **Python records.** The equivalence check compares against the records and
  digests that the Python pipeline produced.

Writing in Rust also lets the writer reuse `VerifiedGeneration::load` for
step 4, and pins the compressor in the crate manifest (section 16).

## 16. Deterministic writer rules

Given the same canonical generation, kind registry, writer version and the
parameters `page_size` and `payload_block_target`, the writer must produce
byte-identical output:

- pools and interned tables are sorted as specified, and lists use the order
  in section 5.4;
- segments are ordered by `(segment_type, name)`, every segment starts on a
  page boundary, and padding is zero;
- zlib blocks use level 9 with the default wrapper, as in FPK2;
- the image contains no timestamps, host data or absolute paths.

**Compression is not reproducible on its own.** Two zlib implementations
can compress the same input to different bytes at the same level (for
example, zlib versus zlib-ng), and so can two versions of one implementation.
The determinism contract therefore also covers the compression library:
- `META.writer.compressor` records the compressor's name and version, its
  level and its strategy;
- the reference writer calls the pure-Rust `miniz_oxide` directly, not
  through `flate2`, whose backend a dependent crate can switch with a
  feature. The crate manifest pins `miniz_oxide` to an exact version, so
  every build of the writer, including one inside another crate's lockfile,
  uses the recorded compressor on every platform. A test checks that the
  recorded version matches the pin;
- byte-identical output is promised only for the same compressor name and
  version;
- reproducing a release with another compressor may produce a different
  root digest, but never different content. The equivalence check
  (section 15) compares decompressed bytes, so correctness does not depend on
  the compressor.

The reference writer is `fission-kb`'s `fpk3` module (feature `writer`).
`page_size` defaults to 16,384 (65,536 before FKB-PERF-06, which
[measured the choice](FKB_PERF_06_QUERIES.md)); tests may use 4,096.
`payload_block_target` defaults to 16,384 raw bytes
([measured](FKB_PERF_07_LAYOUT.md)).

## 17. Reader contract

- **Public API.** The consumer-facing API (`KnowledgeResolver` and its query
  methods) stays the same. FPK3 is a new backend, and query results must be
  identical to the JSONL and FPK2 backend for the same generation. A
  differential test enforces this over every query, comparing the full
  results: provenance, claims, trust decisions and the per-fact trust of
  SemanticDB facts.
- **Byte sources.** The core reader works on an abstract page source:

  | Source | `unsafe` | Copying | Use |
  |---|---|---|---|
  | `Bytes` (owned buffer) | none | zero-copy | tests and small images |
  | `PagedFile` (positional reads via `FileExt::read_exact_at` / `seek_read`, bounded page cache, verified on first use) | none | one copy per page, amortized | default |
  | `Mmap` (cargo feature `mmap`) | one isolated module | zero-copy | large images |

  - **What `Mmap` assumes.** The file sits in an immutable, atomically
    activated generation directory and is opened read-only.
  - **What that does not cover.** It does not stop another process that has
    write access from modifying or truncating the file. With `Mmap`, a page
    verified at first touch is trusted for the lifetime of the mapping. That
    is why `Mmap` is off by default and opt-in.
  - **Lint change.** The crate lint changes from `unsafe_code = "forbid"` to
    `"deny"`, with a single `#[allow(unsafe_code)]` module that documents the
    contract.
  - **When to add it.** The change is made only when `Mmap` lands
    (FKB-PERF-06), and only if measurements justify it.
- **Read spans.** Fixed-width rows never cross a page boundary, but
  variable-length items can (strings, lists, payloads). Accessors therefore
  return a span instead of always borrowing:

  ```rust
  enum ReadSpan<'a> {
      /// Contiguous bytes in an immutable source (`Bytes`, `Mmap`).
      Borrowed(&'a [u8]),
      /// Bytes inside one cached page; holds a reference-counted handle,
      /// so evicting the page from the cache cannot invalidate the span.
      Pinned(PageSlice),
      /// An item that crosses page boundaries in `PagedFile`, copied from
      /// verified pages.
      Owned(Vec<u8>),
  }
  ```

  - **Where copies happen.** Zero-copy is the fast path: always for `Bytes` and
    `Mmap`, and within a single page for `PagedFile`. Copying is the fallback
    only for cross-page items in `PagedFile`.
  - **Strings.** String accessors return the same three forms over `str` after
    a UTF-8 check. `Deep` validates every string; `Lazy` checks a string when it
    is read.
- **No per-record allocation on hot paths.** Rows are read through checked
  `from_le_bytes` accessors. The only allocation is the `Owned` fallback
  above.
- **Memory.** After open, retained memory is:
  - the directory, the page table and `META`;
  - for `Bytes` and `Mmap` only, the verified-page bitset;
  - bounded caches: verified pages, decompressed payload blocks (8 MiB by
    default), validated applicability and trust scopes, and the first steps of
    string searches (at most 1,023 strings).

  The page table and the bitset grow with file size (32 bytes and 1 bit per
  page). Nothing grows with the entity count.
- **Concurrency.** Readers are `Send + Sync`. Page verification is idempotent,
  so two threads verifying the same page is harmless.
- **Default limits** (configurable):
  - file ≤ 64 GiB;
  - segments ≤ 1,024;
  - each pool ≤ `u32` indexes;
  - a single string or decompressed block ≤ 16 MiB.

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

## 19. Expected effect and measurements

These were estimates until [FKB-PERF-08](FKB_PERF_08_SCALE.md) measured them on
images of up to a million implementations.

**Open cost**
- With `Lazy` verification, open reads the header, directory, page table and
  `META`. At 16 KiB pages the page table is 32 bytes per page: about 2 MB
  for a 1 GiB image and 128 MiB for 64 GiB. At 4 KiB pages it is four times
  larger, which is why 4 KiB pages are for tests and small images. A very
  large image can use 64 KiB pages.
- The baseline at 60k implementations was 50 s and 10.2 GiB of retained heap.
- The target is milliseconds and a retained heap independent of the number of
  entities.
- Measured: 2.4 ms cold and 12 MiB of resident memory at 60k; 11.4 ms and 39 MiB
  at a million (6.4 GiB image, with raw records). What grows is the page table,
  which is 42% smaller since revision 7.

**Image size**

Estimates from the zlib pool statistics in section 0:
- hot core (pools, entities, trust, function tables, indexes): about 1–2 MB;
- `PAYLOADS`: about 3.5 MB raw.

For comparison, the open path reads 25 MB today.

Measured: 2.05 MB for zlib, with `PAYLOADS` compressed since revision 4, and
[4.0 KB per implementation](FKB_PERF_08_SIZE.md) in synthetic images.

**Byte identification**
- Cost is `1 + M_n` hashes per lookup, plus binary searches (section 10.2).
- The baseline was 579 µs per miss at 60k, growing linearly with `C_n`.
- The target is cost that follows `M_n`. For example, 5,000 candidates that
  share 50 masks would need 51 hashes instead of 5,000. That is a reduction
  in hash count, not a measured speed-up.
- Measured: with almost no shared masks, a miss took 108 µs at 100k
  implementations and 16.5 ms at a million. Samples (revision 6) bring that to
  12 µs and 0.11 ms.

## 20. Decisions and open questions

The first design review recommended these decisions for version 1:

| Topic | Decision for version 1 |
|---|---|
| Page digest | SHA-256. Revisit only if measurements show hashing is a bottleneck. `sha2` 0.11 uses hardware SHA where the CPU has it |
| `PAYLOADS` codec | zlib in 16 KiB blocks since revision 4; it was raw before |
| Raw records | Not in the image since revision 7; they ship as JSONL in the metadata archive ([ADR 0002](adr/0002-fpk3-distribution.md)) |
| `REFS` lookup | Binary search, with interpolation in `DIGEST_INDEX`; add a minimal perfect hash only if profiling shows lookup is a bottleneck |
| Typed tables beyond FunctionDB | `TYPE_LAYOUTS` since revision 5, after profiling type queries; SemanticDB only after query profiling in Fission |
| Layered or delta generations | Deferred to format version 2 |
| `Mmap` | Off by default |
| Byte order | Little-endian only |
| Integer references | `u32` |
| Page digest scaling | One flat table at 16 KiB pages; a hierarchical or Merkle table only if images reach hundreds of GiB |

Still open:

1. **`PAYLOADS` codec.** Is zstd worth a second decoder? On Windows it would
   have to be a pure-Rust one.

## 21. Implementation plan

| Step | Work | Depends on |
|---|---|---|
| FKB-PERF-02 | Mask groups on the current in-memory resolver. Done: [results](FKB_PERF_02_MASK_GROUPS.md) | none; can land first and proves section 10.2 |
| FKB-PERF-04 | Done: [results](FKB_PERF_04_WRITER.md). Rust writer (feature `writer`), independent `Deep` validator and equivalence check on zlib; a fuzzing corpus for the `Deep` validator covering integer overflow, out-of-range offsets and references, broken sort orders, compression bombs and truncated extents | this spec accepted |
| FKB-PERF-05 | Done: [results](FKB_PERF_05_READER.md). Rust reader with `Bytes` and `PagedFile` sources; FPK3 resolver backend; differential test against the current backend | PERF-04 |
| FKB-PERF-06 | Done: [results](FKB_PERF_06_QUERIES.md). Column reads instead of rebuilt records, 16 KiB pages, cheaper page misses, [read-ahead from a cold start](FKB_PERF_06_COLD_START.md). `Mmap`, row reordering and a cold LRU were not needed | PERF-05 |
| FKB-PERF-07 | Layout and `PAYLOADS` compression done: [results](FKB_PERF_07_LAYOUT.md). Type queries without payloads done: [results](FKB_PERF_07_TYPES.md). The zstd comparison is still open | PERF-05 |
| FKB-PERF-08 | Done: [results](FKB_PERF_08_SCALE.md) at 10k, 60k, 100k and 1M: cold and warm lookups, RSS, page faults, p99 latency and the `M_n` distribution. Byte identification did not scale with real masks; [samples in `MASK_MEMBERS`](FKB_PERF_08_SAMPLES.md) fix it. Images are [42% smaller](FKB_PERF_08_SIZE.md) without raw records | PERF-05 |
| FKB-PERF-09 | Fission reads images: [results](FKB_PERF_09_FISSION.md). The FreshBench A/B found no change in output: its sample has no zlib code | PERF-08 |

The old FKB-PERF-01 (lazy generation reader) is folded into PERF-05. Moving
cross-verification to build time (section 15) removes most of what it would
have optimized.
