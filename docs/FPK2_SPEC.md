# FPK2 format specification (normative)

Status: Phase 0 specification, format version `1`. Reference implementation:
`rust/fission-data/src/kb/fpk2.rs` (writer) and `rust/fission-kb/src/fpk2.rs`
(reader). FPK1 (`tools/fpk.py`, `tools/fpk_pack.py`) is unchanged and
remains the legacy container.

FPK2 is the FKB v2 runtime container. It stores one domain table as an ordered
row table plus one or more named lookup indexes over those rows. It is designed
for deterministic byte output, lazy index loading, block-level random access
for point lookups, and strict integrity validation. It does not replace JSONL
as the canonical interchange format; every row must decode byte-for-byte to its
canonical JSONL record.

## 1. Conventions

- All fixed-width integers are little-endian unsigned unless stated otherwise.
- Offsets and lengths are in bytes.
- SHA-256 digests are 32 raw bytes on disk; text APIs render them as 64
  lowercase hexadecimal characters.
- Arrays are not implicit; every variable-length structure has an explicit
  count or length.
- Alignment is 8 bytes for section starts. Padding bytes are zero.
- `zlib` means RFC 1950 zlib with default wrapper, compressed identically by
  the reference writer (`level=9`). Deterministic output is required for the
  same inputs and codec.
- A section start offset is aligned to 8. Section end is
  `offset + stored_len`; the next section starts at `align8(end)`. Gaps and
  trailing padding must be zero bytes.
- Strings are UTF-8. Names in the section name field are zero-padded.

## 2. File layout

```text
+------------------------------+ 0
| Header (64 bytes)            |
+------------------------------+ 64
| Section directory            | section_count * 96 bytes
+------------------------------+ align8(...)
| padding (zero)               |
+------------------------------+ first section offset
| Section payloads             | each section aligned; zero padding between
+------------------------------+ total_file_size
| trailing padding (zero)      |
+------------------------------+
```

The header's `total_file_size` must equal the actual input length. A file is
corrupt if any section is truncated, overlaps, starts before the aligned end of
the section directory, has an offset not divisible by 8, or if any padding byte
is non-zero.

### 2.1 Header (64 bytes, offset 0)

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `FPK2` |
| 4 | 2 | `format_version` | `1` |
| 6 | 2 | `header_size` | `64` |
| 8 | 2 | `kind` | FPK kind registry number (domain table kind) |
| 10 | 2 | `flags` | must be `0` in version 1 |
| 12 | 4 | `block_target_bytes` | target uncompressed row-block size, `>= 256` |
| 16 | 8 | `record_count` | number of rows |
| 24 | 4 | `section_count` | number of section directory entries |
| 28 | 4 | `index_count` | number of index sections |
| 32 | 8 | `section_directory_offset` | must be `64` in version 1 |
| 40 | 8 | `total_file_size` | exact file length including padding |
| 48 | 16 | `reserved` | all zero |

A reader must reject an unknown `format_version`, mismatched `header_size`,
non-zero `flags`/`reserved`, `section_directory_offset != 64`, or
`total_file_size != len(file)`.

### 2.2 Section directory entry (96 bytes)

The directory starts at offset 64 and contains `section_count` consecutive
entries.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 2 | `section_type` | `1` row block, `2` row directory, `3` index |
| 2 | 2 | `codec` | `0` raw, `1` zlib |
| 4 | 2 | `section_flags` | must be `0` in version 1 |
| 6 | 2 | `name_len` | `1..=32` |
| 8 | 32 | `name` | UTF-8 bytes, zero padded after `name_len` |
| 40 | 8 | `offset` | absolute file offset, 8-byte aligned |
| 48 | 8 | `stored_len` | bytes stored on disk |
| 56 | 8 | `raw_len` | uncompressed bytes after codec |
| 64 | 32 | `sha256` | SHA-256 of the `stored_len` stored bytes |

Section names are unique. A raw section requires `stored_len == raw_len`; a
zlib section requires its decompressed length to equal `raw_len` and
`raw_len <= (stored_len + 64) * 1024` (expansion-ratio guard mirroring FPK1).
The stored bytes of a zlib section are one stream: no byte may follow its end.
Digests validate stored bytes; decompression validates compressed payloads.

Version 1 section names are fixed by type:

- row block: `row:<8-digit-zero-padded-block-ordinal>`, e.g. `row:00000003`;
- row directory: `__row_directory` (exactly one);
- index: `index:<index-name>`, where `<index-name>` matches the kind registry.

## 3. Row storage

Rows are opaque UTF-8 strings supplied by the domain builder; they must be
non-empty, must not contain literal `\n` or `\r`, and are normally canonical
compact JSON. Row ordinals are `0..record_count-1` in the order supplied to the
writer (the domain builder sorts rows canonically before packing).

### 3.1 Row blocks

Each row block is a section with type `1` and codec `zlib`. Its uncompressed
payload is the concatenation of rows in ordinal order, each row followed by a
single `\n` byte. A block is a complete set of rows; a row is never split
across blocks. The writer greedily groups whole rows without exceeding
`block_target_bytes` where a single row allows it; a row larger than the target
occupies its own block.

A reader locates a row by finding the row directory entry whose
`[first_row, first_row + row_count)` contains the ordinal, decompresses only
that block, splits on `\n`, and verifies the block contains exactly `row_count`
non-empty rows. Blocks are independently compressed, so a point lookup never
requires decompressing the whole row table.

### 3.2 Row directory

Exactly one section has type `2`, raw codec, name `__row_directory`. Its raw
payload is a sequence of 24-byte entries, one per row block, ordered by
`first_row`:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | `first_row` (0 for first entry; each next entry equals previous `first_row + row_count`) |
| 8 | 4 | `block_ordinal` (ordinal among row-block sections, ascending `0..n-1`) |
| 12 | 4 | `row_count` (positive) |
| 16 | 8 | `reserved` (zero) |

Validation requires: every row-block section is referenced exactly once, the
number of entries equals the number of row-block sections, names match
`row:<block_ordinal>`, row counts sum to `record_count`, and row blocks contain
the declared number of newline-terminated rows.

## 4. Named index sections

An index is a section with type `3`, codec `zlib`, named `index:<name>`. The
number of index sections equals header `index_count`; index names are unique.
Index sections are loaded lazily on first lookup and may be cached by readers.

### 4.1 Index payload header (16 bytes)

| Offset | Size | Field | Values |
|---:|---:|---|---|
| 0 | 1 | `key_type` | `1` UTF-8 string, `2` raw bytes, `3` SHA-256 |
| 1 | 1 | `key_order` | `0` unsigned bytewise lexicographic ascending |
| 2 | 2 | `flags` | bit 0 = unique keys; all other bits zero |
| 4 | 4 | `reserved` | zero |
| 8 | 8 | `entry_count` | number of entries |

`key_type` encoding:

- `utf8`: non-empty valid UTF-8 bytes; lookup input is a JSON string.
- `bytes`: non-empty opaque bytes; lookup input is raw bytes.
- `sha256`: exactly 32 bytes; lookup input in APIs is 64 lowercase hexadecimal
  characters decoded to 32 bytes.

### 4.2 Index entries

Entries immediately follow the 16-byte header and are strictly sorted by
`(key_bytes, row_ordinal)` in unsigned bytewise order:

```text
u32 key_len
u8  key_bytes[key_len]
u64 row_ordinal
```

`key_len` is positive and must be 32 for `sha256`. `row_ordinal` must be less
than `record_count`. No trailing bytes are allowed after `entry_count` entries.

### 4.3 Duplicate keys

Duplicate keys are supported physically: all entries with the same key remain
present, ordered by ascending `row_ordinal`, and lookup returns every matching
row in that order. An index declared unique (`flags & 1`) rejects repeated key
bytes at build and validation time. The `primary` index in every registry table
is unique; secondary indexes (for example `symbol`, `size`, `build_ref`) may be
declared non-unique. Lookup returns an empty list when a key is absent. A
corrupt index can never collapse duplicate entries.

A row may contribute zero, one or multiple entries to a named index. The
allowed count is not implied by the binary layout: it is declared per index in
the kind registry as `cardinality`:

| Cardinality | Allowed entries per row |
|---|---|
| `exactly_one` | 1 |
| `zero_or_one` | 0 or 1 |
| `zero_or_many` | 0 or more |
| `one_or_many` | 1 or more |

The registry cardinality is enforced by the FKB semantic validator against the
canonical keys extracted from each row; the physical validator only checks
ordering, uniqueness flags and that every entry points to a valid row ordinal.
Generic writers accept missing keys (zero entries) and lists of keys (multiple
entries) and optionally enforce a declared cardinality.

## 5. Deterministic writer rules

Given the same `kind`, records, index definitions, block target and writer
version, the writer must produce byte-identical output:

- index definitions are processed in sorted name order;
- rows preserve caller order (domain builders must sort canonically first);
- row blocks are greedy by input order;
- row blocks use zlib; directory is raw; index sections use zlib;
- index entries are sorted by `(key_bytes, row_ordinal)`;
- sections appear in the directory in this order: row blocks by ordinal, row
  directory, then index sections by sorted index name;
- all padding bytes are zero.

## 6. Reader behavior, corruption and errors

Opening a file validates the header, directory, section ranges, alignment,
padding, stored section SHA-256 digests, row directory structure and section
counts without decompressing payloads. Deep validation additionally
decompresses every row block and every index and checks line counts, UTF-8,
entry ordering, key lengths, duplicate rules and `row_count`/`entry_count`
invariants. Readers must expose a deep validation entry point; release
validation uses it.

The reference reader also bounds the resources a table may claim: file bytes,
records, sections, uncompressed bytes per section and entries per index
(`ResourceLimits`). A shipped table must be within its default limits, so the
builders and the validator refuse a table that exceeds one.

Any violation raises a typed format error (`Fpk2Error` in the reference
implementation), never a partial result. Unknown codecs, section types, flags,
key types, key orders, versions or kind registry values are rejected. A reader
must not silently truncate, skip corrupt sections or fall back to FPK1. On a
lookup, missing keys return no rows; a malformed stored index is an error, not
"not found". Readers may cache decompressed blocks/indexes with a bounded LRU
(or equivalent memory budget); cached payload bytes are charged against the
budget and larger-than-budget entries are not retained. Readers must not mutate
files or write sidecars.

Generic structural validation is separate from FKB domain validation. The FPK2
reader proves the container, section digests, row directory and index ordering.
A domain validator additionally checks the kind/index registry (index names,
key types, uniqueness flags) and, for every row, that each index key equals the
canonical key derived from the row content, with exactly one entry per row.
The reference split is `rust/fission-kb/src/fpk2.rs` (format) plus
`rust/fission-data/src/kb/registry.rs` (registry, cardinality and canonical key
derivation).

Index lookup uses binary search on the parsed index entries; duplicate keys are
returned in row-ordinal order. A point lookup may decompress at most the
requested index section and the row block containing the matched row (plus any
implementation cache); it must not materialize unrelated blocks. The reference
reader tracks loaded row blocks and indexes for tests of this property.

## 7. Versioning and compatibility

- `FPK2` magic plus `format_version = 1` identify this specification.
- Kind numbers are assigned by `schemas/fpk-kinds.toml`; introducing a new
  named index for a kind requires a registry update and consumer minimum
  version, not a format version change if the index section grammar is
  unchanged.
- A future incompatible binary layout must use a new `format_version` (and a
  distinct implementation module or explicit dispatcher). Readers reject
  unsupported versions with a clear incompatibility error.
- Fission readers that support FPK2 must also retain FPK1 readers for legacy
  releases. Old Fission readers reject the `FPK2` magic instead of attempting
  to parse it as FPK1.
- FPK2 never embeds a digest of itself or of an outer archive; archive and
  release manifest digests are external (design section 12). `file_sha256` in
  reader info is computed for validation/reporting, not stored in the file.
