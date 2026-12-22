# FKB-PERF-04: FPK3 writer, Deep validator and equivalence check

FKB-PERF-04 is step one of the FPK3 implementation plan
([`FPK3_SPEC.md`](FPK3_SPEC.md), section 21). It turns the spec into a writer,
an independent `Deep` validator, the build-time equivalence check of
section 15 and a fuzzing corpus. Writing the code also exposed gaps in the
spec, which revision 3 fixes.

## What was built

| Part | Where | Notes |
|---|---|---|
| Writer | `rust/fission-kb/src/fpk3/writer/` | Behind the `writer` cargo feature; consumers that only read do not compile it |
| `Deep` validator | `rust/fission-kb/src/fpk3/deep/` | Sections 2–14 and the `Deep` row of section 8.4. Every violation is a typed `Fpk3Error`, never a panic |
| Equivalence check | `fpk3::deep::check_equivalence` | Section 15 steps 1–4 |
| CLI | `fpk3 build`, `fpk3 verify [--generation]` | `rust/fission-kb/src/bin/fpk3.rs` |
| Fuzz target | `rust/fission-kb/fuzz/` | `cargo-fuzz` target with committed seeds; runs weekly (`.github/workflows/fuzz.yml`) |

### Why the writer is Rust

Revision 2 planned a Python writer, so that two languages would cross-check
the format. The writer is in Rust instead, for these reasons:
- the `Deep` validator and the fuzz target have to be Rust anyway, because
  the reader is;
- `VerifiedGeneration::load` already runs the cross-shard checks of step 4;
- the crate manifest pins the compressor to an exact version, where
  Python's `zlib` varies with the build;
- PERF-08 targets a million entities.

The cross-check is kept in three ways:
- **Independent implementations.** The writer and the validator share no
  layout code or constants, only the spec text. The validator was written
  from the spec alone, without access to the writer.
- **Golden vectors.** A 26-page golden image is assembled byte by byte in
  `tests/fpk3_deep.rs`, with every ID and list offset assigned by hand.
- **Python digests.** The equivalence check compares the reconstructed JSONL
  against the digests the Python pipeline produced.

## Results on the committed zlib generation

The zlib generation has 1,764 entities and a 10.4 MB entity JSONL.

| Measure | 64 KiB pages | 4 KiB pages |
|---|---:|---:|
| Image size | 7,274,496 B | 7,397,376 B |
| Pages | 109 | 1,791 |
| Root digest | `1d4481cd…` | `d6fe774a…` |

The 64 KiB image uses the default `cold_block_target` of 65,536 bytes. The
4 KiB image was built with `--cold-block-target 4096`, which compresses
worse; that is why it is larger.

What the 64 KiB image holds:

| Region | Bytes |
|---|---:|
| Hot segments: pools, tables, mask groups, 7 `KEY_INDEX` | 1,154,612 |
| `PAYLOADS` (raw JCS) | 3,321,950 |
| `COLD_RECORDS` (179 zlib blocks) | 1,306,953 |
| `META`, `PAGE_DIGESTS`, `ALIASES` | 21,478 |
| Header, directory and page padding | 1,469,503 |

These sizes match the estimates in section 19: hot 1–2 MB, payloads about
3.5 MB, cold 1.1–1.3 MB.

The padding is new: 28 segments each start on a 64 KiB page boundary, so
small segments waste most of a page. FKB-PERF-06 (layout tuning) should look
at this, for example by packing small hot tables or using smaller pages for
small images.

### Timings

The machine was an Apple Silicon laptop shared with other jobs (load
average 10–24). Times are wall-clock, from three runs of a release build.

| Step | zlib | 10k synthetic |
|---|---:|---:|
| `fpk3 build`, including `VerifiedGeneration::load` | 1.2 s | 19.2 s |
| `fpk3 verify` (Deep) | 0.2 s | 1.9 s |
| `fpk3 verify --generation` (Deep and equivalence) | 0.8–1.4 s | 14.7 s |

The 10k generation is the FKB-PERF-00 synthetic generation with
`--impls 10000`:
- 41,968 entities;
- a 251 MB entity JSONL;
- a 139 MB image.

Peak RSS at 10k:

| Command | Peak RSS |
|---|---:|
| `build` | 4.8 GB |
| `verify` | 175 MB |
| `verify --generation` | 4.0 GB |

The `build` and equivalence figures are dominated by
`VerifiedGeneration::load`, which holds every record as a `Value` tree. A
writer for the million-entity runs of FKB-PERF-08 needs a streaming input
path.

[FKB-PERF-08](FKB_PERF_08_SCALE.md#the-images) later added one. `fpk3 build` at
10k now takes 13.8 s and 2.4 GB.

Byte-for-byte determinism holds: building the same generation twice gives the
same image, and a test enforces it.

## Cross-check results

The writer and the independent validator agreed the first time they were
run together. The writer's output passed `Deep` validation and the full
equivalence check at both page sizes, and at the 10k scale.

To check that this agreement is not vacuous, the writer was made
deliberately wrong, one change at a time:

| Deliberate writer bug | Caught by |
|---|---|
| `width` and `type` swapped in `RELOCATIONS` rows | `Deep`: relocation extends past `size` |
| `applicability_scopes` non-zero with flag bit 0 clear | `Deep` |
| `LISTS` groups out of order (`EntityIx` lists placed as `StrId`) | `Deep`: groups out of order |
| `source_line` off by one | Equivalence (step 3); `Deep` passes, as expected |
| Claim `attestation_refs` flag always set | Not observable on zlib: every claim has `attestation_refs`, and the image root did not change. The golden image has a claim without them |

## Spec changes found during implementation (revision 3)

Writing the code turned up gaps in the spec. Revision 3 fixes them:
- **Absent versus empty lists.** In `APPLICABILITY` and `TRUST_SCOPES` an
  absent key and an empty list mean different things to target and trust
  matching. The row could not tell them apart, so absent lists are now
  `NONE`.
- **Normative tables.** The enum table and the exact `META` content are now
  normative, so a reader can reject a registry it does not know.
- **Projection rules.** Every hot column now says what an absent source field
  becomes, and which objects may not carry extra keys.
- **Exact orders.** The sort tuples, the `LISTS` order (plain lexicographic,
  empty list always 0), the greedy cold-block rule and the empty-segment
  forms are now stated exactly.

The validator's report listed twenty ambiguities; each one is now resolved in
the spec text.

## Fuzzing

The fuzz target is `fuzz/fuzz_targets/fpk3_deep.rs`. It validates each input
twice: as is, and resealed, with every digest in the chain recomputed so that
mutations inside segments reach the structural checks. The committed seeds
are:
- the golden image;
- one seed per corruption class the plan names: broken sort order,
  out-of-range reference, compression bomb, three integer overflows and a
  truncated extent.

`tests/fpk3_deep.rs` regenerates the seeds and fails when the committed copy
is stale.

A local run of 180 seconds made 26,765 executions and found 189 new corpus
inputs, with no crashes or timeouts. Separately, the stable test suite has
deterministic no-panic sweeps over flipped, truncated and resealed bytes, and
these run in CI on every push.

## Notes for FKB-PERF-05 (reader)

- **`EntityIx` order is `REFS` order, not entity-ID text order.**
  ([FKB-PERF-07](FKB_PERF_07_LAYOUT.md) later changed it.) It sorts by
  `(prefix StrId, DigestId)`, and the two orders can differ (the golden
  image differs on purpose). Resolver results that today come back sorted by
  entity ID, and the `first()` choice in `resolve_type`, must sort by text.
- **`TRUST` interning saves nothing on zlib.** There are 1,672 rows for 1,764
  entities, because every scope carries its own `scope_id` and attestation
  references. The trust memo of section 7 should therefore key on
  `TrustIx`, not assume that rows are shared.
