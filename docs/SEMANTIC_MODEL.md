# SemanticDB model (normative)

This document is the normative definition of SemanticDB records, facts and the
consumer policy. The implementation is in `rust/fission-data`:
`src/semantic.rs` (vocabulary, identifiers, hashing) and `src/policy.rs`
(verification and conflicts); the JSON Schemas in
`schemas/semantic*.schema.json` describe the same shapes. Dataset layout, build and distribution are in
[`SEMANTICDB.md`](SEMANTICDB.md).

## Responsibility

SemanticDB answers *what behavior and effects a function has*. It does not
restate instruction semantics (SLEIGH), calling conventions (CSPEC), code
identity (FunctionDB) or types and layouts (TypeDB); it references FunctionDB
`function_id` and TypeDB prototype `type_id` values. A category never implies
a fact.

## Identifiers

- Record: `semantic:<library>:<version>:<symbol>` — one record per library
  version and symbol, independent of optimization level and platform.
- Fact: `<semantic_id>#<fact_key>[@<condition_tag>][~<build_conditions>]`
  - `fact_key = <predicate>` for single-valued predicates, or
    `<predicate>/<target>` when the predicate has a target. The target is
    derived from the value (never authored): `target` values verbatim,
    `memory.*` → `value.target`, `alias.returns_param` → the parameter,
    `alias.may_alias` → parameters joined with `+`, `lifecycle.*` →
    `value.handle`, `contract.*` → the condition's sorted operands joined with
    `+` (`param:<name>`, `return`, `build:<tag>`). No target when the value is
    `null`.
  - `@<condition_tag>` (`[a-z0-9_]+`) is present exactly when the fact has a
    condition; tags are unique per `fact_key` within a record.
  - `~<build_conditions>` is present when the scope names a non-default build
    configuration: the sorted tags joined with `+`.

## Record

| Field | Meaning |
|---|---|
| `applicability` | `platforms`, `architectures`, `build_conditions` the record is claimed for. Resolved zlib records: `linux-x86_64` / `x86_64`. Unresolved records: all empty. |
| `references.resolution` | `resolved`: `function_ids` (union over every FunctionDB variant, exact symbol match) and `prototype_ids` (TypeDB) are non-empty and exist. `unresolved`: both empty, plus `unresolved_reason` = `macro` (with `macro_target`, which must exist in FunctionDB), `platform_specific` (with `platforms`) or `not_in_functiondb`. References are never invented. |
| `category` | One value from the closed taxonomy below. For search and explanation only. |
| `facts` | Sorted by `fact_id`. Unresolved records carry no facts in schema version 1. |

## Fact

| Field | Rule |
|---|---|
| `predicate` | From the closed predicate table. |
| `certainty` | `must` \| `may` \| `never` \| `unknown`; independent of verification. `unknown` ⇒ `value = null`, evidence may be empty. Any other certainty requires at least one evidence entry. |
| `value` | Typed per predicate (table below). |
| `condition` | `null` or a declarative condition. |
| `scope` | `inputs` (`all`, or `condition` exactly when a condition is set), `platforms` (non-empty subset of the record's applicability), `build_conditions` (a build configuration, see below). |
| `evidence` | `{kind: source|documentation, source, file, line_start, line_end, sha256}`. `sha256` hashes the cited lines of the pinned archive file: lines split on `\n`, 1-based inclusive range, each line re-terminated with `\n`. |
| `author` | `{name, kind: human|ai-assisted}`. |
| `fact_sha256` | SHA-256 of canonical JSON of `{fact_id, predicate, certainty, value, condition, scope, evidence}`. Author and derived fields are excluded, so a review binds to the claim and its evidence. |
| `verification`, `analysis_use` | Derived by the builder; rejected if authored. |

**Absence is not a fact.** A predicate with no fact means *unknown*. Nothing is
synthesized for missing predicates; consumers must treat a missing predicate
exactly like `certainty = unknown`.

### Input domain

A fact with `inputs = all` claims its predicate for **every call that
satisfies the baseline assumptions below**, and for nothing outside them. A
fact with `inputs = condition` claims it for the baseline calls that also
satisfy its condition.

Baseline assumptions (the memory-safety contract a fact never restates):

1. Every non-NULL pointer argument points to accessible memory of at least the
   size the API documents for it, and string arguments are NUL-terminated.
2. A non-NULL zlib stream argument (`z_streamp`) points to a `z_stream` that is
   either live (successfully initialized by the matching init function and not
   yet ended) or has `state == Z_NULL` (zero-initialized or ended by the
   library). A non-NULL `gzFile` is a live handle returned by a `gzopen`
   function and not yet closed.
3. Caller-supplied callbacks reachable from the arguments (zlib `zalloc`,
   `zfree`) are `Z_NULL` or functions that return to the caller and honor
   their documented contract (`zalloc` returns `Z_NULL` or a block of the
   requested size).
4. No other thread modifies argument memory during the call.

Everything else is inside the domain: NULL pointers, negative or out-of-range
integers, lengths of zero, version strings that do not match, invalid levels.
A **documented value precondition** (for example "len2 must be
non-negative") is *not* assumed: a claim that holds only under it must state it
as a condition, otherwise the claim is an overclaim.

How predicates read under the domain:

- `return.*` facts describe the value on normal return; they say nothing
  about calls that do not return. `properties.returns_normally` is the fact
  that says a call returns.
- `memory.*` and `effects.*` with `must` claim the access or effect happens on
  every call in scope; with `never`, on no call in scope. An access that faults
  first (for example dereferencing a NULL `destLen`) does not happen, so such
  claims need a `not_null` condition.
- Effects that happen only through a caller-supplied callback (zlib
  allocation and release through `zalloc`/`zfree`) are written as `may` with
  the default allocator's target (`heap`), because the callback decides the
  actual effect. `lifecycle.*` facts describe the library-level resource
  state (the stream state is created or released) independently of what the
  callback does.
- `lifecycle.requires_live` is a success precondition: the function performs
  its documented operation only on a live handle. What happens on a non-live
  handle within the domain (for zlib streams, `Z_STREAM_ERROR`) is stated by
  other facts.

### Build configurations

`build_conditions` names an exact build configuration of the library:

- `[]` is the library's **default configuration** — no optional compile-time
  options enabled. For zlib this is the configuration of the pinned FunctionDB
  builds whose code hashes identify the functions.
- A non-empty list means exactly those options enabled (zlib tags:
  `zlib.z_solo`, `zlib.dynamic_crc_table`).

A record's `applicability.build_conditions` is the configuration its
FunctionDB and TypeDB references identify. A record may also carry facts for
other configurations (for example `crc32` under `zlib.dynamic_crc_table`); a
consumer applies those only after establishing that configuration.

Facts for different configurations never describe the same binary, so they
never conflict, and a verification scope covers a fact scope only for the same
configuration. A consumer that cannot establish a binary's configuration must
not assume a non-default one, and must not apply default-configuration facts to
functions it did not identify through FunctionDB.

### Predicates and values

| Predicate | Value |
|---|---|
| `properties.pure`, `properties.deterministic`, `properties.returns_normally`, `properties.thread_safe`, `effects.external_io`, `return.nullable` | `null`; the certainty carries the meaning (`return.nullable` `never` = never returns NULL, `may` = may return NULL) |
| `effects.memory_read`, `effects.memory_write`, `effects.allocation`, `effects.deallocation`, `effects.global_state_write` | target or `null` (`null` = any target) |
| `memory.reads`, `memory.writes` | `{target, extent}`; extent `param:<name>` (byte count held by that parameter), `bytes:<n>` or `unknown` |
| `return.kind` | `status_code` \| `value` \| `pointer` \| `static_string` \| `void` |
| `return.ownership` | `borrowed` \| `owned` \| `none` |
| `return.range` | `{min?, max?}` integers, at least one bound |
| `return.status_values` | sorted unique named constants; with `must`, the return value is always one of them |
| `alias.returns_param` | `param:<name>` |
| `alias.may_alias` | sorted unique list of at least two `param:<name>` |
| `lifecycle.creates`, `lifecycle.releases`, `lifecycle.requires_live` | `{resource, handle}`; resource from the library's closed list (zlib: `zlib.z_stream_state`, `zlib.gz_state`); handle `param:<name>` or `return` |
| `contract.requires`, `contract.ensures` | a condition |

Targets: `param:<name>`, `param:<name>.<field>` (that struct field), `global`,
`heap`, `return`. Parameter names must exist in the referenced TypeDB
prototype. Named constants come from a closed per-library list whose values
are checked against the pinned headers.

### Conditions

```
condition := {"all_of": [atom, ...]} | {"any_of": [atom, ...]} | atom
atom      := {"param": <name>, "op": <op>, "value"?: <literal>}
           | {"return": "value", "op": <op>, "value"?: <literal>}
           | {"build_condition": <tag>}
op        := eq | ne | lt | le | gt | ge | is_null | not_null
literal   := integer | named constant
```

`value` is absent exactly for `is_null`/`not_null`. One level of
`all_of`/`any_of` only. Conditions are inspected by shape and never evaluated.

## Verification

| Status | Meaning |
|---|---|
| `unverified` | Written, not validly reviewed |
| `reviewed` | Approved by a valid independent human review of the exact fact content |
| `tested` | Passed machine verification within a stated scope (reserved; Phase 3) |
| `proven` | Formally proven within a stated model (reserved) |
| `conflicting` | Rejected by a review, or contradicted by another fact |

Derivation, per fact:

1. Review entries count only if their `fact_sha256` equals the current hash.
   Stale entries are ignored and counted (`stale_reviews`).
2. `conflicting` if a valid review rejects the fact, or another fact with the
   same `fact_key` has the opposite certainty (`must` vs `never`) and the two
   are not *provably disjoint*. A `never` without a target denies every target
   of its predicate, so it also conflicts with a targeted `must` of that
   predicate. Facts are provably disjoint when their platform
   lists are disjoint, their build configurations differ, or both conditions
   are conjunctions containing a disjoint atom pair on the same operand:
   `eq X`/`ne X`, `eq X`/`eq Y` (X ≠ Y), `is_null`/`not_null`, or
   non-intersecting integer intervals from `lt le gt ge eq`. `any_of` and
   unconditional facts are never disjoint from an overlapping scope.
   Two `must` facts with the same `fact_key` that are not provably disjoint
   are also `conflicting` when their values cannot both hold: status value
   sets with no common value, ranges that do not intersect, different
   `return.kind` or `return.ownership`, lifecycle facts naming different
   resources, or memory accesses with different concrete extents. A narrower
   set or range under a condition is a consistent refinement, not a conflict.
3. `unverified` if any valid review requests a change (`needs_change`) to the
   current fact content, even when another review approves it: an open
   change request withholds promotion.
4. `reviewed` (method `source_review`, scope = the fact's scope) if a valid
   review approves it.
5. Otherwise `unverified`.

A review record is valid only if `reviewer.kind = "human"`,
`independence.authored_reviewed_facts = false`, `method = "source_review"`,
`annotation_commit` is a 40-hex commit, every entry names an existing fact with
a valid decision, and the reviewer is not the author of any fact it approves.
Name inequality is necessary, not sufficient: independence is asserted by the
reviewer's statement and traceable through the review file's git history. AI
review never makes a record valid. Invalid review files fail the build.
`annotation_commit` is informational; the binding is `fact_sha256`.

## Consumer policy (`analysis_use`)

| Condition | `analysis_use` |
|---|---|
| record unresolved, certainty `unknown`, or status `unverified`/`conflicting` | `blocked` |
| status `reviewed` | `hint` — limited analysis hint; never justifies removing or transforming code |
| status `tested`/`proven` and verification scope covers the fact scope | `scoped` — apply only within `verification.scope` |
| status `tested`/`proven` otherwise | `blocked` (the claim is kept, not deleted) |

Scope coverage: the verification platforms include the fact's platforms, the
build configurations are equal, and verification `inputs = all`. A
verification scope does not record which condition was exercised, so a
conditional verification (`inputs = condition`) covers no fact until the
scope model records the tested condition. Outside a fact's scope the consumer treats the predicate
as unknown. With SemanticDB disabled, analysis must behave as before.

## Category taxonomy

`memory.allocation`, `memory.copy`, `memory.compare`, `string.length`,
`string.compare`, `string.transform`, `math.arithmetic`, `math.trigonometric`,
`collection.search`, `collection.sort`, `compression.encode`,
`compression.decode`, `compression.configure`, `compression.oneshot`,
`checksum.compute`, `checksum.update`, `checksum.combine`, `resource.create`,
`resource.release`, `resource.reset`, `runtime.initialization`,
`runtime.cleanup`, `control.termination`, `control.nonlocal`, `io.file.open`,
`io.file.close`, `io.file.read`, `io.file.write`, `io.file.seek`,
`io.file.status`, `library.version`, `library.introspection`,
`error.reporting`, `uncategorized`.

Extending any closed vocabulary (predicates, categories, resources, build
conditions, named constants) requires a pull request that updates
`rust/fission-data/src/semantic.rs`, the schemas and this document together.

## Statistics

`semantics.stats.json` reports API entries, resolution, facts by domain,
certainty, status and analysis use, review counters, cross-reference counts,
two rates, and a `coverage` block. API coverage, reference coverage,
authoring coverage and verification coverage are separate measures and are
never combined into one number:

- `coverage.reference_resolution_rate` = resolved records / API entries.
- `coverage.fact_authoring_rate` = records with at least one fact / API entries.
- `coverage.reviewed_record_rate` = records with at least one `reviewed`,
  `tested` or `proven` fact / API entries.
- `coverage.verified_fact_rate` = `reviewed`, `tested` or `proven` facts / all
  facts.
- `coverage.usable_fact_rate` = facts whose `analysis_use` is not `blocked` /
  all facts.

All rates are rounded to 6 decimals.

- `unknown_rate` = for records with at least one fact, the share of the ten
  core predicates (`properties.pure`, `properties.deterministic`,
  `properties.returns_normally`, `effects.memory_read`, `effects.memory_write`,
  `effects.allocation`, `effects.deallocation`, `effects.external_io`,
  `effects.global_state_write`, `return.kind`) that have no fact with certainty
  other than `unknown`; rounded to 6 decimals.
- `conflict_rate` = conflicting facts / all facts, rounded to 6 decimals.

## Known limitations (schema version 1)

- No predicate for invoking caller-supplied callbacks (e.g. zlib's
  `zalloc`/`zfree`); effects reached through callbacks are written as `may` or
  left unknown.
- Conditions cannot reference struct fields (e.g. `strm->zalloc == 0`) or
  dereferenced values; memory extents cannot reference `*param`.
- No category for stream-state introspection; such functions use
  `uncategorized`.
- Unresolved records cannot carry facts.
- Reviewer independence is a signed statement in the review record, traceable
  through git history; it is not yet linked to a GitHub pull request review.
- The reference index covers one platform (`linux-x86_64`) per dataset; the
  reference model must be revisited before adding platforms.
