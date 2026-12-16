# SemanticDB model (normative)

This document is the normative definition of SemanticDB records, facts and the
consumer policy. The implementation is `tools/semanticdb.py` (vocabulary,
identifiers, hashing) and `tools/semantic_policy.py` (verification and
conflicts); the JSON Schemas in `schemas/semantic*.schema.json` describe the
same shapes. Dataset layout, build and distribution are in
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

### Build configurations

`build_conditions` names an exact build configuration of the library:

- `[]` is the library's **default configuration** — no optional compile-time
  options enabled. For zlib this is the configuration of the pinned FunctionDB
  builds whose code hashes identify the functions.
- A non-empty list means exactly those options enabled (zlib tags:
  `zlib.z_solo`, `zlib.dynamic_crc_table`).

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
3. `reviewed` (method `source_review`, scope = the fact's scope) if a valid
   review approves it.
4. Otherwise `unverified`.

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
`tools/semanticdb.py`, the schemas and this document together.

## Statistics

`semantics.stats.json` reports API entries, resolution, facts by domain,
certainty, status and analysis use, review counters, cross-reference counts,
and two rates:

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
