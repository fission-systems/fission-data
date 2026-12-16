# SemanticDB design (Phase 1 + Phase 2)

Status: approved design, 2026-12-16. Implementation target: this repository
(`fission-data`). Fission-side reader/resolver and the FPK kind registry are
separate Fission PRs.

## 1. Intent

SemanticDB is a declarative knowledge database of **function-level behavior
summaries**: effects, memory behavior, return semantics, alias relations,
resource lifecycle, behavioral properties, contracts, and conditional effects.
It is consumed by an analyzer, not read as prose. Every individual claim
(a *fact*) carries its own evidence, certainty and verification state so that
Fission can apply only facts whose verification supports the claimed scope.

The goal of this first iteration is **a trustworthy, extensible common
semantic model**, not volume. The zlib 1.3.1 corpus exists to exercise the
model end to end, including real independent review of a few functions.

### Responsibility boundaries

| Component | Question it answers |
|---|---|
| SLEIGH | What does this instruction do? |
| CSPEC | How is a function called? |
| FunctionDB | What is this function (identity)? |
| TypeDB | What types/prototype does it use? |
| **SemanticDB** | **What behavior and effects does it have?** |
| ProvenanceDB (`catalog/provenance.toml`) | How trustworthy is the source? |

SemanticDB never restates instruction semantics, calling conventions, code
fingerprints, or type layouts. It references FunctionDB `function_id` and
TypeDB prototype `type_id` values instead of copying their content.

## 2. Goals, non-goals, anti-goals

Goals (completion criteria for this PR):

1. A list of all 94 zlib 1.3.1 public API entries with reference-range
   validation against FunctionDB and TypeDB.
2. Detailed semantic facts for ~15 representative functions.
3. A prepared independent-review request for 5 functions:
   `zlibVersion`, `crc32`, `compress`, `deflateInit_`, `deflateEnd`.
4. Per-fact verification state and hash-bound review records.
5. Schema and reference-integrity validation.
6. Deterministic JSONL and FPK generation.
7. Cited-source hash verification against the pinned upstream archive.
8. Runtime and metadata packaging.
9. Unit tests and a reproducibility CI step.
10. SemanticDB specification and documentation.

Non-goals (this PR): Fission reader/resolver; machine-verification harness
(Phase 3, approach B); formal proofs; any analysis-algorithm change; the
Fission FPK kind registry (separate Fission PR); libraries other than zlib.

Anti-goals (failure even if it "works"):

- A missing fact being interpreted as "no effect".
- A fact being marked `reviewed` without a traceable human review record that
  approved exactly that fact content.
- AI review (including the author of these annotations) standing in for human
  approval.
- Fabricated `function_id`/`type_id` references to make coverage look complete.
- Executable code (expressions, scripts) in annotations.
- Using FreshBench data.

## 3. Constraints

- Python standard library only (repository policy; see `tools/schema_check.py`).
- Repository text is English.
- Byte-identical regeneration of all generated outputs.
- No empty directories or placeholder tests.
- Existing FunctionDB/TypeDB/FID behavior, schemas and release contents are
  unchanged except for additive SemanticDB entries.
- Fission's installer accepts any `signatures/*` + `SHA256SUMS.*` members
  (`scripts/install-resources.sh:110` on Fission `main`), so shipping
  `signatures/semantics` + `SHA256SUMS.semantics` requires no Fission change.

## 4. Approaches

Verification approach (decided by the user):

- **A — source citation + independent human review** (chosen as the initial
  verification method). Cheap, starts immediately, relies on human judgment;
  made traceable with hash-bound review records.
- **B — machine verification** (instrumented execution harness). Added later as
  an independent accuracy-verification stage (Phase 3). Status `tested` is
  reserved for it; this PR defines the status and the scope rules but ships no
  `tested` facts.
- Formal proof (`proven`) is reserved as a long-term item.

Storage/authoring approach (builder's call, recorded here): human-authored TOML
annotations per function → deterministic builder → JSONL + FPK, mirroring
FunctionDB/TypeDB. Rejected: authoring JSONL directly (no room for comments,
poor review diffs); a single big annotation file (review diffs and per-function
ownership get noisy); a custom DSL (violates "small declarative model first").

## 5. Data model

### 5.1 Identifiers

- Semantic record: `semantic:<library>:<version>:<symbol>`
  (example `semantic:zlib:1.3.1:crc32`). Platform-independent: one record per
  library version and symbol, **not** per optimization level or platform.
- Fact: `<semantic_id>#<fact_key>[@<condition_tag>]` where
  `fact_key = <predicate>` for single-valued predicates and
  `fact_key = <predicate>/<target>` for multi-target predicates
  (`memory.*`, `effects.*` with a target, `lifecycle.*`, `alias.*`). `<target>`
  is **derived from the value** (`param:dest`, `param:strm.state`, `global`,
  `heap`, `return`), never authored. Examples:
  `semantic:zlib:1.3.1:compress#memory.writes/param:dest`,
  `semantic:zlib:1.3.1:deflateInit_#effects.allocation/heap@status_ok`.
  `condition_tag` is an author-chosen slug `[a-z0-9_]+`, required iff
  `condition` is non-null, unique per `fact_key` within a record. One fact =
  one claim about one target, so review, rejection and staleness apply per
  target (builder-check decision, consistent with per-fact verification).
- References reuse existing namespaces verbatim:
  `function:zlib:1.3.1:linux-x86_64:<object>:<symbol>` and
  `type:zlib:1.3.1:linux-x86_64:prototype:<symbol>`.

### 5.2 Record (semantic identity)

```json
{
  "schema_version": 1,
  "dataset": "semantics/zlib/1.3.1",
  "semantic_id": "semantic:zlib:1.3.1:crc32",
  "library": {"name": "zlib", "version": "1.3.1", "license": "Zlib"},
  "symbol": "crc32",
  "applicability": {
    "platforms": ["linux-x86_64"],
    "architectures": ["x86_64"],
    "build_conditions": []
  },
  "references": {
    "resolution": "resolved",
    "function_ids": ["function:zlib:1.3.1:linux-x86_64:crc32.o:crc32"],
    "prototype_ids": ["type:zlib:1.3.1:linux-x86_64:prototype:crc32"]
  },
  "category": "checksum.update",
  "facts": [ ... ],
  "provenance": "zlib-1.3.1"
}
```

- `applicability` states where facts in the record are claimed to hold.
  Initially every resolved record lists only `linux-x86_64`/`x86_64` because
  that is the only platform with FunctionDB data. `build_conditions` is a list
  of declarative tags (closed vocabulary, initially empty set allowed; e.g.
  `zlib.z_solo`, `zlib.dynamic_crc_table`) that must hold for the record to
  apply. A behavior that differs by platform or build condition is modeled as a
  conditional fact (5.4) or, if the whole record differs, as an applicability
  restriction — never by silently picking one variant.
- `references.resolution` is `resolved` or `unresolved`.
  - `resolved`: `function_ids` non-empty; every id exists in at least one
    FunctionDB variant (O0/O2/Os); every `prototype_ids` entry exists in TypeDB.
  - `unresolved`: `function_ids` and `prototype_ids` are empty and
    `unresolved_reason` is set to one of `macro` (with `macro_target`
    = the symbol it expands to, e.g. `deflateInit_`), `platform_specific`
    (with `platforms`, e.g. `["windows"]`), or `not_in_functiondb`.
  Current measurement: 88 resolved, 6 unresolved (`deflateInit`,
  `deflateInit2`, `inflateInit`, `inflateInit2`, `inflateBackInit` → `macro`;
  `gzopen_w` → `platform_specific`).
- Unresolved records may still carry facts (documentation value), but every
  such fact's derived `analysis_use` is `blocked` (5.6).
- `category`: exactly one value from the closed taxonomy (5.7). Categories are
  for search, documentation and explanation only; the validator and consumer
  must never derive facts from a category.

### 5.3 Fact

```json
{
  "fact_id": "semantic:zlib:1.3.1:zlibVersion#return.kind",
  "predicate": "return.kind",
  "certainty": "must",
  "value": "static_string",
  "condition": null,
  "scope": {"inputs": "all", "platforms": ["linux-x86_64"], "build_conditions": []},
  "evidence": [
    {"kind": "source", "source": "zlib-1.3.1", "file": "zutil.c",
     "line_start": 27, "line_end": 29, "sha256": "<sha256 of those lines>"}
  ],
  "author": {"name": "...", "kind": "ai-assisted"},
  "fact_sha256": "<sha256 over canonical fact content>",
  "verification": {
    "status": "unverified",
    "method": "none",
    "scope": null,
    "review_ids": []
  },
  "analysis_use": "blocked"
}
```

Field rules:

- `predicate`: from the closed predicate vocabulary (5.5). Each predicate fixes
  the type/enum of `value`.
- `certainty`: `must` | `may` | `never` | `unknown`. Independent of
  verification. `unknown` facts may be written explicitly ("examined, could
  not determine"); `value` is then `null`.
- **Absence is not a fact.** A predicate that has no fact in a record means
  *unknown*. The builder never synthesizes `never` or default values; the
  consumer must treat a missing predicate exactly like `certainty = unknown`.
- `condition`: `null` or a declarative condition (5.4).
- `scope`: the range over which the claim is asserted: `inputs` (`all` or
  `condition` — meaning "inputs satisfying `condition`"), `platforms` (subset
  of record applicability), `build_conditions`.
- `evidence`: at least one entry for `must`/`never`/`may`; may be empty only
  for `unknown`. `kind` is `source` (pinned upstream file/line range + SHA-256
  of the exact bytes of those lines, LF-joined, trailing LF included) or
  `documentation` (same shape; zlib's API documentation lives in `zlib.h`, so
  it cites pinned files too). Line ranges are 1-based inclusive.
- `author.kind`: `human` | `ai-assisted`. Every fact written in this PR is
  `ai-assisted`.
- `fact_sha256`: SHA-256 of canonical JSON (sorted keys, compact separators,
  ASCII) of `{fact_id, predicate, certainty, value, condition, scope,
  evidence}`. `author`, `verification`, and `analysis_use` are excluded so that
  review binds to the claim and its evidence, not to bookkeeping.
- `verification` and `analysis_use` are **derived by the builder**, never
  authored. Annotations that set them are rejected.

### 5.4 Conditions (declarative only)

Grammar (JSON/TOML tables; no expressions, no code):

```
condition := {"all_of": [atom, ...]} | {"any_of": [atom, ...]} | atom
atom      := {"param": <name>, "op": <op>, "value": <literal>?}
           | {"return": "value", "op": <op>, "value": <literal>?}
           | {"build_condition": <tag>}
op        := eq | ne | lt | le | gt | ge | is_null | not_null
literal   := integer | string (named constant from the prototype's library,
             e.g. "Z_OK", resolved by name only — never evaluated)
```

`param` names must match a parameter name in the referenced TypeDB prototype
when the record is resolved. Nesting deeper than one `all_of`/`any_of` level
is rejected in this version.

### 5.5 Predicate vocabulary (closed; extended only by PR + schema change)

| Domain | Predicates (value type) |
|---|---|
| properties | `properties.pure`, `properties.deterministic`, `properties.returns_normally`, `properties.thread_safe` (value `null`; certainty carries meaning) |
| effects | `effects.memory_read`, `effects.memory_write`, `effects.allocation`, `effects.deallocation`, `effects.external_io`, `effects.global_state_write` (value: target descriptor, see below, or `null`) |
| memory | `memory.reads` / `memory.writes` (value: `{"target": "param:<name>" \| "param:<name>.<field>" \| "global" \| "heap", "extent": "param:<name>" \| "bytes:<n>" \| "unknown"}`) |
| return | `return.kind` (`status_code` \| `value` \| `pointer` \| `static_string` \| `void`), `return.nullable` (`null`), `return.ownership` (`borrowed` \| `owned` \| `none`), `return.range` (`{"min": int?, "max": int?}`), `return.status_values` (list of named constants) |
| alias | `alias.returns_param` (`"param:<name>"`), `alias.may_alias` (`["param:a", "param:b"]`) |
| lifecycle | `lifecycle.creates` / `lifecycle.releases` / `lifecycle.requires_live` (value `{"resource": "<resource tag>", "handle": "param:<name>" \| "return"}`) |
| contract | `contract.requires` / `contract.ensures` (value: a condition, 5.4) |

Target descriptors for `effects.*` reuse the `memory.*` target syntax. Resource
tags are a closed list per library in the vocabulary module (zlib:
`zlib.z_stream_state`, `zlib.gz_state`).

Conditional effects are not a separate domain: any predicate becomes
conditional by carrying a non-null `condition` and `scope.inputs = "condition"`.

### 5.6 Verification and consumer policy

`verification.status` values:

| Status | Meaning |
|---|---|
| `unverified` | Written, not (validly) reviewed |
| `reviewed` | Confirmed against pinned sources by an independent human review record |
| `tested` | Passed machine verification under stated conditions (reserved; Phase 3) |
| `proven` | Formally proven in a stated model (reserved; long term) |
| `conflicting` | Evidence or verification results conflict |

Derivation (builder; validator recomputes and must agree):

1. Collect review entries whose `fact_id` matches and whose `fact_sha256`
   equals the current fact hash. Entries with a stale hash are ignored (the
   fact silently returns to `unverified`; stats count them as `stale_reviews`).
2. If any matching entry has `decision = "reject"`, or two facts in the record
   with the same `fact_key` and incompatible certainty (`must` vs `never`)
   overlap, both facts get status = `conflicting`. Overlap is decided
   **conservatively and syntactically** (no evaluation): two facts overlap
   unless they are *provably disjoint* by one of these rules —
   (a) their platform lists or build-condition sets are disjoint;
   (b) both conditions contain atoms on the same operand (`param:<name>` or
   `return`) that are disjoint by: `eq X` vs `ne X`, `eq X` vs `eq Y` (X ≠ Y),
   `is_null` vs `not_null`, or integer comparisons with non-intersecting ranges
   (`lt`/`le`/`gt`/`ge`/`eq` on integer literals), where for `all_of` one
   disjoint atom pair suffices and `any_of` is never treated as disjoint.
   Anything not provably disjoint is a conflict (builder-check decision,
   consistent with "conflicting information is never applied automatically").
3. Else if at least one matching entry has `decision = "approve"` and the
   review record is valid (5.8), status = `reviewed`, `method = "source_review"`,
   `scope` = the fact's own scope (a source review covers exactly the cited
   claim), `review_ids` = the approving reviews.
4. Else `unverified`, `method = "none"`.
5. `tested`/`proven` cannot be produced in this phase; an annotation or review
   that tries to produce them is rejected.

`analysis_use` (derived; normative consumer policy):

| Condition | `analysis_use` |
|---|---|
| status `unverified` or `conflicting` (any certainty) | `blocked` |
| certainty `unknown` | `blocked` |
| record `unresolved` | `blocked` |
| status `reviewed` | `hint` (limited analysis hint; never justifies code removal or transformation) |
| status `tested` / `proven` and verification scope ⊇ fact scope | `scoped` (apply only within `verification.scope`) |
| status `tested` / `proven` and verification scope ⊉ fact scope | `blocked` (the claim is kept, not deleted) |

Scope coverage (`⊇`) in this version is defined structurally: same or
superset platform list, same or superset build conditions, and `inputs = all`
covers anything while `inputs = condition` covers only an identical condition.

Outside the claimed scope (other platforms, build conditions, or inputs), the
consumer must treat the predicate as `unknown`.

### 5.7 Category taxonomy (closed)

`memory.allocation`, `memory.copy`, `memory.compare`, `string.length`,
`string.compare`, `string.transform`, `math.arithmetic`, `math.trigonometric`,
`collection.search`, `collection.sort`, `compression.encode`,
`compression.decode`, `compression.configure`, `compression.oneshot`,
`checksum.compute`, `checksum.update`, `checksum.combine`, `resource.create`,
`resource.release`, `resource.reset`, `runtime.initialization`,
`runtime.cleanup`, `control.termination`, `control.nonlocal`,
`io.file.open`, `io.file.close`, `io.file.read`, `io.file.write`,
`io.file.seek`, `io.file.status`, `library.version`, `library.introspection`,
`error.reporting`, `uncategorized`.

The additions beyond the original draft (`compression.configure`,
`compression.oneshot`, `checksum.combine`, `resource.reset`, `io.file.*`,
`library.*`, `error.reporting`, `uncategorized`) are needed to classify all 94
zlib entries without overloading categories.

### 5.8 Review records

One file per review session under
`source/semantics/reviews/<library>/<version>/<review_id>.toml`:

```toml
schema_version = 1
review_id = "zlib-1.3.1-r1-<reviewer-slug>"
reviewer = { name = "...", kind = "human", affiliation = "..." }
independence = { authored_reviewed_facts = false, statement = "..." }
date = "2027-01-05"
method = "source_review"
source = "zlib-1.3.1"          # must match catalog/sources.toml id
annotation_commit = "<git commit of the annotations reviewed>"

[[entry]]
fact_id = "semantic:zlib:1.3.1:crc32#properties.deterministic"
fact_sha256 = "..."
decision = "approve"           # approve | reject | needs_change
comment = "Checked crc32.c ... against cited lines."
```

Validity rules (validator):

- `reviewer.kind` must be `human`. AI-assisted technical checks may be noted in
  `comment` but never make a review valid.
- `independence.authored_reviewed_facts` must be `false`, and the reviewer name
  must not equal any `author.name` of a fact the review approves. (Name
  inequality is necessary, not sufficient: independence is asserted by the
  reviewer's statement and traceable through the record and git history.)
- Every entry's `fact_id` must exist; `fact_sha256` mismatches are reported as
  stale (warning, not error) and ignored for derivation.
- `needs_change` contributes nothing to status; it is tracked in stats.
- `annotation_commit` is informational: validated as a 40-hex git SHA only.
  The binding between a review and a claim is `fact_sha256`; traceability of
  the review itself comes from the review file's own git history. The
  validator does not consult git (CI keeps shallow checkouts; squash/rebase
  merges may drop the commit) (builder-check decision).
- Review files are never generated by tools.

### 5.9 Review request package

`tools/semanticdb.py review-request --functions zlibVersion,crc32,compress,deflateInit_,deflateEnd`
writes `docs/reviews/semanticdb-zlib-1.3.1-r1.md` (committed). It lists, per
function and per fact: `fact_id`, `fact_sha256`, predicate, certainty, value,
condition, scope, and evidence file/line ranges with their hashes, plus a
checklist (claim matches cited lines; scope not broader than evidence; no
missing conditions; certainty justified) and a ready-to-fill review TOML
skeleton containing those fact ids and hashes with `decision` left blank. With
`--inputs upstream/inputs`, the tool also prints cited source excerpts to
stdout for the reviewer (excerpts are not committed).

## 6. Repository layout

```text
source/semantics/
  annotations/zlib/1.3.1/<symbol>.toml       # 94 files, human/AI authored
  reviews/zlib/1.3.1/                        # created only when the first real review lands
databases/semantics/zlib/1.3.1/
  semantics.jsonl                            # sorted by semantic_id, canonical JSON per line
  semantics.fpk                              # FPK kind 22, zlib+row, record = semantic_id|<json>
  semantics.stats.json
catalog/semantics.toml                       # generated by tools/generate_catalog.py
schemas/
  semantic.schema.json                       # one JSONL record
  semantics.schema.json                      # catalog/semantics.toml
  semantic-stats.schema.json
  semantic-annotation.schema.json            # annotation TOML
  semantic-review.schema.json                # review TOML
tools/
  semanticdb.py                              # vocabulary, hashing, derivation (shared by builder + validator)
  build_semanticdb.py                        # annotations + reviews + FunctionDB/TypeDB JSONL -> outputs
  validate.py                                # + _validate_semantics (offline) and citation check (--inputs)
tests/test_semanticdb.py
docs/SEMANTICDB.md                           # dataset, build, validation, distribution
docs/SEMANTIC_MODEL.md                       # normative model: ids, facts, vocabulary, policy
docs/reviews/semanticdb-zlib-1.3.1-r1.md     # generated review request
```

`benchmarks/semanticdb_accuracy.py` is **not** created in this PR (it belongs
to approach B / Phase 3; no placeholder files).

Annotation TOML mirrors the fact model minus derived fields. Example:

```toml
schema_version = 1
symbol = "zlibVersion"
category = "library.version"

[applicability]
platforms = ["linux-x86_64"]
architectures = ["x86_64"]
build_conditions = []

[[fact]]
predicate = "return.kind"
certainty = "must"
value = "static_string"
scope = { inputs = "all", platforms = ["linux-x86_64"], build_conditions = [] }
author = { name = "Claude (Anthropic)", kind = "ai-assisted" }
evidence = [
  { kind = "source", source = "zlib-1.3.1", file = "zutil.c", line_start = 27, line_end = 29, sha256 = "..." },
]
```

Line numbers above are illustrative; real values come from the pinned archive.

References are not authored for resolved symbols: the builder resolves
`function_ids` by exact symbol match across all FunctionDB variants of the same
library/version and collects `prototype_ids` from TypeDB. Unresolved symbols
must declare `unresolved_reason` (and `macro_target`/`platforms`) in the
annotation; the builder fails if an annotation claims unresolved but a match
exists, or a symbol with no match lacks a reason. The builder never invents a
reference.

## 7. Builder

`tools/build_semanticdb.py --out-root . [--inputs upstream/inputs]`:

1. Load and schema-check annotations and reviews.
2. Load the 94-entry public API list. The list is **committed** in
   `source/semantics/annotations/zlib/1.3.1/` as one annotation per entry
   (94 files is the list); the builder checks the set against `ZEXTERN`
   declarations in the pinned `zlib.h` when `--inputs` is given.
3. Resolve references from `databases/functions/**` and `databases/types/**`.
4. Compute `fact_sha256`, derive verification and `analysis_use`.
5. Write canonical JSONL (records sorted by `semantic_id`, facts sorted by
   `fact_id`), FPK (kind 22 via `tools/fpk_pack.py`-equivalent code path), and
   stats.
6. Pure Python, no compiler, no container; deterministic regardless of host.

## 8. Validation

Offline (`python3 tools/validate.py`, runs in `validate.yml`):

- Schemas for annotations, reviews, JSONL records, stats, catalog.
- Closed vocabularies: predicates, value types, categories, resource tags,
  build-condition tags, condition grammar, parameter names vs prototypes.
- Canonical JSONL ordering; recompute `fact_sha256`, verification,
  `analysis_use`; reject authored derived fields.
- Reference integrity against FunctionDB/TypeDB JSONL; unresolved rules.
- Review validity (5.8); stale reviews reported.
- FPK ↔ JSONL equivalence; stats and catalog recomputation.

With sources (`python3 tools/validate.py --inputs upstream/inputs`, runs in
`reproducibility.yml` after `fetch_sources.py`):

- Every evidence line range exists in the pinned archive and its SHA-256
  matches.
- Public API set equals the `ZEXTERN` declarations in pinned `zlib.h`.

Reproducibility (`reproducibility.yml`): rebuild SemanticDB and
`git diff --exit-code -- databases/semantics catalog/semantics.toml`.

Reproducibility (same bytes) and semantic accuracy (claims are true) are
separate concerns; passing the former says nothing about the latter. Accuracy
is established only through review now and through approach B later.

## 9. Statistics (`semantics.stats.json`)

- `api_entries` (94), `resolved` (88), `unresolved` by reason.
- `records_with_facts`, `facts_total`, facts by domain, certainty, status,
  `analysis_use`.
- `unknown_rate` = (explicit `unknown` facts + missing predicates in records
  with facts, against the predicate set each record could carry) — defined in
  `SEMANTIC_MODEL.md` precisely; `conflict_rate`; `stale_reviews`;
  `needs_change`.
- `cross_reference_integrity`: counts of checked function/prototype refs.

## 10. Distribution

- Runtime bundle (`functiondb-release.yml`):
  `signatures/semantics/zlib/1.3.1/semantics.fpk` + `SHA256SUMS.semantics`,
  added next to functions/types with the same deterministic staging.
- Metadata archive: `databases/semantics`, `catalog/semantics.toml`, the five
  semantic schemas, `docs/SEMANTICDB.md`, `docs/SEMANTIC_MODEL.md`.
- `catalog/provenance.toml`: the `zlib-1.3.1` provenance entry is extended to
  cover SemanticDB (annotations derived from zlib sources under the Zlib
  license); release gating rules apply unchanged.
- `docs/STATUS.md`, `docs/ROADMAP.md`, `docs/DATA_MODEL.md`,
  `docs/ARCHITECTURE.md`, `schemas/README.md`, `README.md` updated.

## 11. Corpus for this PR

- All 94 entries: record with category, applicability, references or
  unresolved reason.
- ~15 representative functions with detailed facts, chosen to cover distinct
  models: `zlibVersion`, `crc32`, `adler32`, `crc32_combine`, `compress`,
  `compressBound`, `uncompress`, `deflateInit_`, `deflate`, `deflateEnd`,
  `deflateReset`, `inflateInit_`, `inflateEnd`, `gzopen`, `gzclose`,
  `zError`.
- The 5 review targets get the most complete fact sets; every fact is
  `ai-assisted`, `unverified` at merge unless a real human review record is
  added before merge.
- The remaining ~79 entries carry no facts (meaning: unknown).

## 12. Fission follow-ups (separate PRs, not in this repository)

- Central FPK kind registry in `fission-signatures` (10–13 legacy FID,
  20 FunctionDB, 21 TypeDB, 22 SemanticDB, 23+ unassigned) without changing
  any existing binary format. Kind 22 was verified unused across Fission
  `origin/main` and all 700 remote branches on 2026-12-16.
- SemanticDB reader, resolver, FactStore integration honoring `analysis_use`;
  disabled SemanticDB must preserve current analysis behavior.

## 13. Left to the builder

- Internal module structure of `tools/semanticdb.py` and the builder.
- Exact JSON Schema text, within the subset `tools/schema_check.py` supports
  (extend the checker only if a needed keyword is missing, failing loudly as it
  does today).
- Exact fact content for the ~15 functions, subject to the model and to
  citing pinned lines.
- Test case selection, as long as every validator rule has a failing-case test.

## 14. Decisions made during planning and execution

Recorded after implementation; `docs/SEMANTIC_MODEL.md` is the normative
statement of each.

- The CLI (`build`, `cite`, `review-request`) lives in
  `tools/build_semanticdb.py`; there is no separate CLI module.
- Unresolved records (`macro`, `platform_specific`, `not_in_functiondb`) carry
  no facts and empty applicability; a `macro_target` must name an existing
  record and `platform_specific` must list its platforms.
- Build configurations are exact: `build_conditions = []` is the default
  configuration (no optional compile options, matching the FunctionDB pinned
  builds); a non-empty list means exactly those options enabled. Different
  sets are disjoint, and a verification scope covers a fact only with an equal
  set.
- Because facts for different configurations may share a fact key, the
  `fact_id` carries a `~<sorted build conditions joined by +>` suffix when the
  configuration is not the default.
- A contract's target is derived from its condition operands, so contracts on
  different parameters get distinct fact keys.
- Rates: `unknown_rate` = core predicates with no non-`unknown` fact, summed
  over records that have facts, divided by (records with facts × core
  predicates); `conflict_rate` = conflicting facts over all facts.
- A committed review request must be byte-identical to its regeneration from
  the current dataset; the validator fails otherwise.
- Reviews may approve facts of several records; staleness and unknown-fact
  checks run against the whole dataset.
- Final review fixes: a target-less `never` conflicts with a targeted `must`
  of the same predicate; until a verification scope records the condition it
  exercised, `inputs = condition` in a verification scope covers no fact
  (stricter than §5.6's "identical condition", which the scope model cannot
  yet express).
- PR #8 review fixes: `inputs = all` is defined against a baseline input
  domain (memory-safety assumptions only; documented value preconditions must
  be stated as conditions); an open `needs_change` withholds promotion even
  with an approval; overlapping `must` facts with incompatible values are
  `conflicting`; stats report API, reference, authoring and verification
  coverage as separate rates.
