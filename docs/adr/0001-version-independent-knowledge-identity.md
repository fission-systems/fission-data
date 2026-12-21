# ADR 0001: Version-independent knowledge identity

**Status:** Proposed
**Date:** 2026-12-21
**Deciders:** fission-data maintainers (FKB identity and trust owners), with
sign-off from the Fission consumer owner for the resolver contract
**Measurement:** [ZLIB_VERSION_OVERLAP.md](../ZLIB_VERSION_OVERLAP.md)

## Context

[KNOWLEDGE_BASE_DESIGN.md](../KNOWLEDGE_BASE_DESIGN.md) section 4 puts the
library version in every library-scoped canonical ID:
`fndef:zlib:1.3.1:c:sha256:…`, `fninst:…`, `fnimpl:…`,
`symbol:zlib:1.3.1:c-plain:…`, `typedef:…`, `typelayout:…`,
`build:zlib:1.3.1:…` and `semantic:zlib:1.3.1:<symbol>`. Sharing already works
across the builds of one version: the 1.3.1 generation holds 1,763 entities
over O0/O2/Os, 767 of them `shared` and 996 `build_scoped`. Nothing links two
versions, so a second zlib version gets a complete second copy of every
entity.

To size the problem, zlib 1.2.13 was built out of tree with the pinned
toolchain and flags and the unmodified extractors, then compared with 1.3.1.
All numbers below are relative to 1.2.13 / 1.3.1.

| Domain | Shared with current IDs | Shared with a version-free key |
|---|---:|---:|
| TypeDB structural types | 0 | 201 / 202 (100.0% / 99.5%) |
| TypeDB layouts, per opt | 0 | 100.0% / 99.4–99.5% |
| Function declarations (`fndef`) | 0 | 155 / 156 (100.0% / 99.4%); public API 88/88 |
| Symbols | 0 | 155 / 156 (100.0% / 99.4%) |
| Public API prototypes | 0 | 94/94 names, 0 prototype changes |
| Implementations, same normalized code | 0 | O0 70.9%, O2 87.6%, Os 77.9% of 1.2.13 |
| SemanticDB facts re-citable verbatim in 1.2.13 | 0 | 210 / 1,406 (14.9%) |

The measurement established eight facts that shape this decision:

1. **Declarations and types barely changed.** Every struct, typedef and
   prototype of 1.2.13 exists unchanged in 1.3.1, including member and
   parameter names: `z_stream_s`, `gz_header_s`, `internal_state` and
   `inflate_state` are all identical. The only new entity is
   `gz_intmax(void)`, which 1.2.13 compiles only when `INT_MAX` is undefined.
   1.3 rewrote every function definition from K&R to ANSI and removed the
   `OF()` wrappers, but after DWARF normalization no prototype changed.
2. **The version is mostly in the ID prefix.** The digests of `fndef`,
   `symbol` and `typedef` are already version-free: 100% of the 1.2.13
   digests equal their 1.3.1 counterparts. The version enters `fninst`,
   `fnimpl`, `typelayout` and `build` by chaining. `fninst` hashes the full
   `fndef:zlib:<version>:…` string, and the other three hash a build key that
   contains the library version and the archive digest.
3. **Some payload is inherently per version.** Source locations differ for
   176 of 201 shared types and for 155 of 155 shared functions. A shared
   entity cannot carry them in its payload, because the generation assembler
   treats differing payloads of one shared entity as a conflict.
4. **Layouts are per ABI, not per build.** 1,127 layout records across 3
   builds × 2 versions hold only 202 distinct (type, layout) pairs.
5. **Code identity is noisier than source identity.** At O0, 36 functions
   whose body text is identical differ in code. The cause is call
   displacements to `static` functions in the same section, which the
   assembler resolves without relocations, so they shift when neighbouring
   code moves. Implementations must stay per build. Code-level discrimination
   between the two versions rests on 16–17 differing bodies at O2.
6. **Semantic facts do not carry over by text alone.**
   - Only 14.9% of facts have every cited range present verbatim in 1.2.13,
     and only 8 of 232 found ranges are at the same line numbers.
   - The main cause is citations that include function headers: 117 of the
     164 missing ranges fail only on the K&R → ANSI header. If citations had
     been anchored to function bodies, 82.9% of facts would be re-citable.
   - 9 of 94 annotated APIs changed their body.
   - `fact_sha256` binds the evidence, so any re-citation is a new fact hash
     and needs its own attestation.
7. **Migration is cheap now.** All 146 committed facts are `unverified`, no
   human review records exist, and the 883 attestations per shard are
   deterministic tool attestations that the builder can re-issue.
8. **FPK3 is next.** Its planned integer entity IDs, string pool,
   content-addressed storage and incremental generation all depend on the ID
   grammar.

## Options considered

### Option A: Keep the version in IDs and add explicit cross-version equivalence links

Each version keeps its own entities. A new `equivalent_to` relation, attested
like any other claim, links `fndef:zlib:1.2.13:…` to `fndef:zlib:1.3.1:…`
when the digests match.

| Dimension | Assessment |
|---|---|
| Complexity | Medium: a new relation kind, closure rules and consumer traversal |
| Storage | 3,514 entities for two versions, plus about 760 links. Linear growth per version; links grow with version pairs unless chained |
| Migration | None for existing IDs |
| Consumer cost | Every lookup has to follow links to find knowledge from another version |
| Trust | Each link is a claim that needs evidence and attestations, which adds a second trust surface |

**Pros:** no ID change; the version is always visible in the ID.

**Cons:**
- Duplicates 100% of the unchanged types and declarations.
- An equivalence link asserts sameness that a matching key already proves.
- Chained links invite transitive assumptions (1.2.13 ≡ 1.3.1 ≡ 1.3.2) that
  nothing attested.
- FPK3 would store the same strings and payloads once per version.

### Option B: Version-free content-addressed identity for structural and declaration entities, with version applicability as attested claims

Remove the library version from `fndef`, `fninst`, `symbol`,
`typedef`/`typeinst` and semantic subjects. The key preimage is the
normalized declaration, which the data already shows is version-free. A
separate version-applicability claim records that an entity is present in
library version V, with V's extraction as evidence. No version is ever
assumed. Build-specific entities keep their scope:
- `fnimpl`;
- `typelayout`, per ABI and build;
- `build`;
- runtime plans and observations;
- `library:native:zlib:<version>`.

| Dimension | Assessment |
|---|---|
| Complexity | Medium: an identity ruleset bump, an applicability record kind, and moving per-version payload into applicability |
| Storage | 2,754 entities (−21.6%) plus 1,524 per-version applicability rows |
| Migration | Deterministic old → new manifest; dependent attestations go stale |
| Consumer cost | One entity per declaration; version selection becomes an applicability filter |
| Trust | Applicability is a normal attested claim, and only attested versions apply |

**Pros:**
- Matches the measured reality: 100% of old declarations and types are
  shared.
- Uses digests that already exist.
- Removes duplication at the source rather than linking it.

**Cons:**
- IDs no longer say which version they came from; consumers must read
  applicability.
- Per-version payload (source location, version-specific member names) has to
  leave the entity.

### Option C: Hybrid (B, plus ABI-keyed content-addressed layouts, plus content-addressed code payloads)

C is B with two refinements that the data supports:

1. **Content-addressed `typelayout`.** The layout key becomes structural type
   ref + complete target context (`abi_ref` included) + `layout_ruleset_version`
   + `layout_sha256`. Build identity leaves the key. A per-build "layout
   observed" row, attested by the builder, records which build produced which
   layout. Two builds with different layouts for one type yield two layout
   entities, never a conflict.
2. **Content-addressed code payloads.** `fnimpl` stays a build-scoped entity
   with an unchanged key structure. In FPK3, its bulky payload (code hashes,
   relocations) is stored as content-addressed blobs.

| Dimension | Assessment |
|---|---|
| Complexity | Medium-high: B plus a layout ruleset bump and a layout-observation row kind |
| Storage | 1,829 entities (−48.0%) plus 1,524 applicability rows and 1,127 layout-observation rows. Implementation payloads: 835 records → 490 distinct code bodies |
| Migration | One combined bump of the identity and layout rulesets, with one manifest |
| Consumer cost | As B; layout lookup becomes (type, ABI context) → layout, with build observations as evidence |
| Trust | Layout trust attaches to observed (build, layout) rows, so a new build adds an observation without staling the layout |

**Pros:**
- The largest reduction.
- Aligns identity with FPK3's content-addressed storage.
- Also helps single-version generations: 1.3.1 alone drops from 565 layout
  records to 202 layout entities.

**Cons:**
- More change in one step.
- Layout-affecting compiler flags must be part of the target or ABI context,
  or the content address keeps layouts honest by splitting them.

## Trade-off analysis

- **Duplication vs links (A against B/C).** The data shows near-total identity
  for declarations and types and 70–88% for code. Under A that would be
  stored twice and then asserted equal with extra claims. B and C store it
  once and state per-version presence as evidence. A's one advantage, version
  visibility in the ID, is reproduced by the applicability claim, which
  carries evidence where an ID prefix carries none.
- **Assumed compatibility.** All three options can avoid it. Under A it
  depends on link discipline; under B and C it is structural, because an
  entity applies only to versions with an applicability claim.
- **Layouts (B against C).** B keeps 1,127 layout records that hold 202
  distinct facts. The design already says `layout_sha256` "does not include
  optimization levels that do not affect layout"; C makes the key follow that
  statement.
- **Implementations.** No option shares `fnimpl` entities across versions.
  The neighbour-displacement noise and the build-specific discriminator make
  per-build identity correct. C shares only their payload bytes.
- **Semantic facts.** No option can carry facts automatically: only 14.9% are
  verbatim re-citable. What B and C add is a single version-free fact claim
  with per-version evidence bindings. A would need one copy of the fact per
  version plus a link.

## Decision

Adopt **Option C**.

1. **Version-free identity.**
   - `fndef`, `fninst`, `symbol`, `typedef` and `typeinst` drop the version
     segment: `fndef:<library>:<language>:sha256:<digest>`,
     `symbol:<library>:<scheme>:sha256:<digest>` and so on. The library stays
     in the ID; a fork or renamed library is a different library.
   - `fninst` hashes the version-free `fndef` ID.
   - The key preimages are unchanged apart from the new
     `identity_ruleset_version`.
2. **Version-invariant payload only.** A shared entity's payload must be
   identical in every version it applies to. Source locations, citation line
   numbers and any member or parameter display name that differs between
   versions move into the per-version applicability claim. If a field
   differs, the assembler reports it as a conflict, exactly as it already does
   for differing shared entities across builds. Version is never resolved by
   ordering.
3. **Version applicability is an attested claim.**
   - A new record kind states that entity E is present in
     `library:native:<library>:<version>`. Its evidence is that version's
     pinned extraction: archive digest, build, and the FunctionDB/TypeDB rows
     that produced E.
   - Deterministic builders emit it with a test attestation, as they attest
     records today.
   - A version without such a claim is `unknown` for E. Applicability is
     never interpolated: an entity attested for 1.2.13 and 1.3.1 says nothing
     about 1.3.
4. **Build-scoped entities keep their scope.**
   - `fnimpl` (`fninst` + `build` + discriminator);
   - `build`, whose key keeps the library version and archive digest;
   - runtime plans and observations;
   - the library package entity itself.

   Implementation payloads are stored content-addressed in FPK3.
5. **Layouts are content-addressed per ABI.** The key is `typelayout` = type
   ref + target context + `layout_ruleset_version` + `layout_sha256`. Build
   membership becomes attested layout-observation rows.

### How a SemanticDB fact becomes valid for another version

- **Fact claim.** The fact claim is the version-free part:
  - subject (`fndef`/`symbol` ref);
  - `predicate`, `certainty`, `value`, `condition` and `scope`;
  - a hash that excludes evidence.

  It is shared across versions.
- **Version binding.** A version binding is a separate claim:
  `(fact claim hash, library version, evidence set)`. The evidence set lists
  file, line range and SHA-256 of the lines in **that** version's pinned
  archive. Today's `fact_sha256` (claim plus 1.3.1 evidence) maps one-to-one
  to the 1.3.1 binding.
- **Re-citation.** To bind a fact to version V, a deterministic tool searches
  each cited range's exact text in V's archive, at any offset.
  - A unique match yields a candidate binding with V's line numbers. Because
    the text is identical, the line-range SHA-256 is identical too.
  - Ambiguous matches and misses go to manual re-citation.

  On zlib this splits as follows:

  | Re-citation outcome | Facts |
  |---|---:|
  | Automatic candidates (every range matches once) | 156 (11.1%) |
  | Manual: some range matches more than once | 54 (3.8%) |
  | Manual: some range not found | 1,196 (85.1%) |
  | **Manual in total** | **1,250 (88.9%)** |

  The 14.9% quoted elsewhere counts every fact whose ranges all occur
  verbatim, so it includes the 54 ambiguous ones.
- **Applicability.** A fact applies to V only when a V binding exists, every
  cited range has been re-verified against V's archive, and the binding
  carries attestations that the trust policy accepts for V. Reviews and tests
  of the 1.3.1 binding do not attest the 1.2.13 binding. They target a
  different hash, and partial-scope attestations never promote uncovered
  scope (design section 3).
- **Authoring guidance.** Cite function bodies rather than whole definitions
  unless the fact is about the signature. Take prototypes from TypeDB rather
  than citing header text. The measurement shows body-anchored citations
  would raise verbatim re-citable facts from 14.9% to 82.9% on this version
  pair (before ambiguous matches are set aside).

### Resolver behaviour when the target's library version is uncertain

1. **Collect candidates.** Gather candidate versions from FunctionDB matches.
   Each matched `fnimpl` belongs to a build, and each build to one library
   version. Score each candidate version by:
   - matched functions;
   - discriminating matches: hashes present in that version and absent in
     another candidate;
   - contradicting matches: hashes that only other candidates have.
2. **Pick a version only when the evidence supports it.** Select a single
   version only if it has at least one discriminating match and no
   contradicting match. Otherwise the result is ambiguous. On zlib O2, 107 of
   1.3.1's 124 distinct code bodies also occur in 1.2.13. A target that links
   only `adler32`/`crc32`-style code is therefore legitimately ambiguous.
3. **When ambiguous, apply only knowledge attested for every candidate.** For
   each candidate set:
   - a type, declaration or symbol must have an applicability claim for each
     candidate version;
   - a semantic fact must have a trusted binding for each candidate;
   - a layout must be the same content-addressed layout for the consumer's
     ABI context in each candidate.

   Anything attested for only some candidates is withheld, with a diagnostic.
4. **Never apply unattested versions.** Knowledge is never applied for a
   version outside the attested set. The resolver reports the candidate set,
   the scores and the reason in its provenance output, which the existing
   resolver provenance can carry.

### Impact on FPK3, and why this decision comes first

- **Integer entity IDs.** FPK3 maps canonical IDs to integers. With
  version-free IDs, one integer names one declaration or type across all
  versions. Per-version presence becomes a compact
  `(entity_int, version_int, attestation_int)` table, not a second integer
  for the same thing.
- **String pool.** Version-free IDs and shared payloads remove per-version
  duplicate strings: names, type expressions and ID prefixes.
- **Content-addressed storage.** In C, entity keys and storage addresses are
  the same digests:
  - layouts collapse to 202 for two versions;
  - code payloads collapse from 835 to 490;
  - semantic fact claims are stored once.
- **Incremental generation.** Adding version V+1 means extracting it and
  computing keys. Unchanged entities only gain applicability rows; changed
  ones add new entities. Under the current scheme, every version rewrites
  everything.
- **Ordering.** FPK3 bakes the ID grammar into its primary-key index, string
  pool and integer assignment. Deciding identity after FPK3 would force an
  FPK3 revision and a second consumer migration for Fission. Deciding it first
  means one identity bump, one migration manifest and one container change,
  while no human reviews exist that would go stale.

## Consequences

**Easier:**
- Adding library versions; deduplicated storage.
- Asking "which versions does this apply to" from explicit evidence.
- Incremental FPK3 generation.
- Fewer layout records per version.

**Harder:**
- Every consumer query needs a version context or a candidate set, and must
  apply the applicability filter.
- Builders must split version-varying payload from shared entities.
- Semantic tooling must manage fact claims and per-version bindings separately.
- Re-citation needs tooling plus review capacity: 85% of facts in this pair
  need a human.

**Unchanged:**
- Implementations stay per build.
- Trust materialization rules, stale-attestation handling and fact-level
  trust as the consumption unit.

**To revisit:**
- Whether a verbatim re-citation made by a registered tool authority may
  inherit a review at a capped policy level (see open questions).
- The legacy `type:`/`function:` aliases, which stay dataset-scoped.

## Migration

This follows design section 5, "Version axes":

1. **Bump rulesets.**
   - `identity_ruleset_version` 1.1.0 → 2.0.0: new ID grammar without the
     version segment, and `fninst` over version-free `fndef`.
   - `layout_ruleset_version` 1.0.0 → 2.0.0: content-addressed per-ABI
     `typelayout`.
   - `schema_version` for the version-applicability, layout-observation and
     semantic-binding record kinds.
   - `trust_policy_version` only if the inheritance question below is decided
     in favour of inheritance.
2. **Write the migration manifest.** It is deterministic and maps every
   old ID → new ID:
   - `fndef`/`fninst`/`symbol`/`typedef`: 1 → 1 per version, and many → 1
     across versions;
   - `typelayout`: 565 → 202 for 1.3.1;
   - `fnimpl`: 1 → 1, with a new `fninst` ref;
   - old `fact_sha256` → (fact claim hash, 1.3.1 binding hash).

   The manifest is dual-written beside the generation during the transition.
   Legacy aliases resolve through it, as they already do through the
   compatibility table.
3. **Handle stale attestations.** Every attestation whose claim or ruleset
   hash changes is stale, and the builder re-issues the deterministic tool
   attestations. Today there are 883 test attestations per shard and no human
   reviews. If human reviews exist by migration time, they are stale, not
   carried. The migration emits a review request listing the unchanged claims
   for re-attestation.
4. **Regenerate.** Regenerate the 1.3.1 generation under the new rulesets and
   validate reference closure. The applicability, binding and observation
   rows must close to existing entities and evidence.
5. **Add 1.2.13 only after the migration.** Its applicability and semantic
   bindings follow the rules above; no fact is bound without re-verified
   evidence.

## Open questions

1. **Review inheritance.** May a tool-made verbatim re-citation inherit a
   human review of another version's binding? If so, at what policy cap
   (`hint`?), and under which `trust_policy_version`? The default in this ADR
   is no.
2. **Display-name drift.** Should member and parameter names enter the
   version-free type and declaration key? This would make a rename a new
   entity rather than a per-version display claim. The pair measured here has
   no such drift, so it is not yet urgent.
3. **Layout context.** Which compiler flags (for example `-fpack-struct`,
   `-fshort-enums`) belong in the target or ABI context and which are covered
   by the content address alone? A new layout entity for the same ABI context
   should be surfaced to the consumer as an ABI ambiguity.
4. **Citation anchors.** Should evidence gain a structured anchor (function +
   body-relative range) in addition to file + line range + SHA-256, so that
   re-citation does not depend on text search? This would need a SemanticDB
   schema change.
5. **Version ranking.** How should the resolver weigh build mismatch (for
   example an O0 target matched against O2 data) against version
   discrimination when ranking candidates?
