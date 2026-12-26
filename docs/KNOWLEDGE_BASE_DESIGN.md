# Fission Knowledge Base — integrated design

Status: design specification for `fkb-1.0.0`, partially implemented. The
Phase 0 core contracts and the Phase 1 zlib slices are in this repository
([`PHASE1_ZLIB.md`](PHASE1_ZLIB.md)); the C++, Rust and Go packs (Phases 2–4),
packaging and the `fkb-*` release (Phases 5–6) are not implemented. See
[`STATUS.md`](STATUS.md) for the status of each area.

Two later changes matter for the runtime and release parts of this document:
FKB has a single-file runtime image, [FPK3](FPK3_SPEC.md), to be shipped per
target ([ADR 0002](adr/0002-fpk3-distribution.md)), and Fission removed its
resource installer and its FID engine.

This document combines the earlier nine-database integration design with the
multi-language Knowledge Base proposal. It defines the target architecture for
Fission Knowledge Base (FKB): one versioned knowledge product with nine
bounded domains, shared schema and provenance, and first-class language
Knowledge Packs for C, C++, Rust and Go. The public release unit is always one
`fkb-X.Y.Z` generation.

The normative details of the existing FunctionDB, TypeDB and SemanticDB data
remain in their documents ([`FUNCTIONDB.md`](FUNCTIONDB.md),
[`TYPEDB.md`](TYPEDB.md), [`SEMANTIC_MODEL.md`](SEMANTIC_MODEL.md)). This
document extends those contracts; it does not weaken them.

## Relationship to existing documents

| Document | Relationship to this design |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Its nine target domains and repository boundaries are retained. Its target layout and "future databases" table are superseded by the target layout in [section 1](#1-overall-architecture) once implementation begins. Its no-ABIDB boundary stays: calling-convention mechanics remain Fission's SLEIGH/CSPEC responsibility. |
| [`DATA_MODEL.md`](DATA_MODEL.md) | Its v1 identifiers (`function:`, `type:`, `semantic:`) remain valid and are preserved. Common envelope v2 and the extended reference model in sections 3–4 generalize it. |
| [`ROADMAP.md`](ROADMAP.md) | Its quality-first rule and P0 trust gates remain. Independent `functiondb-*` public tags are replaced by the single `fkb-*` release stream. Internal milestones stay private until FKB 1.0.0. |
| [`SEMANTIC_MODEL.md`](SEMANTIC_MODEL.md) | Remains normative for SemanticDB facts. Its fact-level hash binding, independent review and derived `analysis_use` are generalized to all domains. |
| [`DATA_POLICY.md`](DATA_POLICY.md) / [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) | Their provenance, license and byte-for-byte rebuild rules are extended to nine domains and four language packs. |
| [`FISSION_INTEGRATION.md`](FISSION_INTEGRATION.md) | Its current FunctionDB/TypeDB consumer behaviour is the baseline that the consumer contract in section 9 must generalize. |
| FreshBench | Independent evaluation repository. It owns corpora and scoring; this repository owns the data and the release facts FreshBench needs for ablation and leakage checks (section 11). |

Language support, data coverage, implementation status and verification status
are four separate claims. No document, manifest or UI may treat "schema
exists", "importer implemented" or "record built" as "language supported" or
"knowledge verified". Section 13 defines the coverage ledger that keeps them
separate.

---

## 1. Overall architecture

One Fission Knowledge Base is projected into nine bounded domains. Release
object, identity namespaces, envelope, provenance, trust, schema registry,
reference integrity, installation generation and the public contract are
shared. A domain is a logical view, not a separately versioned product. A
language is a supported dimension and pack, not a separate database.

```text
                         Fission Knowledge Base (fkb-X.Y.Z)
      Shared: envelope v2 · identity · provenance · trust · schema registry
              reference integrity · FPK registry · generation manifest
  ┌───────────┬───────────┬───────────┬───────────┬───────────┐
  │ Function  │   Type    │ Semantic  │Provenance │  Runtime  │
  ├───────────┼───────────┼───────────┼───────────┼───────────┤
  │ Compiler  │  Library  │  Pattern  │  Symbol   │           │
  └───────────┴───────────┴───────────┴───────────┴───────────┘
            ▲ language Knowledge Packs: c · cpp · rust · go
            │ schema extensions · layout/mangling/ABI descriptors ·
            │ importers · vocabularies · evidence requirements · fixtures
  ┌───────────────────────────────────────────────────────────┐
  │ fission-data: knowledge infrastructure (this repository)  │
  ├───────────────────────────────────────────────────────────┤
  │ Fission: loader, SLEIGH/CSPEC, NIR/HIR, type recovery,    │
  │ semantic analysis, emulator, TTD, solver, output backends │
  ├───────────────────────────────────────────────────────────┤
  │ FreshBench: corpora, ground truth, scoring, KB ablation,  │
  │ generalization, correctness and performance evaluation    │
  └───────────────────────────────────────────────────────────┘
```

### Responsibility split

| Repository | Owns | Must not own |
|---|---|---|
| `fission-data` | Knowledge records, language packs, schemas, validation, provenance, evidence/attestations, release generations, FPK tables | Analysis algorithms, decompiler output backends, benchmark answers |
| Fission | Consumers, analysis and decompilation, output syntax, runtime observation tooling, resource installation | Canonical knowledge records, trust values or benchmark corpora |
| FreshBench | Evaluation corpora, scoring, ablation harness, generalization studies, leakage audits | KB source records or the definitions of truth in KB data |

Knowledge only describes *what is known and why*. Whether Fission can exploit a
fact to restore a Rust `Vec::push` call site, produce Rust syntax, or recover
async state-machine structure is a Fission capability tracked in Fission, not
in this repository. A language pack may contain structured facts a consumer
can use for those goals, but no claim here implies a decompiler output feature.

### Target repository layout

The target layout follows the multi-language proposal. Existing trees are
migrated incrementally; compatibility is defined in the migration mapping
below and no empty placeholder directories are committed.
[ADR 0004](adr/0004-rust-only-tooling.md), accepted later, puts the tooling
that this layout lists under `tools/` and `packaging/` into
`rust/fission-data` and `cargo xtask`.

```text
fission-data/
├── schemas/
│   ├── common/          envelope v2, identity, trust, references, catalogs
│   ├── functions/       ...
│   ├── types/
│   ├── semantics/
│   ├── provenance/
│   ├── runtime/
│   ├── compilers/
│   ├── libraries/
│   ├── patterns/
│   └── symbols/
├── packs/
│   ├── c/               pack manifest, extensions, vocabularies, importers
│   ├── cpp/
│   ├── rust/
│   └── go/
├── catalog/             generated/reviewed inventories (single KB catalog)
├── datasets/            canonical JSONL, FPK and stats per domain/dataset
├── fixtures/            minimal licensed source fixtures and scenario specs
├── toolchains/          pinned container/build definitions and digests
├── xtask/               builders, validators, pack framework, packaging
├── tests/               unit, cross-domain, compatibility, release tests
├── benchmarks/          data-quality measurements (not FreshBench)
├── migrations/          deterministic v1→v2 and layout migrations
├── packaging/           runtime/metadata archive composition and manifests
└── docs/
```

Mapping from the current layout during migration:

| Current | Target |
|---|---|
| `databases/functions/...`, `databases/types/...`, `databases/semantics/...` | `datasets/<domain>/...` with identical record payloads during v2 migration |
| `catalog/functions.toml`, `types.toml`, `semantics.toml` | Integrated `catalog/` entries; legacy files remain readable until the migration completes |
| `source/semantics/` | `fixtures/` inputs and evidence sources; review records stay under a provenance-controlled path |
| `cargo xtask` builds and image pins | `toolchains/` definitions invoked by `cargo xtask` |
| `.github/workflows/release.yml` packaging | `packaging/` composition sourced from one manifest |
| `upstream/inputs` | Unchanged local download cache (not committed) |

The runtime archive keeps the legacy-compatible `signatures/<domain>/...` tree
and `SHA256SUMS.<domain>` names (section 8). Moving authoring paths is not a
runtime consumer change. [ADR 0005](adr/0005-release-contract.md) (proposed)
replaces that tree with one FPK3 image for FKB releases.

### Repository scope boundary with FreshBench

FreshBench evaluation inputs, ground truth and expected outputs are never
committed here. Datasets record the fixture and source provenance that produced
them; the release workflow enforces an allowlist of pinned sources and rejects
FreshBench identifiers or paths (section 11).

---

## 2. Nine domains: responsibilities and dependencies

| Domain | Question it answers | Owns | Must not own |
|---|---|---|---|
| FunctionDB | Which code is this function, and which definition/instance does it realize? | Code hashes, relocation masks, size, object/symbol membership, build-specific function implementation identity, callable definition/instance identity and links | Demangled names, layout, effects, runtime observations |
| TypeDB | What is the program's structured type and ABI layout? | Structured type expressions, nominal definitions, generic type instantiations, layout, prototypes, vtable/RTTI/interface/drop descriptors, structural and layout hashes | Function code identity, mangling strings, runtime traces |
| SemanticDB | What does a function or API declaratively do? | Per-fact behavior claims, conditions, scope, evidence, review state | Instruction semantics, call-shape implementation, observed traces, compiler transforms |
| ProvenanceDB | Where did every artifact and fact come from, and what is its trust state? | Evidence objects, derivations, license binding, attestations, review/test/proof records, trust materialization inputs | Semantic values themselves |
| RuntimeDB | What was observed when this fixture executed? | Inputs/fixture digest, environment, build refs, layered raw/normalized observations, observation contracts, sanitizer results, replay records | General "always true" semantic claims, static runtime layout knowledge |
| CompilerDB | Which toolchain, ABI and build produced this artifact? | Compiler identity, language/version, target triple, ABI identity, flags, build graph, toolchain digests, reproducibility fingerprints | Library meaning, symbol ownership |
| LibraryDB | Which package, version and variant does knowledge belong to? | Package/version identity, components, dependencies, public surface inventory, variants, license bindings, language ecosystem and edition/runtime line | Individual code fingerprints or binary addresses |
| PatternDB | Which reusable structural features can nominate a candidate? | Pattern rules (bytes/masked bytes/IR/CFG/function-start), language/compiler/runtime detection evidence, applicability, positive/negative fixture results | Canonical entity identity; a match is only a candidate |
| SymbolDB | What is this name, how is it mangled, and how do generic definitions and instances relate? | Linkage-name identity, mangling scheme and mangled form, aliases/display names, visibility/import/export/ordinal, definition and generic-instance relation records | Code hashes, type layouts, semantic effects |

Static language-runtime knowledge is not RuntimeDB data. Rust niche-layout and
drop-glue descriptors, Go slice/interface layouts, `pclntab` decoding rules,
GC pointer maps and constructor/destructor conventions are owned by TypeDB
(layout and structured type facts), CompilerDB (ABI/runtime-line descriptors
and build facts) and the language packs' normative schemas and vocabularies.
RuntimeDB contains only observations produced by executing a pinned build in a
pinned environment.

### Dependency graph

```text
ProvenanceDB evidence  <──── every record, artifact and attestation
        ▲      ▲
        │      └──────────── Trust materialization ──> consumer_policy
        │
LibraryDB ──> CompilerDB ──> FunctionDB <──reports── SymbolDB
    │              │              ▲  │
    │              └──> TypeDB ────┘  └──> SemanticDB
    │                     ▲  │               ▲
    │                     │  └───────────────┘
    └──────────────> PatternDB ──candidate matches──> FunctionDB / SymbolDB / TypeDB / LibraryDB / CompilerDB compiler
                           ▲
RuntimeDB ──executes──> CompilerDB build + LibraryDB variant + fixture digest
```

Two graphs are validated separately: the **generation/build dependency graph**
that determines how the release is produced and owned, and the **knowledge
relation graph** that describes entities and their facts. Only the first is
globally acyclic; knowledge relations may contain cycles where the domain means
them (recursive types, symbol association, observation links).

Generation/ownership rules (must be a DAG at the release gate):

- LibraryDB is referenced by all dataset-bearing domains; it does not reference
  FunctionDB/TypeDB/SemanticDB.
- CompilerDB references LibraryDB and sources; it does not reference semantic
  claims.
- FunctionDB owns callable definitions/instances/implementations. Definitions
  and instances are build-independent and reference LibraryDB; implementations
  additionally reference CompilerDB builds and LibraryDB.
- SymbolDB owns name/mangling and definition↔instance relation records for
  callables and types; its records are build-independent and reference
  FunctionDB/TypeDB entity IDs.
- TypeDB owns platform-independent structural type entities and separate
  build/target-scoped layout records. Structural records reference
  FunctionDB definitions/instances; layout records reference the structural
  type and CompilerDB build.
- SemanticDB references SymbolDB entities, FunctionDB definitions/instances,
  TypeDB structural types/prototypes and CompilerDB build conditions.
- PatternDB references evidence, fixtures and positive/negative entities; its
  matches may target FunctionDB/SymbolDB/TypeDB/LibraryDB entities and
  CompilerDB `compiler` descriptors but never create a canonical identity.
  Toolchain-detection patterns target one compiler descriptor per family,
  which names no version, and never a CompilerDB `build`: a detection nominates
  which toolchain produced an unknown binary, not which pinned build did.
  Library-detection patterns likewise target one LibraryDB package per library,
  with the fixed version `any`. A version, when the binary states one, is read
  from the binary and belongs to the answer, not to an identity
  ([`DETECTION_RULES.md`](DETECTION_RULES.md)).
- RuntimeDB references FunctionDB implementations, CompilerDB builds,
  LibraryDB variants and fixtures; it does not reference SemanticDB claims as
  proof of an observation (evidence links go through ProvenanceDB).
- ProvenanceDB evidence/attestation primitives are immutable inputs to trust
  materialization and are not themselves envelope-v2 trust records.
- ProvenanceDB and trust are cross-cutting. Evidence derivation and attestation
  target edges are acyclic; attestations never derive from the records or trust
  values they support (section 3).

Reference-edge policy (enforced per edge label, not as a global cycle ban):

| Relation kind | Cycle policy | Validation |
|---|---|---|
| Build / toolchain dependency, dataset ownership, provenance derivation | Forbidden | topological closure; any cycle is a release failure |
| Attestation → claim/evidence target | Forbidden (attestation itself is not a claim input) | claim hash excludes trust and attestations; section 3 |
| Symbol association (FunctionDB/SymbolDB implementation, definition/instance/symbol refs) | Allowed as one bidirectional mapping | both directions resolve to the same pair; no unmatched one-sided refs; no identity creation from ambiguity |
| Generic definition → instance, type instantiation expansion | Allowed between entities; expansion edges must be well-founded | instantiation arguments match canonical definition parameters; recursive instantiation must pass through a nominal/indirection boundary; no infinite structural expansion |
| Recursive type reference (struct/class/enum/interface referring to itself or mutually) | Allowed by pointer/reference/indirection; by-value containment cycles forbidden unless the pack proves zero-size legal | layout validator builds by-value containment graph and rejects infinite-size cycles; recursion depth bounded and reported |
| Semantic/type knowledge references (for example callbacks, aliases, trait implementations) | Allowed | references resolve; domain-specific validation rules apply; no build-order dependency is implied |
| Runtime observation links to build/function/fixture | Allowed | refs resolve; observations never act as semantic proof |
| Pattern candidate match links | Allowed | matches resolve but never create canonical identity or alter FunctionDB ownership |

The generation graph produces datasets in dependency order (for example
LibraryDB and CompilerDB before datasets that reference build IDs). Knowledge
relations are validated after all records exist and use their own edge
policies, so a bidirectional FunctionDB↔SymbolDB mapping or a recursive type
is valid while a build-dependency cycle is fatal.

---

## 3. Common envelope v2

Envelope v2 has a shared core plus **domain profiles**. Not every domain has
the same refs: build-scoped records carry `library_ref` and `build_refs`,
build-independent entities do not reference builds, and ProvenanceDB evidence/
attestation primitives are not trust-wrapped by the envelope at all. Domain
payloads are validated by domain schemas with language-pack extensions.

A build-scoped implementation record example:

```json
{
  "schema": "fission-kb/functions/2",
  "domain": "function",
  "record_kind": "implementation",
  "entity_id": "fnimpl:zlib:1.3.1:c:sha256:<implementation-key-digest>",
  "record_id": "fnimpl:zlib:1.3.1:c:sha256:<implementation-key-digest>",
  "legacy_ids": ["function:zlib:1.3.1:linux-x86_64:deflate.o:deflate"],
  "dataset_id": "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
  "language": "c",
  "library_ref": "library:native:zlib:1.3.1",
  "applicability": {
    "languages": ["c"],
    "targets": [
      {
        "architecture": "x86_64",
        "os": "linux",
        "binary_format": "elf",
        "endianness": "little",
        "pointer_width": 64,
        "data_model": "LP64",
        "abi_ref": "abi:sysv-amd64"
      }
    ],
    "build_refs": ["build:zlib:1.3.1:sha256:<build-spec-digest>"]
  },
  "payload": {},
  "evidence_refs": ["evidence:source:sha256:..."],
  "attestation_refs": ["attestation:test:sha256:..."],
  "trust": {
    "origin": "source_verified",
    "derivation": "deterministic_generated",
    "scopes": [
      {
        "scope_id": "sha256:<scoped-applicability-digest>",
        "targets": [
          {
            "architecture": "x86_64",
            "os": "linux",
            "binary_format": "elf",
            "endianness": "little",
            "pointer_width": 64,
            "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"
          }
        ],
        "build_refs": ["build:zlib:1.3.1:sha256:<build-spec-digest>"],
        "verification": "tested",
        "consumer_policy": "strong_hint"
      }
    ]
  },
  "claim_sha256": "<JCS claim SHA-256>",
  "record_sha256": "<JCS final-record SHA-256>"
}
```

### Target context and domain profiles

Target is a single complete tuple, never independent OS/architecture/ABI arrays
that could be combined into an impossible target. A target context is
`{architecture, os, binary_format, endianness, pointer_width, data_model,
abi_ref}`; `abi_ref` resolves to a CompilerDB/pack ABI descriptor (ABI identity
and data-model rules, not calling-convention implementation). A language pack
declares which target contexts are valid; the validator rejects a target tuple
that is incomplete or not in the pack's allowed set. `build_refs` is separate
from the target tuple because several builds share one target.

The profile matrix is also machine-readable in
`schemas/common/domain-profiles.toml` and enforced with cross-field checks by
`rust/fission-data/src/kb/envelope.rs` (JSON Schema alone does not express required/forbidden
profile refs or derived-hash rules).

| Domain / record kind | `library_ref` | `applicability.build_refs` | Trust-bearing envelope |
|---|---|---|---|
| LibraryDB package/variant | omitted (identity itself) | forbidden | yes |
| CompilerDB compiler descriptor | omitted | forbidden | yes |
| CompilerDB build | required | forbidden (would self-reference; payload references `compiler_ref` and build ID is the entity) | yes |
| ProvenanceDB evidence/attestation | n/a | n/a | **no**: immutable provenance primitives with their own schemas and content digests; never carry `attestation_refs`, `trust`, `claim_sha256` or `record_sha256` |
| FunctionDB `fndef` / `fninst` | required | forbidden (build-independent declaration/instance) | yes |
| FunctionDB `fnimpl` | required | required (>=1, non-empty) | yes |
| SymbolDB `symbol` / `symdef` / `syminst` | required | forbidden (names/relations are build-independent; occurrence evidence may point to observations) | yes |
| TypeDB structural `typedef` / `typeinst` | required | forbidden | yes |
| TypeDB `typelayout` | required | required | yes |
| SemanticDB record/facts | required | optional; when build-specific it references CompilerDB build IDs | yes (fact-level trust rules) |
| RuntimeDB observation | required | required | yes |
| PatternDB rule/validation | optional for language/architecture-wide rules | optional only on validation evidence; rule applicability uses target contexts | yes |

Consequences enforced at the release gate:

- LibraryDB records never reference CompilerDB builds, and CompilerDB builds
  reference LibraryDB, so the generation DAG holds.
- `applicability` is present when the record makes a scoped claim; empty
  arrays are never placeholders. For build-independent records `targets` may be
  omitted to mean the pack-defined language-wide domain, not an empty list of
  platforms. Records with a required `build_refs` must have at least one build
  ref that resolves and never refer to the record's own build entity.
- ProvenanceDB evidence and attestation objects form their own immutable
  schema layer and are not enveloped with trust or attestation refs, which
  removes the "attestation of attestation" regress. Release-level provenance
  attestations (`fission-kb-X.Y.Z.intoto.jsonl`) live outside both archives and
  are not part of the ProvenanceDB trust-materialization input for records
  they sign (section 12).
- `library_ref` is a reference into LibraryDB only for records that describe a
  library artifact; it is never a required self-reference in LibraryDB.

Rules:

1. **Authored vs derived.** `schema`, `domain`, `record_kind`, ids,
   `legacy_ids`, `dataset_id`, `language`, `applicability`, `payload`,
   `evidence_refs` are authored or build-derived inputs. `attestation_refs` is
   materialized as the sorted set of applicable ProvenanceDB attestation IDs
   (attestations are the source of truth). `claim_sha256`, `trust` and
   `record_sha256` are derived by the builder. A validator rejects authored
   `trust`, `claim_sha256`, `record_sha256`, `verification`, `consumer_policy`
   or `analysis_use` fields. This extends SemanticDB's existing rule to v2;
   `analysis_use` remains a v1 derived field and is migrated to
   `consumer_policy` plus verification scope as defined below.
2. **Three hashes, no cycle.** All hashes use RFC 8785 JSON Canonicalization
   Scheme (JCS) bytes. The preimages are distinct:
   - `claim_sha256 = SHA-256(JCS({schema, domain, record_kind, entity_id,
     record_id, legacy_ids, dataset_id, language, library_ref, applicability,
     payload, evidence_refs}))`, omitting fields absent in the record's domain
     profile and sorting/de-duplicating `legacy_ids` and `evidence_refs`.
     Excluded: `attestation_refs`, `trust`, `claim_sha256`, `record_sha256`
     and any other derived field. Including `legacy_ids` in the claim preimage
     means an alias mapping cannot be silently altered while preserving a
     claim hash or attestation. Legacy aliases are compatibility evidence, not
     source-level facts: their integrity is checked by the migration manifest
     and dataset-scoped alias index, and a claim cannot be attested as a true
     v2 identity solely by adding a legacy alias. For fact-structured domains
     the domain defines a fact-level claim hash (`fact_sha256` in SemanticDB,
     computed from fact claim inputs only, excluding author and derived
     fields); the record claim covers the sorted fact hashes and record claim
     inputs. Attestations bind to claim/fact hashes, never to `record_sha256`
     or `trust`.
   - `attestation_sha256 = SHA-256(JCS(attestation body))`, where the body
     contains kind, target claim/fact hash, normative ruleset hashes (the
     relevant subset of `identity_ruleset_version`, `schema_version`,
     `layout_ruleset_version` and `trust_policy_version`; section 5), and
     evidence/reviewer/proof references, result and deterministic metadata. The attestation ID is
     `attestation:<kind>:sha256:<attestation_sha256>`. Attestations cannot
     reference the record whose trust they help derive; review records that
     historically referenced record hashes require a human migration bridge
     (below).
   - `record_sha256 = SHA-256(JCS(final record with record_sha256 omitted))`.
     It covers claim fields, sorted `attestation_refs`, `claim_sha256` and
     materialized `trust`. Adding an attestation changes the record digest and
     trust without invalidating earlier attestations; changing a claim changes
     `claim_sha256` and makes attestations for the old claim stale.
   - SemanticDB v1 hashes in `SEMANTIC_MODEL.md` are preserved as migration
     inputs, not interpreted as v2 hashes. The migration computes v1 legacy
     hashes and v2 claim/fact hashes and records both in a migration manifest.
     Automatic re-binding of a v1 review to a v2 hash/ruleset is prohibited:
     preserving a review requires a separate human-approved
     `migration-bridge` attestation (or explicit human re-review) that names
     the old hash, the new hash and the v2 ruleset being bridged; absent that
     attestation the fact is migrated as `unverified`/`blocked`.
     `analysis_use` maps to v2 as: `blocked` → `blocked`; `hint` → `hint`;
     `scoped` → `hint` with the verification scope carried as applicability/
     verification scope that consumers must enforce (or the pack may represent
     it as `strong_hint` only when a valid attestation covers the full claim
     scope). No v1 review is upgraded to a broader v2 policy than its original
     verification scope permits.
3. **Entity vs revision.** `entity_id` is stable across releases and dataset
   revisions. `record_id` identifies a revision where a domain can have more
   than one record for an entity (for example evaluation records per build);
   v2 defaults `record_id == entity_id` and requires a domain-defined
   discriminator only where needed. `record_sha256` identifies the exact
   record bytes. `legacy_ids` holds v1 identifiers that map to the v2 entity;
   migration records the dataset scope of ambiguous legacy mappings so a
   legacy ID is never resolved across builds to an arbitrary implementation.
   Alias mappings live in a dedicated registered compatibility table, not
   embedded in the generation manifest (section 8), and are validated against
   the migration manifest hashes.
4. **Language.** `language` is one of `c`, `cpp`, `rust`, `go` for
   language-specific records. Domain records that describe shared artifacts
   (for example a GCC container build) use `language: "multi"` and enumerate
   languages in `applicability.languages`. Cross-language ABI sharing (C and
   C++ on System V) is explicit through `applicability.languages` and target
   contexts, not an assumed equality.
5. **Applicability.** Every claim states where it applies. A record that has an
   `applicability` object uses complete target contexts and must not contain
   empty placeholder arrays; build-independent profiles omit `build_refs` and
   language-wide claims omit `targets` rather than writing `[]`. An
   intentionally universal claim is written as an explicit closed-world set or
   a pack-defined `universal` marker. Build refs, when used, must resolve to
   CompilerDB builds and must not create a build-dependency cycle. Target
   tuples must be allowed by the language pack and their `abi_ref` must resolve.
6. **Legacy compatibility.** v1 schemas and records remain readable. A v1
   record is mapped to the v2 envelope by a deterministic migration with a
   recorded mapping version; the v1 `function_id`, `type_id` or `semantic_id`
   is preserved as a `legacy_id` (and as the v2 identity itself where the v1
   identity is already unique, as for semantic records). New v2 fields
   (language, structured type expressions, trust axes) are additive where
   possible; FPK kinds 20/21/22 remain valid at the registry level, while v2
   tables use the FPK2 container (section 8). Reader compatibility with v2
   records is a Fission consumer requirement, not assumed from the kind number
   alone (section 9).

### Trust model

Trust has four axes, matching SemanticDB's separation of reproducibility from
semantic accuracy:

| Axis | Values | Meaning |
|---|---|---|
| `origin` | `unknown`, `identified`, `source_verified` | Upstream and license/source basis are known and confirmed |
| `derivation` | `manual`, `deterministic_generated`, `ai_assisted`, `measured` | How the record content was produced |
| `verification` | `unverified`, `reviewed`, `tested`, `proven`, `conflicting` | What independent attestation supports the specific claim |
| `consumer_policy` | `blocked`, `display_only`, `hint`, `strong_hint`, `authoritative` | What consumers may do with it |

- Trust is materialized per record and, where a domain has fact-level claims
  (SemanticDB and any future fact-structured domain), per fact. **Fact-level
  trust is the consumption unit**: consumers evaluate each returned fact's own
  `verification`/`consumer_policy`, not a record-wide minimum. Adding an
  unverified AI-authored fact to a record that already has a reviewed fact does
  not block the reviewed fact; it only blocks the new fact. A record-level
  summary (minimum policy rank, worst verification state, any unresolved
  conflict) is for diagnostics, indexing and release coverage; it never
  authorizes or blocks an individual already-reviewed fact row.
- **Scoped trust (`trust.scopes`).** A single claim can be verified for one
  target/build/condition and conflicting for another (for example tested on
  `linux-x86_64` and conflicting on `linux-aarch64`), so `verification` and
  `consumer_policy` are stored per disjoint scope, not as one scalar.
  `trust.origin` and `trust.derivation` describe how the record was produced;
  `trust.scopes[]` each carry `scope_id`, the closed target tuple(s),
  `build_refs`/`condition_refs` applicable to the scope, `verification`,
  `consumer_policy`, and the supporting attestation IDs/conflict set. Scope
  partitions are derived deterministically: collect the normalized
  applicability intersections of all valid attestations and conflict sets for
  the claim, partition the claim's applicability into maximal disjoint
  regions with a single `(verification, consumer_policy)` outcome, sort by
  canonical JCS bytes of each scope, and set `scope_id =
  SHA-256(JCS(scope applicability without outcome))`. The builder rejects
  overlapping scopes. Consumers look up the scope matching their resolved
  target/build/condition context (and language pack); an unmatched or ambiguous
  context is treated as `unverified`/`blocked`, never as implicitly covered by
  another scope. `trust.scopes` is included in `record_sha256` but excluded
  from `claim_sha256` (it is derived). v1 scalar `verification`/`analysis_use`
  fields map to a single scope spanning the record's original applicability.
- **Deterministic materialization.** Attestations are immutable ProvenanceDB
  objects targeting a claim or fact hash (`claim_sha256`/`fact_sha256`) and a
  normative ruleset hashes (the relevant subset of identity, schema, layout
  and trust policy ruleset versions; section 5). They
  never target `record_sha256` or a trust value. Stale attestations (claim or
  ruleset hash no longer current) are ignored. Materialization is a
  deterministic function with these precedence rules:
  - `origin`: minimum of valid source/license evidence (`source_verified` >
    `identified` > `unknown`); missing license/source evidence is `unknown`.
    Only evidence of the upstream source (`source`, `source-archive`) gives
    `source_verified`: a license or a toolchain does not say which source a
    claim came from, and `binary` evidence keeps a claim at `identified`
    whatever else it refers to.
  - `derivation`: record contribution class; a mixed record stores the set in
    payload metadata and uses the least-trusted class for record-level summary
    (`ai_assisted` < `manual`/`measured`/`deterministic_generated`). Derivation
    never upgrades verification and never alone unblocks a fact.
  - `verification`: `conflicting` if an unresolved conflict applies to the
    claim; otherwise `proven` if a valid proof attestation covers the full
    claim scope; else `tested` if a valid test attestation covers the full
    claim scope; else `reviewed` if an independent human review covers the
    full claim scope; else `unverified`. Partial-scope attestations never
    promote the uncovered scope. A test attestation of a function
    implementation, a pattern rule or a runtime record is accepted only if it
    cites passing `test-result` evidence of that record's check on the same
    claim hash ([executed checks](PHASE1_ZLIB.md#executed-checks)); a check
    that fails or does not run leaves the claim without a test attestation.
  - `consumer_policy`: apply the verification mapping below, then cap by
    origin. `origin` `unknown` caps at `blocked`; `identified` caps at
    `hint` ([ADR 0003](adr/0003-identified-origin-reaches-hint.md));
    `source_verified` permits the verification mapping.
    Conflicts always force `blocked`. A pack may tighten a policy (never
    loosen it), and consumer-side precedence (for example Fission's user/debug
    facts ahead of KB hints) still applies.

    | `verification` (valid, current) | Base `consumer_policy` |
    |---|---|
    | `conflicting` | `blocked` |
    | `unverified` | `blocked` |
    | `reviewed` | `hint` |
    | `tested` (scope covers claim) | `strong_hint` |
    | `proven` (scope covers claim) | `authoritative` |

    `display_only` is used when display is permitted but analysis use is not.
    It is never a path to analysis hints.
- **Knowledge conflict policy.** Conflict identity is the normalized claim
  target (entity/aspect/predicate) plus the **intersection of applicability**.
  Two incompatible claims conflict only where their normalized target contexts
  (language, target tuple, build refs, conditions) have a non-empty
  intersection; disjoint applicability claims (for example different target
  tuples) coexist. Overlapping claims are marked `verification = conflicting`
  and `consumer_policy = blocked` on the intersection scope only; outside the
  intersection each claim keeps its own trust. Applicability matching is
  closed-set/tuple intersection defined by the domain/pack; if intersection is
  undecidable or the pack cannot express it, the validator conservatively
  treats the full applicability as overlapping.
  The builder never selects a claim by ordering or source priority. It
  preserves all conflicting claims and records a conflict set in ProvenanceDB
  referencing the conflicting claim hashes, evidence and computed conflict
  scope. Resolution requires an explicit adjudication attestation naming the
  superseded claims, the accepted claim and the conflict scope. Superseded
  claims remain in the metadata archive and in runtime FPK rows marked
  `superseded_by` with policy `blocked`; default consumer queries exclude them,
  and they remain available for audit. Adjudication supersession edges must be
  acyclic; multiple current adjudications that select incompatible claims for
  the same conflict scope leave the conflict unresolved and blocked. Conflicts
  touching a claim required for a release completion cell fail that cell until
  adjudicated. Absence or inability to resolve a conflict is never treated as
  agreement. This generalizes the existing SemanticDB conflict policy.
- A source-verified artifact can still contain `ai_assisted` + `unverified` +
  `blocked` facts. An observation in RuntimeDB is `measured` and verifies
  itself as an observation, not as a universal semantic claim.
- Consumer policy is the only field consumers apply for gating analysis use.
  Default consumer behaviour is to ignore `blocked` facts and treat `hint` and
  `strong_hint` according to Fission's documented precedence. v1
  `analysis_use` is accepted only as a legacy/migrated field and is mapped to
  `consumer_policy` plus verification scope as defined in rule 2 above.
- **Verification boundary.** Trust materialization consumes attestations only
  through a provenance-verified input (digest-addressed evidence/attestations,
  authorized independent human/tool authors, self-review exclusion, target
  claim and rule-set closure). Raw caller-supplied attestation dictionaries
  cannot directly determine consumer policy; malformed, unauthorized or
  tampered provenance is rejected before materialization. Approval authority is
  a separate registered policy (`schemas/common/provenance-authorities.toml`
  and `rust/fission-data/src/kb/authority.rs`): the author's registered actor kind, roles and
  approval scope must cover the attestation, and the verified set exposed to
  trust materialization is deeply immutable. Conflict detection emits
  canonical conflict records projected per claim (`canonical_conflict_record` /
  `project_conflicts_for_claim`) before materialization.

---

## 4. Identity and reference model

> Proposed change to version-scoped identity: [ADR 0001](adr/0001-version-independent-knowledge-identity.md).

### Identity namespaces

Existing v1 identifiers remain readable and are preserved as compatibility
references or unchanged identities where they were already unique:

```text
function:<library>:<version>:<platform>:<object>:<symbol>   # v1 build implementation alias
type:<library>:<version>:<platform>:<kind>:<qualified-name> # v1 type entity
semantic:<library>:<version>:<symbol>                      # v1 semantic record
```

A v1 `function:` ID does not include compiler/optimization/build and does not
uniquely identify an implementation across builds. v2 therefore uses explicit
canonical keys below; v1 IDs are carried as `legacy_ids` and resolved only
through a dataset-scoped compatibility table (`compat/legacy-alias.fpk` or the
registered equivalent; section 8), never embedded in the generation manifest.

Segments use the existing safe charset; qualified names and symbols use
percent-encoding for `:`, `%`, `/` and control characters so an ID parses
unambiguously. Every digest-keyed namespace uses the explicit `:sha256:` tag so
the hash algorithm is part of the grammar. New namespaces:

```text
# FunctionDB callable identities (all keys are pack-canonical SHA-256 digests)
fndef:<library>:<version>:<language>:sha256:<declaration-key-sha256>
fninst:<library>:<version>:<language>:sha256:<instance-key-sha256>
fnimpl:<library>:<version>:<language>:sha256:<implementation-key-sha256>

# SymbolDB names, definitions and instance relations
symbol:<library>:<version>:<scheme>:sha256:<symbol-key-sha256>
symdef:<library>:<version>:<language>:sha256:<definition-relation-key-sha256>
syminst:<library>:<version>:<language>:sha256:<instance-relation-key-sha256>

# TypeDB structural type identities and ABI layout records
typedef:<library>:<version>:<language>:sha256:<type-declaration-key-sha256>
typeinst:<library>:<version>:<language>:sha256:<type-instance-key-sha256>
typelayout:<library>:<version>:<language>:sha256:<layout-key-sha256>

# LibraryDB, CompilerDB, ABI identity (descriptor, not an ABIDB)
library:<ecosystem-or-native>:<name>:<version>
compiler:<family>:sha256:<compiler-descriptor-sha256>
build:<library>:<version>:sha256:<build-spec-sha256>
abi:<abi-id>                    # pack/CompilerDB ABI descriptor identity, e.g. abi:sysv-amd64

# ProvenanceDB, RuntimeDB, PatternDB
evidence:<kind>:sha256:<digest>
attestation:<kind>:sha256:<digest>
runtime:<library>:<version>:<scenario>:sha256:<execution-key-sha256>
observation:<library>:<version>:sha256:<raw-observation-sha256>
pattern:<scope>:<kind>:<stable-name>
```

Display names, human-readable compiler versions and build variants are record
fields, not identity keys. They can be corrected without changing identity;
two objects that share a display version but differ in descriptor never collide.

### Canonical keys

Every key preimage is a canonical JSON object hashed with JCS SHA-256 and
includes only the ruleset versions named in section 5 (never `pack_version`). A key digest is 64 lowercase hexadecimal characters; no truncation is
used for canonical identities.

- **Declaration key (`fndef`).** Normalized source-level declaration identity:
  language and `identity_ruleset_version`; declaration kind (function, method, trait method,
  constructor, destructor, operator); canonical module/namespace/class/trait/
  impl parent path; unqualified source name; normalized parameter types, return
  type and variadic marker; cv/ref/qualifiers; generic parameter list with kind
  (type/const/lifetime) and constraints alpha-renamed by position; language
  attributes that affect identity (for example Rust impl self type, Go receiver
  type). File-local/internal-linkage definitions include the canonical
  translation-unit/source identity in their scope. Overloaded C++ functions
  differ in parameters/qualifiers; Rust trait impl methods differ by trait and
  self type; Go methods differ by receiver type. Names alone are never the key.
- **Instance key (`fninst`).** `fndef` identity plus canonical generic
  arguments. Arguments are typed and canonicalized by the pack: types by
  structural identity, Rust const generics and C++ non-type template arguments
  by type plus canonical value/expression encoding (arbitrary-precision
  integers, typed values, symbolic references for pack-defined non-scalar
  expressions), never by a mangled string or display name. The key is
  independent of alpha-renaming of the definition's generic parameters.
  Non-generic callables have an instance with the canonical empty argument
  list. Generic definitions and their instances are distinct entities.
- **Compiler descriptor key (`compiler`).** Canonical descriptor containing
  compiler family (globally unique registered id, including forks), version
  and build/vendor/patch identity, target triple, frontend/backend
  identification and executable/package digests. Two compilers with the same
  version string have different descriptors and IDs.
- **Build key (`build`).** Canonical build specification containing library,
  source revision, target OS/architecture, ABI, compiler descriptor ID, fully
  normalized ordered flags and codegen options (optimization, LTO, PIE,
  sanitizer, debug info, target features), and toolchain/container digest where
  it can affect artifact bytes. Same compiler variant names therefore never
  merge across different flags, compilers or ABI settings.
- **Implementation key (`fnimpl`).** `fninst` identity, `build` identity and an
  implementation discriminator: object/translation-unit/module, section,
  symbol and linkage/binding, occurrence index for duplicate or locally cloned
  bodies, and code identity hashes (`code_sha256`,
  `normalized_code_sha256`). The discriminator separates multiple code bodies
  for one instance even inside one build (duplicate COMDAT, local clones, ICF
  aliases with distinct symbol ownership) and all implementations across
  builds. Every v2 implementation record carries `fnimpl` as `entity_id`.
- **Symbol key (`symbol`).** Canonical linkage name (for the declared mangling
  scheme) plus linkage scope: external/imported/exported symbols use the
  canonical library/package namespace and scheme; internal, local or file-local
  static symbols additionally include canonical translation-unit/object/module
  scope (and enclosing function/module scope where the language permits
  function-local statics). The key is not the mangled-name hash alone. Two
  `static void helper(void)` definitions in different translation units
  therefore have different symbol IDs and map 1:1 to their distinct fndef/
  fninst entities. Weak/COMDAT aliases that the linker resolves to one exported
  name remain one symbol entity with explicit alias evidence; a truly ambiguous
  symbol mapping is left unresolved rather than merged.
- **Type declaration/instance keys (`typedef`, `typeinst`).** A declaration key
  follows the same pack-normalized, build- and target-independent declaration
  rules as `fndef`: language and `identity_ruleset_version`, type kind, canonical module/
  namespace/class/trait parent path, unqualified name, generic parameter
  descriptors, language identity attributes and (for prototypes) parameter/
  return structure. A `typeinst` key is the `typedef` identity plus canonical
  typed type/const arguments. Nominal references in `fndef`, `fninst` and
  structural hashes use `typedef:`/`typeinst:` IDs, never a platform-scoped v1
  `type:` ID, so cross-platform/cross-build identity is stable. The v1 `type:`
  ID remains a legacy alias.
- **Layout key (`typelayout`).** Structural type ID (`typedef`/`typeinst`) plus
  `build` identity, complete target context and layout ruleset id/version.
  Layout records own size/alignment/offsets/tag/niche/table layout and
  `layout_sha256`; adding a build/optimization variant creates a new layout
  record without changing the structural record or its attestations.
- **Runtime execution key.** `runtime:` is the execution **plan** identity:
  canonical `{scenario_id, contract_id, build_ref, fixture_digest,
  environment_digest, planned_attempt_index}`, independent of the raw trace
  digest. It names a planned attempt and never changes when observations are
  appended. A raw observation is a separate immutable content-addressed
  artifact with `observation:` identity derived from its raw artifact digest.
  Replays/retries under the same plan create new observation artifacts with
  increasing `observation_ordinal`; they never overwrite an existing
  observation and never alter the `runtime:` plan ID. Normalized/contract records
  reference exactly one raw `observation:` artifact and the normalizer/contract
  versions used; multiple observations of one plan remain listed as separate
  attempts (including conflicting outcomes), not collapsed.

### Callable layers

The three callable layers are distinct entities, plus the legacy alias:

| Layer | ID | Identity basis | Owner |
|---|---|---|---|
| Definition | `fndef:` | Pack-normalized language-level declaration independent of build; overloads and generic origins are distinct by key | FunctionDB entity; `symdef` name/mangling relation owned by SymbolDB |
| Instance | `fninst:` | Definition key plus canonical typed generic arguments (empty list for non-generic callables) | FunctionDB entity; `syminst` definition↔instance relation and mangling owned by SymbolDB |
| Build implementation | `fnimpl:` | Instance key + build ID + object/symbol/occurrence/code discriminator; unique across builds and datasets | FunctionDB |
| Legacy alias | `function:` (v1) | Original v1 build-scoped identifier, not globally unique; mapped through dataset-scoped compatibility records | Migration metadata; never used as a v2 canonical reference |

Every v2 FunctionDB implementation references exactly one `fninst:` and its
`fndef:`, one SymbolDB `syminst:`/`symdef:` relation pair (or a documented
`unresolved` state), its CompilerDB build ID and LibraryDB package. Multiple
implementations of the same instance across optimization levels, compiler
versions, platforms, duplicate code symbols or local clones are separate
`fnimpl:` records. Generic monomorphizations are separate `fninst:` entities
whose arguments come from canonical type/value normalization, never inferred
from a symbol string alone. SymbolDB records the mangled-symbol evidence and
definition↔instance relation, while FunctionDB records code identity.
Demangling is a SymbolDB capability: records carry the scheme (`itanium`,
`msvc`, `rust-legacy`, `rust-v0`, `go`, `c-plain`, `unspecified`), mangled and
canonical forms, and evidence for any inferred mapping. A failed or ambiguous
demangling never invents a definition link, and a successful demangle is cross-
checked against the canonical declaration/instance key before linking.

Type identity follows the same principle: TypeDB owns platform-independent
structural type entities (`typedef:` nominal definitions and `typeinst:`
generic instantiations) plus separate build/target-scoped `typelayout:` records;
v1 `type:` remains a legacy alias. SymbolDB owns the mangled name forms that
refer to them. Structural declarations and layout are separate records so a
new build or optimization variant does not change a structural claim or stale
its attestations. Structural identity and layout identity are separate hashes:

- `structural_sha256` is namespaced by language pack id and
  `identity_ruleset_version` (never `pack_version`) and covers the
  canonical type expression, nominal `typedef:`/`typeinst:` references, generic
  arguments, variants and prototype shape, excluding names that are not
  semantically relevant and excluding layout and target/ABI. It is stable
  across platforms and builds for the same language definition.
- `layout_sha256` covers the canonical layout representation plus the ABI
  identity, target context (architecture/OS/binary format/endianness/pointer
  width/data model/abi_ref), layout ruleset id/version and compiler-relevant
  layout authority from CompilerDB. It does not include optimization levels
  that do not affect layout, but it does distinguish compiler/ABI rulesets when
  layout can differ (for example Rust compiler versions). It belongs to the
  `typelayout:` record, not the structural record.

For association, structural type records and `fndef`/`fninst` reference
build-independent entities (`associated_instance_refs` → `fninst`, or
`associated_definition_refs` → `fndef` when no instance-level distinction is
needed), never `fnimpl` and never v1 platform-scoped `type:` IDs. A layout
record may reference the builds it was derived from as evidence, but callers
resolve the structural type's associated callables through build-independent
refs. The v1 `associated_function_ids` field is preserved only as a legacy
field and migrates to those refs via its implementation's instance/definition;
adding an `O3` build therefore adds implementations/layout records without
changing the TypeDB structural claim hash or invalidating its attestations.

### Reference integrity

All `*_ref` and `*_ids` values must resolve within the same release manifest or
be declared as an external ref with a pinned digest and reason. Dangling
references fail the release gate. Required checks include:

```text
FunctionDB fnimpl.symbol_ref        -> SymbolDB symbol / syminst / symdef
FunctionDB fnimpl.instance_ref      -> FunctionDB fninst (which references fndef)
FunctionDB fnimpl.definition_ref    -> FunctionDB fndef (derived from instance_ref)
FunctionDB fnimpl.build_ref         -> CompilerDB build (which references compiler)
TypeDB typedef/typeinst associated refs -> FunctionDB fninst / fndef (build-independent)
TypeDB typelayout.type_ref           -> TypeDB typedef / typeinst
TypeDB typelayout.build_ref         -> CompilerDB build + target context abi_ref
TypeDB.symbol_refs                   -> SymbolDB symbol
TypeDB.layout.applicability          -> CompilerDB ABI/build + layout ruleset version
SemanticDB.references                -> FunctionDB fninst/fndef/fnimpl, TypeDB typedef/typeinst, SymbolDB symbol
RuntimeDB.function_ref/build_ref     -> FunctionDB fnimpl + CompilerDB build
PatternDB.validation.matches[*]      -> FunctionDB/SymbolDB/TypeDB/LibraryDB entity or CompilerDB compiler (never build)
SymbolDB symdef/syminst links        -> FunctionDB fndef/fninst, TypeDB typedef/typeinst
Legacy aliases (function:/type:)     -> dataset-scoped v2 entity via compat/legacy-alias FPK table
All library_ref                      -> LibraryDB library (profile-conditional)
All evidence_refs                    -> ProvenanceDB evidence primitive
All attestation_refs                 -> ProvenanceDB attestation primitive
Attestation targets                  -> matching claim_sha256 / fact_sha256
```

References name entities by ID, never embed the target's payload. Legacy aliases
are resolved only through the digest-verified compatibility table referenced by
the generation manifest (itself included in the external distribution
manifest), never by embedding a growing alias index in `fission-kb.json`. The
validator runs closure checks within a domain, across all nine domains, and
against the release manifest artifact digests, and applies the per-edge cycle
rules from section 2. Bidirectional SymbolDB↔FunctionDB/TypeDB associations are
checked as one relation, recursive types are checked by the layout containment
validator, and generation/evidence/attestation derivation edges are checked as
a DAG. Domain profiles decide whether a field such as `library_ref` or
`build_refs` is required or absent; absence is not a validation error when the
profile forbids it.

---

## 5. Language Knowledge Packs

A Language Knowledge Pack is a versioned, schema-validated extension and data
contract in `packs/<language>/`. It is not a separate DB and not a separate
release. Packs share the common envelope and domain base schemas and add:

- `manifest.toml`: pack id, **data** `pack_version`, language, supported
  language editions and toolchains, ABI/layout/mangling rule identifiers,
  extension schema versions, importer ids, vocabulary ids, trust requirements
  and fixture set; it also declares the separate ruleset versions below;
- JSON Schema extension fragments per domain using discriminated `kind` values
  and `$defs` for structured language constructs;
- normative descriptors: type layout/encoding forms, calling-shape-independent
  ABI data model facts, mangling patterns, static runtime descriptors (for
  example drop glue, panic model, defer/panic runtime metadata, GC and pointer
  map metadata shapes) — never calling-convention implementation rules that
  belong to Fission SLEIGH/CSPEC;
- vocabulary files for domain-specific semantics where the base vocabulary is
  language-neutral;
- importer definitions and deterministic extraction recipes (DWARF, PDB, rustc
  metadata/DWARF, Go `pclntab`/runtime type metadata, object symbol tables);
- validation hooks (structural constraints, coverage requirements and
  language-specific cross-reference rules) with tests.

### Version axes

A pack version is a data/release version, not an identity namespace. Five
independent version axes are recorded in the pack manifest and dataset metadata:

| Axis | Role | Where it participates |
|---|---|---|
| `pack_version` | Language pack data, vocabularies, fixtures and importer release | Manifest/coverage/dataset metadata; never in canonical entity IDs or structural identity hashes |
| `identity_ruleset_version` | Declaration/instance normalization rules for `fndef`, `fninst`, `symbol`, `typedef`, `typeinst` | Canonical identity keys, identity migration manifest when changed |
| `schema_version` | Record/envelope/domain/pack extension structure | Record schema validation, claim preimage (`schema`), attestation ruleset hash |
| `layout_ruleset_version` | Physical type layout/encoding rules (ABI/language layout descriptors) | `typelayout` key and `layout_sha256`, layout attestation ruleset hash |
| `trust_policy_version` | Conflict, trust materialization and consumer-policy rules | Attestation ruleset hash and trust materialization validation |

`fndef`/`fninst`/`symbol`/`typedef`/`typeinst` keys include the pack's
`identity_ruleset_version`, not `pack_version`; `typelayout` keys include the
`layout_ruleset_version`; structural hashes include only identity/schema rules;
`pack_version` never appears in a canonical ID or structural hash. A
`pack_version` bump therefore does not change identities. A ruleset version bump
is a breaking identity/layout/trust change that requires a deterministic
migration manifest (old key → new key, dual-written mapping where needed) and
stales dependent attestations; it is never silently folded into a data release.
Attestations record only the ruleset versions they were actually reviewed or
tested under. Records are validated against pack schemas and their declared
version axes (`pack_version` for data/schema availability, ruleset versions for
identity/hash/trust rules).

A record may only use kinds and fields provided by a pack whose language and
schema version it declares.

### Initial pack scope for FKB 1.0.0

| Pack | Language/toolchain scope | ABI/layout/mangling rules in 1.0.0 | Minimal FKB 1.0.0 focus |
|---|---|---|---|
| `c` | C11/C17; GCC 13.3.0 on Linux x86_64 for 1.0.0 (Clang/MSVC/TinyCC are future C compiler coverage; the C++ slice exercises Clang on the shared C/C++ toolchain infrastructure) | System V AMD64 C data model; C linkage; existing zlib records migrated | Struct/layout/prototypes, function code identity, API semantics, symbol reconciliation, function-start patterns, execution observations |
| `cpp` | C++17/20; GCC 13.3.0 and Clang on Linux x86_64 | Itanium C++ ABI, Itanium mangling, vtable/RTTI layout rules; MSVC ABI is future scope | Methods, classes with single and virtual inheritance, vtable/RTTI layout, constructors/destructors, templates and instances, RAII semantics, Itanium demangling, STL minimal fixtures |
| `rust` | Rust stable line pinned in `toolchains/`; rustc | Rust v0 mangling, language layout descriptors keyed by compiler version, Drop/panic model | `Option`/`Result`/`Vec`/`String`-shaped facts, enums and niche layouts, traits/trait objects, monomorphizations, drop glue/panic observations, `core`/`alloc`/`std` minimal fixtures |
| `go` | Go stable line pinned in `toolchains/`; gc compiler | Go internal ABI identity, `pclntab` and runtime type metadata decoding rules, interface/slice/map/string layout | Functions/methods, slices/interfaces/struct layouts, goroutine/channel/defer metadata and observations, runtime types, Go symbols, GC/runtime patterns |

Supported languages are first-class in the schemas from the start. The table
above is the 1.0.0 validation scope; broader library, compiler, ABI, platform
and version coverage is MINOR-release data expansion.

### Structured TypeDB expressions

Type payloads use a tagged structured expression rather than free-text type
strings. Base forms are language-neutral; language packs add discriminated
forms. Every expression validates against the record's schema version and
language/identity ruleset versions.

Common forms: `primitive(width, signed/float/bool)`, `pointer(target, width)`,
`reference(target, mutability, lifetime-optional)`, `array(target, length)`,
`slice(target)`, `tuple(elements)`, `function_prototype(call_shape_id,
parameters, return, variadic)`, `nominal(type_ref)`, `instantiation(generic_ref,
arguments)`, `opaque(reason, encoding)`.

Language extensions include:

- C: struct/union/enum, bitfields, typedef aliases, function pointers.
- C++: class with bases (virtual/non-virtual, access), vptr/vtable reference,
  virtual method table entries, RTTI descriptor, access specifiers, templates
  and instantiations, constructors/destructors, reference qualifiers.
- Rust: enums with variants, discriminant representation, niche encoding,
  trait objects (data pointer + vtable layout), trait bounds/implementations,
  `repr` attributes, Drop glue reference, generics/monomorphized types.
- Go: structs/interfaces (itab and data words), slices (pointer, len, cap),
  strings, maps/channels/functions, methods and receiver shape, generics
  instantiations.

A layout object records size, alignment, field offsets, tag/niche encoding,
vtable/interface table placement, provenance of each value (`compiler`,
`debug_info`, `runtime_metadata`, `inferred`), completeness (`exact`, `partial`,
`unknown`) and ABI/ruleset applicability. Inferred layout must never be
presented as compiler-confirmed; `partial`/`unknown` layouts cannot satisfy an
accuracy completion claim. Static runtime knowledge (drop glue and destructor
conventions, panic/exception unwinding model, defer metadata, GC pointer maps
and runtime type metadata) lives in typed TypeDB records and CompilerDB
descriptors provided by the pack, never in RuntimeDB.

---

## 6. Data collection, generation and validation pipeline

```text
source/toolchain/fixture pins (toolchains/, catalog/sources)
        │  verify SHA-256/container digest/commit/tag
        ▼
pinned build environment (container per toolchain)
        │  compile minimal fixtures + selected library artifacts with exact flags
        ├── C/C++: DWARF/PDB, ELF/PE/Mach-O symbols, relocations, unwind info
        ├── Rust: rustc metadata/DWARF, symbol tables (legacy/v0)
        ├── Go: pclntab, runtime type metadata, symbol metadata
        └── execution: legal fixture scenarios under pinned runner
        ▼
deterministic extractors/importers (per pack) -> canonical records
        │  LibraryDB/CompilerDB first, then FunctionDB/TypeDB/SymbolDB,
        │  SemanticDB annotations, RuntimeDB observations, PatternDB tests
        ▼
cross-domain reference closure + schema validation + trust materialization
        ▼
FPK generation, catalogs, coverage ledger, release manifest
        ▼
pinned consumer E2E and FreshBench-facing release facts
```

Collection rules:

- Every dataset starts from pinned source bytes, a pinned fixture and pinned
  toolchain/container digests in `toolchains/` and `catalog/sources`; no
  prebuilt database is an input. Existing zlib 1.3.1 GCC 13.3.0 provenance is
  carried forward.
- Minimal 1.0.0 fixtures are legal, permissively licensed small programs/
  libraries plus the existing zlib corpus. Standard-library-derived knowledge
  is limited to facts needed by the validation matrix and is covered by the
  license policy in section 7.
- Extractors emit deterministic canonical JSONL sorted by entity ID (and a
  declared secondary key where needed). Builds run with fixed paths, locale,
  timestamps and tool versions; generated outputs contain no host-specific
  data. Container and toolchain descriptors are recorded in CompilerDB, not
  just in build scripts.
- Semantic annotations are authored inputs referencing pinned source lines by
  SHA-256, matching SemanticDB policy. AI-assisted annotations remain
  `ai_assisted`/`unverified`/`blocked` until independent human review binds a
  new attestation to the fact hash.
- RuntimeDB executes scenarios in a pinned environment and separates
  observations into three layers so nondeterminism does not conflict with
  reproducibility:
  1. **Raw observation.** The immutable, content-addressed execution artifact
     with an `observation:` ID: raw trace/output, sanitizer log, runner metadata
     and environment. It is preserved verbatim for audit and evidence; it may
     contain ASLR addresses, pids, timestamps, scheduling order and
     goroutine/task IDs, and is not required to be byte-identical across runs.
     Its digest provides integrity, not reproducibility of values. Re-executing
     the same planned `runtime:` execution appends a new observation artifact
     with the next `observation_ordinal` bound to that plan; existing artifacts
     are immutable and never overwritten. Normalization/contract records name
     the raw observation ID they derive from.
  2. **Normalized observation.** A deterministic canonical record derived from
     a raw artifact and a pinned normalizer id/version. Nondeterministic fields
     are projected by declared domain rules (symbolized or relative addresses,
     timestamps relative to scenario start or removed, pids/paths canonicalized,
     scheduling events sorted within declared partial-order groups, bounded
     resource observations); the normalization function is deterministic for
     the same raw bytes and normalizer rules. Normalized records do not claim
     that a new run produces the same raw bytes.
  3. **Observation contract.** A named, versioned equivalence predicate over
     observations that a replay must satisfy: exit status, output hashes,
     required event sequence or partial order, sanitizer outcomes, lifecycle
     state transitions, and bounded ranges where appropriate. Scenario,
     environment pins, build refs, normalizer version and contract id/version
     are deterministic inputs; replay passes by contract equivalence, never by
     raw trace byte equality. Execution identities use the canonical
     `{scenario_id, contract_id, build_ref, fixture_digest, environment_digest,
     planned_attempt_index}` key, never a raw trace digest or wall-clock start
     time, so replays remain separate, deterministically named observations.
  Observations are `measured` evidence and cannot be promoted to universal
  semantic claims. Raw artifacts and reports stay in the metadata archive;
  compact normalized records and contracts needed at runtime may ship in
  RuntimeDB FPK tables.
- PatternDB patterns include producer, applicability, positive and negative
  fixture refs, and false-positive/false-negative reports. A match is a
  candidate; FunctionDB identity remains authoritative.
- Toolchain-detection patterns come in two tiers. **Metadata patterns** read
  producer metadata that survives linking (for example ELF `.comment`
  producer strings, the Go build-info blob and `pclntab` header, Rust
  mangling scheme and version strings, the MSVC Rich header); they are
  near-deterministic when present. **Code-generation patterns** read
  instruction-level idioms (prologue/epilogue shapes, CRT start-up code,
  switch-table layout, stack-protector sequences, alignment padding) and
  still apply to stripped binaries, but are probabilistic and must report
  false-positive rates. Positive and negative fixtures for both tiers come
  from the pinned CompilerDB build matrix only, never from FreshBench
  corpora. FKB 1.0.0 requires the metadata tier for its toolchains (section
  13); the code-generation tier is added in later MINOR releases without
  changing the PatternDB contract.
- Validation stages are separate jobs: static contract validation (schemas,
  JCS hashes, ordering, FPK equivalence, references, licenses, forbidden
  authored trust fields), deterministic rebuild equality for static generated
  artifacts, RuntimeDB normalization determinism plus observation-contract
  replay equivalence, accuracy/trust gates (per-language layout/identity/
  recovery benchmarks, review policy, runtime fixture replay, pattern fixtures,
  symbol reconciliation), and consumer E2E. Report artifacts are uploaded even
  on failure. Existing FunctionDB and TypeDB benchmark coverage is not reduced;
  cross-version/compiler claims may only be made from completed evaluations.

---

## 7. License and redistribution policy

1. **No unverified redistribution.** Every source, fixture, standard-library
   extract and dataset has a ProvenanceDB record and LibraryDB license binding.
   A dataset without confirmed license and source basis is not released.
2. **Expressions and notices.** Licenses use canonical SPDX license expressions
   in catalog metadata. Full texts of every used license remain in the release
   `NOTICE`, which is always the runtime archive's license-bearing member; the
   metadata archive additionally carries SPDX metadata, per-artifact license
   mapping and provenance. The installer that section 8 requires accepts the
   generation manifest as a further top-level member, but does not make
   `NOTICE` optional or move license texts out of the runtime archive.
3. **Toolchain vs output.** Compiler/container licenses govern the build tools,
   not automatically the generated knowledge; this is recorded as build
   provenance, not as a license for derived data. Derived data licensing is
   determined from the upstream source/library license and documented per
   dataset. Third-party standard-library corpora account for their licenses:
   for example libstdc++'s GPL runtime exception, libc++'s Apache-2.0 with LLVM
   exception, Rust's dual MIT/Apache-2.0, and Go's BSD-3-Clause. A pack or
   fixture lacking a confirmed redistribution basis stays out of releases.
4. **No source code shipment.** FunctionDB stores code hashes, sizes,
   relocations and addresses, not function bytes. Type and metadata extracts
   store facts and structured descriptions, not copied implementation source
   bodies. Cited source lines are evidence hashes/locations, with only the
   minimum excerpts allowed by the source license in the metadata archive.
5. **Archive separation.** The runtime archive contains only FPK tables, a
   minimal manifest/notices and checksums. JSONL, stats, schemas, catalogs,
   reports, review records and evidence stay in the metadata archive.
   [ADR 0005](adr/0005-release-contract.md) (proposed) narrows the runtime
   tables to the FPK3 image and moves the FPK2 tables to the metadata archive,
   next to the JSONL that their reader needs.
6. **Preserve legacy releases.** `fid-1`, `functiondb-1` and their artifacts are
   never overwritten or deleted. Compatibility metadata declares what the
   integrated release provides for them.

---

## 8. FPK format and kind registry

JSONL remains the canonical interchange and review format; FPK remains the
Fission runtime lookup format. Every domain table's rows decode byte-for-byte
to their canonical JSONL records, and validation checks payload digests, row
order, record counts and exact JSONL equivalence.

Two container formats are distinguished:

- **FPK1 — legacy format, unchanged.** Existing FPK1 layout, zlib/row encoding
  and kinds 20/21/22 remain valid and readable for old releases and explicitly
  tested v1 projections. FPK1 has one key space per table with a single sparse
  key index; it is not used for the v2 multi-key tables.
- **FPK2 — FKB v2 runtime container.** A new format/version with the same
  registry kind numbers, defining a row table plus zero or more **named key
  indexes** over the same rows. Its physical format (header/section directory,
  little-endian fixed-width fields and alignment, key encoding and duplicate-key
  ordering, independently compressed blocks for random access, row locators,
  version compatibility, corruption handling) is normative in
  [`FPK2_SPEC.md`](FPK2_SPEC.md), a Phase 0 deliverable. A table declares its indexes in the registry
  and FPK2 header (for example FunctionDB indexes: `primary`, `code_sha256`,
  `normalized_code_sha256`, `size`, `symbol`, `build_ref`, `instance_ref`).
  Rows remain canonical JSON; each index is independently encoded (fixed-width
  key or hash + delta-coded row offsets, sorted, compressed per canonical rules)
  with its own digest, key type/order and entry count. Validation requires every
  index entry to resolve to the row with the matching canonical key. Readers
  open only requested indexes lazily and never materialize the full table for a
  point lookup. Adding a lookup key means a new named index in the registry and
  FPK2 table, not a new kind per key or an overloaded FPK1 key.

A third format was added after this section was written. **FPK3** is a
single-file, read-only runtime image of one whole generation
([`FPK3_SPEC.md`](FPK3_SPEC.md)); a release ships it alongside the JSONL and
FPK2 artifacts, one per target ([ADR 0002](adr/0002-fpk3-distribution.md)). It
has its own segment types and domain codes and does not use the kind numbers
below.

The kind registry is the single source of truth at `schemas/fpk-kinds.toml`
(validated against this table and Fission's full kind audit). Kind identifies
the domain, not the container version; each registry entry lists allowed
container formats and named indexes:

| Kind | Domain | Status | FPK1 legacy key | FPK2 indexes (1.0.0) | Notes |
|---:|---|---|---|---|---|
| 20 | FunctionDB | existing | symbol | `primary`, `code_sha256`, `normalized_code_sha256`, `size`, `symbol`, `build_ref`, `instance_ref` | FPK1 v1 tables stay valid; v2 uses FPK2 |
| 21 | TypeDB | existing | `type_id` | `primary` (structural `typedef`/`typeinst`), `typelayout` by type/build, `name`, `symbol` | structural and layout records separated |
| 22 | SemanticDB | existing | semantic record/fact keys | `entity`, `fact`, `predicate`, trust scope | fact-level trust filtering |
| 23 | SymbolDB | proposed | n/a | `primary`, `mangled`, `definition`, `instance`, scope | reserved for FKB ([audit](FPK_KINDS.md)) |
| 24 | LibraryDB | proposed | n/a | `primary`, `name_version`, `component` | |
| 25 | CompilerDB | proposed | n/a | `primary`, `compiler`, `build`, `library` | |
| 26 | ProvenanceDB | proposed | n/a | `evidence`, `attestation`, `claim_target` | runtime archive carries trust material needed by consumers |
| 27 | RuntimeDB | proposed | n/a | `primary`, `scenario`, `build`, `contract` | observation evidence, not semantic facts |
| 28 | PatternDB | proposed | n/a | `primary`, `kind`, `target` | candidate retrieval only |
| 29 | Compatibility aliases | proposed | n/a | `legacy_id` -> v2 entity (dataset-scoped) | separate table, not embedded in manifest |

The Fission repository-wide kind namespace audit is recorded in
[`FPK_KINDS.md`](FPK_KINDS.md): kinds 23–29 are unused outside FKB and reserved
for it. The registry still marks them `proposed`, which has to change before
any table ships. Kind numbers are never reused or reassigned. The
registry records kind, domain, allowed container format versions, schema
version, named indexes with key type/order/encoding, supported compression,
whether the table is required in the runtime archive and the consumer minimum
version. Header validation rejects unknown kinds, mismatched registry versions
and FPK1/FPK2 mismatches. Old Fission readers reject FPK2 magic/version
cleanly; they are never expected to parse v2 tables.

Runtime archive layout keeps the legacy-compatible signatures subtree and moves
the compatibility index to a separate table:

```text
signatures/
  functions/...        # paths retained; FPK2 v2 tables (or tested FPK1 projection)
  types/...
  semantics/...
  symbols/...          # new domains, assigned after audit
  libraries/...
  compilers/...
  provenance/...
  runtime/...
  patterns/...
  compat/legacy-alias.fpk   # kind 29, FPK2; dataset-scoped v1 alias index
SHA256SUMS.functions
SHA256SUMS.types
SHA256SUMS.semantics
SHA256SUMS.<new-domain>...
SHA256SUMS.compat
fission-kb.json
NOTICE
```

The manifest inside the runtime archive is minimal and digest-bound. It declares
the nine domains, pack data versions and ruleset versions, schema versions, FPK container/kind/index
registry version, required vs optional tables, artifact hashes/counts and
compatibility aliases by reference (the compat table digest/count, not its
contents). No domain is installed later from a separate URL; all nine belong to
one generation. Logical pack files may be split within one archive, but the
installer never mixes versions.

[ADR 0005](adr/0005-release-contract.md) (proposed) replaces the layout above
with one FPK3 image, `signatures/generation.fpk3`, next to `fission-kb.json`,
`NOTICE` and `SHA256SUMS`.

### Installer and reader prerequisites for FKB 1.0.0

Fission has no resource installer to extend: its main branch removed
`resources.lock`, the install scripts and the FID engine (Fission ADR 0040,
2026-12-24). The installer of releases `v0.7.0` to `v1.2.0` accepts only
`signatures/*`, `SHA256SUMS.*` and `NOTICE` in gzip tar archives, and those
releases read neither native datasets nor FKB. The following are therefore
blocking prerequisites for FKB 1.0.0, not optional follow-ups; who implements
installation is proposed in [ADR 0005](adr/0005-release-contract.md):

- An installer must accept `tar.zst` runtime archives (or both compression
  formats with the codec selected from the pinned artifact), accept and verify
  the top-level `fission-kb.json` generation manifest, support the
  manifest/schema/kind/index registry checks, install into an immutable
  generation directory and activate it atomically with rollback and idempotent
  reinstall. It decodes zstd itself (or bundles the codec) and never depends on
  a system `tar.exe` with zstd support. If a platform still requires a gzip
  variant, the release may publish `fission-kb-X.Y.Z-runtime.tar.gz` as another
  compression variant of the same internal manifest/content under the single
  version, listed with its own digest in the distribution manifest; variants
  are not separate generations and the installer verifies the same internal
  manifest.
- The Fission pinned consumer must read FPK2 and envelope v2 for all domain
  kinds while retaining v1/FPK1 readers, or a release must include a separately
  tested legacy projection. No implicit v1-reader compatibility is claimed from
  reusing a kind number. Old Fission without these changes keeps using `fid-1`
  and must reject or ignore `fkb-1.0.0` cleanly rather than partially loading
  it.
- The concrete Fission commit implementing these capabilities is pinned as the
  manifest's `consumer_baseline` (full SHA) and tested before the tag; the
  compatibility matrix separately proves old Fission + old releases keep
  working. The new archive's `SHA256SUMS` covers internal artifacts and never
  itself, the internal manifest or the outer archive; the outer digest lives in
  the distribution manifest outside the archive (section 12).

---

## 9. Fission consumer API contract

Fission is the consumer; this repository defines the data contract, not the
Rust analysis implementation. The consumer contract is versioned and pinned to
a full Fission commit SHA in release evidence (`consumer_baseline` in the
manifest; the literal string `main` is never acceptable).

Required consumer operations, defined semantically and validated by E2E tests:

1. **Generation discovery and verification.** Discover the installed
   generation, parse `fission-kb.json`, verify outer archive digest, all
   artifact digests, manifest schema/version compatibility, pack versions,
   FPK container/kind/index registry and reference-closure result. Report
   `match`, `mismatch`, `missing`, `invalid` or `masked` and domain record
   counts/trust summary through `resources status --json`. A FreshBench
   ablation view is the only case where some artifacts may be absent: the
   consumer/installer is given an `ablation_mask` bound to the full
   `manifest_sha256` (from the external distribution manifest), verifies that
   the mask is well-formed and that every present artifact still matches the
   full manifest digest, and permits absence only for tables belonging to
   explicitly masked domains/packs. Missing artifacts without a valid mask are
   `invalid`; masked results report `state: masked`, the mask digest, disabled
   domains/packs and `unavailable_domain`/`unavailable_pack` diagnostics for
   references into disabled tables. The full manifest is never rewritten for
   ablation and consumers never fall back to another resource for masked data.
   A single FPK3 image has no tables that could be left out; [ADR
   0005](adr/0005-release-contract.md) (proposed) applies the mask in the
   resolver instead.
2. **Lookup and identification.** Query FunctionDB by code hashes
   (raw and relocation-normalized), size, symbol and build; return
   implementation IDs, definition/instance refs, confidence/ambiguity and
   candidate SymbolDB names. Ambiguous matches are represented as ambiguity,
   never resolved by arbitrary choice. Existing `identify` behaviour is a
   subset of this contract.
3. **Type and hint resolution.** Resolve TypeDB prototypes, structured type
   expressions, class/enum/interface/trait layouts and field names for a
   language/ABI/build context, with layout completeness and structural vs
   layout identity. Consumer hint precedence stays: user/debug symbols first,
   then authoritative knowledge with documented ordering; TypeDB hints remain
   below user/DWARF/PDB. A layout marked partial/unknown must not be applied
   as if exact.
4. **Semantic lookup with trust filter.** Query SemanticDB facts by entity,
   predicate, condition and scope, applying fact-level `consumer_policy` and
   conflict/supersession status. Default filtering excludes `blocked` and
   superseded facts; the API returns fact hashes and trust axes so the
   consumer can display evidence. `analysis_use` is a v1 field only; migrated
   v1 facts use the `blocked`/`hint`/`scoped` mapping and verification-scope
   rule from section 3, and unreviewed facts remain blocked end-to-end.
5. **Language pack resolution.** Given a language hint or identified language,
   resolve only records valid for that pack/version and applicability; queries
   never merge C++ and Itanium-incompatible layouts or Rust layouts from a
   different compiler ruleset silently. Unknown language returns the
   language-neutral subset.
6. **Evidence and trust inspection.** Resolve ProvenanceDB evidence and
   attestations referenced by a returned record or fact, and report stale
   attestations as absent trust, not a crash.
7. **Diagnostics and compatibility.** `resources status --json` exposes KB
   version, internal manifest hash, generation path, state (`match`/`masked`/
   `mismatch`/`missing`/`invalid`), per-domain presence/schema/record counts,
   FPK container version, pack versions, trust counts and, for ablation,
   mask digest/unavailable lookups. The installer/CLI remains able to read
   `functiondb-1` resources through the compatibility layer. It cannot read
   `fid-1`: Fission has removed its FID engine (section 10). [ADR
   0005](adr/0005-release-contract.md) (proposed) records what that means for
   gate 10.

Installation semantics:

- Immutable generation directories under the per-user data root (for example
  `knowledge/releases/fkb-X.Y.Z/`) with an atomic activation pointer
  (`current` symlink where supported, or `current.json`/atomic rename on
  Windows).
- Install sequence: take a local archive (Fission's binary has no network
  client, so the user downloads it) → outer archive SHA-256 → path
  traversal/symlink safety → manifest parse → every artifact digest →
  schema/pack compatibility → reference-integrity quick check → staging → smoke
  query → atomic activation. Failure leaves the previous generation untouched.
  Reinstall of the same pin is a no-op. Rollback reactivates the previous
  immutable generation.
- The consumer pins one KB generation per target (tag, archive SHA-256, URL);
  where the pin lives is proposed in [ADR
  0005](adr/0005-release-contract.md). The installer keeps double verification:
  outer archive hash and internal artifact/pack checksums. It accepts the
  top-level `fission-kb.json` and `tar.zst` archives (section 8).

### Query performance contract

The consumer contract includes measurable performance budgets so large Rust/Go
standard-library coverage cannot silently make discovery or lookup unusable.
All measurements use a pinned reference runner (documented in tests/manifest:
CPU, memory, OS, Fission consumer commit, data on local disk), report the KB
version and table sizes, and are gated in CI on representative datasets with
large synthetic row counts in addition to the small 1.0.0 corpus:

| Metric | Measurement | Initial 1.0.0 budget |
|---|---|---|
| Cold generation verification + index open | full manifest hash verification, all nine domain tables opened, caches dropped | recorded per release and must stay within 20% of the `fkb-1.0.0` baseline on the reference runner; no untracked regression in MINOR releases without justification in the manifest |
| Cold query latency | first lookup after open for function hash, symbol, type and semantic query | p95 ≤ 50 ms on the reference runner for tables up to 1M records |
| Warm query latency | repeated lookups after warm cache | function/symbol/type p95 ≤ 5 ms; semantic query with trust filter p95 ≤ 10 ms up to 1M records |
| Peak resident memory | process RSS after loading metadata and running the standard query mix | ≤ index/mapped data size + 64 MiB overhead; no full-table materialization for point lookups; FPK2 indexes opened lazily |
| Index storage budget | each FPK2 named index and total index bytes versus the compressed FPK2 row payload (compat table reported separately) | each named index ≤ 40% of compressed row payload; total indexes ≤ 100% of compressed row payload for multi-key FunctionDB and ≤ 60% for other domains; indexes use delta-coded row offsets and canonical compression; exceeding requires an explicit manifest budget update and per-domain justification, not a blanket 25% cap across all indexes |
| Concurrent lookups | 8 concurrent readers on the standard query mix | no errors/deadlocks; aggregate throughput at least linear within 2× single-reader rate on the reference runner and memory remains bounded |
| Semantic trust filter | filtered query with blocked facts present | within the warm semantic budget; must not scan all fact rows for a point entity when an entity index exists |

The table was written for FPK2 tables. [ADR
0005](adr/0005-release-contract.md) (proposed) binds the budgets to the FPK3
image opened with a pinned root and splits the cold open into an install-time
verification and a pinned open. The numbers stay.

Budgets are evaluated as release gates and reported as artifacts; a lower
budget requires a manifest-approved baseline update, not only a benchmark note.
Exact numbers are calibrated against the pinned runner during Phase 0 and
frozen before the consumer E2E gate, but cannot be relaxed silently after the
1.0.0 baseline is recorded.

Consumer compatibility matrix: internal/external manifest schemas, query result
shapes, FPK container versions and kind/index registry support use explicit
minimum consumer versions in the manifest. A release gate tests old Fission +
old release, new Fission + old release, and new Fission + new KB, and verifies
environment behaviour with checkout-local authoring files hidden. Direct
compatibility tests open FPK1 v1 tables and FPK2 v2 tables (kinds 20/21/22 and
new kinds) with old and new reader builds, verify old readers reject FPK2/v2
with a clear incompatibility instead of misreading rows, and exercise
manifest-bound ablation masks against the full manifest verification path.

---

## 10. Legacy FID migration

Context: the Ghidra-derived FID corpus was removed from this repository's main
branch; `fid-1` remains published, and Fission `v0.7.0` to `v1.2.0` pin it in
their `resources.lock`. The FKB target is a native, reproducible knowledge
product that removes the default FID dependency without breaking existing
installations.

Since this section was written, Fission's main branch has removed the FID
reader, the matcher and the installer (Fission ADR 0040). The parts of
principles 2, 3 and 5 below that need them in new builds no longer apply. What
remains is that `fid-1` stays published and unchanged and that released
versions keep working.

Migration principles:

1. **Preserve, do not convert blindly.** `fid-1` artifacts stay published and
   unchanged. FID signature matches are not automatically relabeled as
   FunctionDB identities; only independently extracted FunctionDB code records
   with provenance create `fnimpl:` entities (with legacy `function:` aliases
   scoped to their dataset).
2. **Compatibility layer.** The integrated release provides a legacy-compatible
   runtime subtree (`signatures/functions`, `types`, `semantics`, and
   `SHA256SUMS.<domain>`) plus compatibility aliases in the internal generation
   manifest and external distribution manifest declaring provided legacy
   resources. Old Fission versions can continue to install `fid-1` and
   `functiondb-1`; new Fission (with the installer/readers prerequisites of
   section 8) can install the single KB generation. FID remains an optional
   resource for libraries not yet covered by FunctionDB, read through the
   existing reader behind a compatibility path. Legacy subtrees are verified by
   direct reader tests, not assumed compatible from the directory layout.
3. **Transition states.** In Fission, KB native data is additive first. FID
   name/signature facts keep their existing precedence only in the legacy path;
   new KB-backed naming uses documented FactStore precedence with no silent
   cross-source ambiguity selection. Once Fission defaults to the KB generation,
   FID is no longer installed by default; an environment-without-FID test suite
   must pass. Removal of FID reader code is out of scope for FKB 1.0.0 and is a
   later Fission decision.
4. **Coverage reporting.** The release metadata reports libraries/functions
   previously identifiable only from FID versus covered natively, so the
   temporary optional-FID rationale is measurable. This is a migration report,
   not a semantic claim.
5. **Rollback.** A new Fission installation can reactivate a previous KB
   generation or a legacy resource pin; installer tests cover reinstall
   idempotence, activation failure, rollback to previous generation and
   coexistence of legacy resource directories during transition.
6. **No FreshBench leakage.** Any migration evaluation binaries or expected
   outputs stay in FreshBench or outside datasets; FID artifacts are not copied
   into new knowledge datasets.

---

## 11. FreshBench integration and evaluation

FreshBench owns evaluation infrastructure and corpora; `fission-data` supplies
only release facts and query/install behaviour. The integration contract
defines both the evaluation metrics and the anti-leakage rules.

### Evaluation dimensions

| Benchmark | What it measures | KB inputs / protocol |
|---|---|---|
| Language identification | Accuracy of identifying source language | PatternDB/CompilerDB candidate evidence and Fission consumer results; evaluated against ground truth unknown to KB |
| Compiler identification | Accuracy of compiler family/version/ABI | CompilerDB/PatternDB evidence; includes versions not present in KB |
| Function recovery | Function identification precision/recall and naming | FunctionDB/SymbolDB; preserves existing stripped/unstripped, ambiguity and out-of-scope reporting |
| Type recovery | Type/struct/layout/prototype recovery accuracy | TypeDB structured expressions and layouts; distinguishes structural vs layout accuracy |
| Semantic recovery | High-level behavior recovery quality | SemanticDB facts under consumer policy; blocked/unverified facts excluded from "KB-on" scoring |
| KB ablation | Quality delta with domains/packs selectively disabled | FreshBench defines a manifest-bound ablation mask (domains and/or language packs) enforced by the consumer or presented as a filtered resource view; report per-domain and per-language deltas, unresolved-dependency diagnostics and fallback checks |
| Cross-version generalization | Quality on unregistered compiler versions/toolchains | Holdout toolchain versions never in released KB; reports are explicit about tested scope |
| Runtime equivalence | Execution equivalence of original vs recovered representation | FreshBench harness executing recovered code; Fission/recovered artifacts, with KB release facts linked |

Existing data-quality benchmarks in `benchmarks/` remain separate from
FreshBench. No benchmark result may be cited in this repository as a general
capability beyond its measured scope.

### Data leakage prevention

- FreshBench corpora, binaries, expected outputs and scenario answers never
  enter `datasets/`, `fixtures/`, `source/` or release archives. CI rejects
  known FreshBench identifiers/paths and requires a pinned source allowlist.
- Evaluation binaries are disjoint from KB corpus inputs by provenance: KB
  records enumerate source archive hashes, fixture hashes, build specs and
  toolchain digests. FreshBench independently checks that its evaluation
  artifacts are not the same build/fixture artifacts recorded in the KB source/
  build registry.
- **Contamination criteria.** FreshBench classifies each evaluation artifact
  by its relation to the KB build manifest:
  - `contaminated`: the evaluation artifact (or its exact fixture/expected
    output) is itself a KB build/fixture/extraction artifact or was used to
    derive KB records; it is excluded from generalization and KB-on quality
    claims (it may only serve as a diagnostic reproduction).
  - `upstream_overlap`: the evaluation binary shares an upstream project/
    version (for example zlib 1.3.1 or a Rust/Go standard-library version) with
    KB data but is a different build/toolchain/flags not present in the KB
    build registry. This is **not** contamination by itself; it is reported as
    in-distribution-upstream, and only builds on pre-declared held-out
    toolchain versions count as cross-version generalization.
  - `held_out`: neither the source build artifact nor its toolchain/layout
    ruleset is registered in the evaluated KB generation; these are the
    primary cross-version generalization targets.
  Sharing an upstream library name/version alone is not treated as contamination,
  and an exact KB build artifact is never counted as held-out merely because
  the benchmark binary was rebuilt/renamed. Classification uses artifact and
  build-spec digests plus recorded provenance, and is reported per result.
- A release records a `kb_build_manifest` (domain/pack versions, record counts,
  source/fixture/toolchain digests, release hash) so a FreshBench run is tied to
  an exact KB generation and contamination classification is reproducible.
- Cross-version holdouts are selected before KB development for the evaluated
  compiler/ABI versions; released datasets must not add those held-out
  builds. Contamination checks are part of FreshBench scoring, not merely
  advisory documentation.
- **Ablation mask semantics.** A general release archive always contains one
  complete generation and its full manifest; an ablation never edits that
  manifest or produces a public partial release. FreshBench supplies an
  ablation mask (disabled domain ids and/or language pack ids) bound to the
  generation's `manifest_sha256`. The consumer must enforce the mask before
  loading/querying disabled tables, or FreshBench may present a filtered view
  to a clean resource root together with the mask descriptor. The full
  generation's referential integrity is validated before masking. Under a
  mask, a reference into a disabled domain is reported as a typed
  `unavailable_domain` / `unavailable_pack` outcome (with the original ref),
  never silently dropped, never treated as a dangling-data failure, and never
  resolved by falling back to a disabled domain, another installed KB version,
  legacy FID, or authoring checkout files. Records shared across languages
  stay only when at least one enabled pack still uses them; language-specific
  records of a disabled pack are excluded. Dependencies are not auto-enabled:
  for example FunctionDB identity remains queryable when SymbolDB is disabled,
  while name resolution reports unavailable; disabling CompilerDB leaves build
  applicability unresolved. FreshBench's ablation report records the exact
  mask, disabled tables, unavailable lookup counts and per-metric scores so
  missing-domain effects are distinguishable from wrong answers. A filtered
  view retains the complete original generation manifest and presents it with
  the mask to the consumer, satisfying section 9's verification rule: present
  artifacts still verify against the full manifest, only explicitly masked
  domain/pack tables may be absent, and the consumer reports `state: masked`
  rather than `missing`/`invalid`.
- Ablation runs use clean resource environments and record which resources
  were present; query-time masks are not the only path, and no installed
  legacy resource may satisfy a disabled dependency.

---

## 12. Single release pipeline

Public releases are atomic generations identified by one Git tag and GitHub
release `fkb-<semver>` with manifest version `<semver>`. No per-domain or
per-language public tags are emitted. Development and internal validation may
proceed in slices, but no slice is a public release. SemVer: MAJOR for
incompatible ID/schema/query/contract changes, MINOR for backward-compatible
domains, packs, datasets or facts and coverage expansion, PATCH for corrections
that keep contracts. Trust downgrades or withdrawal of verified facts are
recorded in `knowledge_breaking_changes[]` and surfaced by installer/CLI even
for a PATCH.

Tags are created only after gates, not as the trigger that starts unverified
builds. The pipeline runs from a verified candidate commit; publication creates
the immutable tag on that same commit and promotes the already-built artifacts
without rebuilding:

```text
verified candidate commit (full source SHA; no public tag yet)
        │
pin source/fixture/toolchain verification
        │
LibraryDB build ─┐
CompilerDB build ┴─> FunctionDB + TypeDB + SymbolDB
                         │
                         ├─> SemanticDB review-gated facts
                         ├─> RuntimeDB fixture executions (pinned runner)
                         └─> PatternDB positive/negative validation
                                      │
                              ProvenanceDB evidence/attestations + trust materialization
                                      │
                        cross-domain schema/identity/license/reference validation
                                      │
                        reproducibility gate (static outputs byte-identical;
                        RuntimeDB normalization deterministic + contract replay)
                                      │
                        installer/consumer prerequisite check (pinned Fission commit:
                        tar.zst, generation manifest, FPK2/v2 readers, activation)
                                      │
                        runtime archive + metadata archive + internal generation manifest
                        + compat/legacy-alias table (digest referenced by manifest)
                                      │
                        external distribution manifest (hashes archives + internal manifest)
                                      │
                        SHA256SUMS + detached provenance attestation/signature
                        (hash/attest distribution manifest + archives; never embedded back)
                                      │
                        pinned Fission consumer E2E using local artifacts, distribution
                        manifest, clean environment, rollback and performance budgets
                                      │
                        create tag fkb-X.Y.Z at the verified commit; publish GitHub
                        release with the tested artifacts (no rebuild after tagging)
```

Release artifacts (external distribution assets):

```text
fission-kb-X.Y.Z-runtime.tar.zst     # contains internal generation manifest + signatures/* + NOTICE
fission-kb-X.Y.Z-metadata.tar.zst    # JSONL, stats, schemas, catalogs, evidence, reports
fission-kb-X.Y.Z-runtime.tar.gz      # optional compression variant of the same content/version
fission-kb-X.Y.Z-metadata.tar.gz     # optional compression variant of the same content/version
fission-kb-X.Y.Z-distribution.json   # external distribution manifest
SHA256SUMS                          # hashes assets above; never itself or a file hashing it
fission-kb-X.Y.Z.spdx.json
fission-kb-X.Y.Z.intoto.jsonl       # detached build provenance attestation
```

[ADR 0002](adr/0002-fpk3-distribution.md), accepted after this list was written,
ships one generation, image and runtime archive per target. [ADR
0005](adr/0005-release-contract.md) (proposed) puts the target into the archive
names.

Compression variants (`.tar.zst` and, where needed for a platform, `.tar.gz`)
contain the same internal manifest and files and are listed as variants of one
generation in the distribution manifest; they are not separate versions.

Release manifest separation is a one-way hash DAG:

```text
domain artifacts
  └─> internal generation manifest (hashes artifacts)
        └─> runtime / metadata archives (contain internal manifest + artifacts)
              └─> external distribution manifest (hashes archives + internal manifest)
                    ├─> SHA256SUMS (hashes archives, distribution manifest, SPDX)
                    └─> detached attestation/signature (attests distribution manifest,
                        archive digests and optional SHA256SUMS)
```

- **Internal generation manifest** (`fission-kb.json` inside the runtime
  archive, with a human-readable mirror in metadata) is the content contract:
  schema/version, version/tag string, source commit (full SHA), pinned consumer
  baseline commit (full SHA), all nine domain dataset descriptors, pack
  versions, FPK container/kind/index registry version, internal artifact paths/
  media types/sizes/SHA-256/record counts, source/fixture/toolchain digests,
  licenses, provenance references, compatibility aliases **by reference**
  (the digest/count of the separate kind-29 compat table, not the alias
  contents), knowledge-breaking changes and the coverage/validation ledger
  summary. Its artifact digests cover only other archive members; it does not
  contain its own digest or the enclosing archive digest. Its canonical hash
  (`manifest_sha256`) is computed outside as `SHA-256(JCS(manifest))` and
  recorded by the distribution manifest and attestations.
- **External distribution manifest** (`fission-kb-X.Y.Z-distribution.json`,
  outside both archives) is the distribution contract: tag/version,
  `manifest_sha256`, archive variant names, sizes and SHA-256 digests,
  optional complete public compatibility/breaking-change summary, discovery
  metadata. It only references upstream objects (internal manifest and
  archives). It must not contain a digest of `SHA256SUMS`, any attestation/
  signature file, or its own digest, because those files reference it or are
  downstream of it. Its own integrity is provided by the external `SHA256SUMS`
  and detached attestation.
- **`SHA256SUMS`** (outside archives) covers the distribution manifest, archive
  variants, metadata archive and SPDX document; it does not list itself or any
  file that lists it.
- **Detached attestation/signature** (`fission-kb-X.Y.Z.intoto.jsonl`) is
  outside both archives and attests the distribution manifest, archive digests
  and optionally `SHA256SUMS`; it is never referenced from the distribution
  manifest, internal manifest or checksum files, so there is no attestation
  cycle. Build provenance is attached at the strongest level the hosted build
  supports; it never substitutes for the reproducibility gate.

Installers take the expected archive digest from the consumer's pin or from
release discovery, verify the archive against the distribution
manifest/attestation, then verify the internal manifest and all internal
artifacts and the compat table. No object hashes a file that contains it,
directly or transitively.
The internal `SHA256SUMS` files cover their domain tables and compat table and
never themselves, sibling checksum files, `fission-kb.json` or the outer
archive.

For static generated outputs (LibraryDB/CompilerDB/FunctionDB/TypeDB/
SymbolDB/PatternDB, SemanticDB build products and normalized RuntimeDB
records derived from preserved raw artifacts), CI rebuilds from pinned inputs
and requires byte equality. RuntimeDB raw observations may vary between runs;
their gate is deterministic normalization from preserved raw artifacts plus
observation-contract replay equivalence (section 6), not raw trace byte
equality. The final gate checks the whole release closure, not only per-domain
success. Semantic annotations and independent reviews are human-authored inputs;
their generated downstream artifacts are deterministic. Accuracy reports from
the trust gate are preserved as release evidence even on failure and block
publication when required criteria are unmet.

---

## 13. FKB 1.0.0 completion criteria

FKB 1.0.0 is the first public release and must contain all nine domains with
implemented, non-placeholder data for all four languages, one version and one
internal/external manifest pair, and end-to-end verification. It is an
architecture-completeness release, not a large-coverage release. Later MINOR
releases expand libraries, compilers, ABIs, platforms, versions and verified
facts without changing the public release unit.

### 1.0.0 capability matrix (all cells required)

| Domain | C | C++ | Rust | Go |
|---|---|---|---|---|
| FunctionDB | Functions from zlib fixtures | Methods and constructors/destructors from C++ fixtures | Monomorphized generic instances with definition/instance links | Functions and methods with receiver shape |
| TypeDB | Struct/union/enum/typedef and prototypes | Classes with inheritance, vtable/RTTI layout, templates | Enums, structs, trait objects, niche layout, generic instances | Structs, interfaces, slices, strings, maps |
| SemanticDB | Reviewed API behavior facts from zlib catalog | Reviewed RAII/lifecycle facts | Reviewed Drop/Panic behavior facts | Reviewed Defer/panic behavior facts |
| ProvenanceDB | Source/toolchain/fixture evidence and attestations | Same | Same | Same |
| RuntimeDB | Legal scenario execution observations | Same | Same | Same |
| CompilerDB | GCC build identity, flags, target, ABI, reproducibility fingerprint | GCC and Clang builds (ABI/compiler distinction demonstrated) | rustc build identity, version, target, layout ruleset | gc build identity, Go version, target, runtime metadata ruleset |
| LibraryDB | zlib 1.3.1 package/variant/public surface | Minimal STL/library fixture identity and license binding | `core`/`alloc`/`std` component identities and versions | Standard library package identities and versions |
| PatternDB | Validated C idiom/function-start pattern with positive/negative fixtures; GCC metadata toolchain detection | Vtable/RTTI recognition patterns with evidence; GCC vs Clang metadata toolchain detection | Rust niche/trait-object/drop patterns; rustc metadata toolchain detection | Go runtime/pclntab/interface patterns; gc metadata toolchain detection |
| SymbolDB | C symbols reconciled with headers/ELF | Itanium mangling/demangling with definition/instance relations | Rust v0 mangling/demangling and generic instances | Go symbol table/pclntab names and methods |

Every cell requires real records generated from pinned fixtures/toolchains or
existing zlib data, applicable schema validation, domain tests, cross-domain
references that close, and evidence. "Schema exists" or "record is empty" is a
failure of the cell.

### Readiness ledger

The repository and manifest track each domain × language capability with
separate fields, never collapsed into one boolean:

- `implementation`: `not_started` | `schema_only` | `implemented` | `verified`
  (code/extractor/importer/consumer support state, with tests);
- `data`: `none` | `fixture_generated` | `validated` (record counts, datasets
  and validation report refs);
- `verification`: per-trust aggregation of the records counted for the claim,
  including fact-level review/test attestations and stale-review counts;
- `support_claim`: only `supported` when implementation is `verified`, data is
  `validated` and at least one required validated scope exists, with all
  required semantic claims independently reviewed; otherwise `in_progress` or
  `not_supported`. Placeholder rows or blocked-only facts cannot yield
  `supported`.

Consumers and release notes read this ledger rather than inferring support from
schema presence or table existence.

### Release completion gate

1. One tag `fkb-1.0.0` on the verified source commit, one internal generation
   manifest and one external distribution manifest declare all nine domains;
   each domain has non-empty, actually built and validated record sets in the
   capability matrix for all four language packs; every cell passes validation
   and its required trust gates. The tag is created only after gates and the
   published assets are the tested artifacts, not a rebuild.
2. All entity, symbol, type, build, library, evidence, attestation and
   cross-domain references resolve with zero dangling references under the
   domain-profile rules (LibraryDB/CompilerDB build-independent refs, no
   build-cycle, no self-referential attestation). Every analysis-relevant fact
   has ProvenanceDB evidence and materialized trust; authored trust fields
   including `analysis_use` are rejected; unresolved conflicts block affected
   claims/cells.
3. Existing FunctionDB/TypeDB/SemanticDB zlib contracts, v1 records and FPK1
   kinds 20/21/22 are preserved without effectiveness/layout regression, and
   v2 tables use FPK2 with multi-key indexes per the registry. SemanticDB facts
   required for the reviewed 1.0.0 cells have independent human approval bound
   to their claim/fact hashes, with any v1→v2 review carry-over covered by a
   human-approved migration-bridge attestation or re-review; all other facts
   remain blocked when unreviewed. No stale review counts as approval.
4. The 1.0.0 capability matrix is satisfied for C, C++, Rust and Go with
   distinct compiler/ABI evidence where required (C++, Rust, Go minimal
   fixtures; GCC/Clang distinction where claimed). Claims beyond the measured
   fixtures are not made.
5. Every static generated artifact and the final manifests can be regenerated
   byte-identically from a clean checkout with pinned sources, fixtures,
   toolchains and containers. RuntimeDB satisfies reproducibility through
   preserved raw artifacts, deterministic normalization under the pinned
   normalizer version, and successful observation-contract replay equivalence;
   raw trace byte equality is not required. The gate covers all nine domains.
6. The pinned Fission consumer baseline commit implements and passes the
   installer/reader prerequisites: `tar.zst` support (including a Windows path
   that does not rely on system `tar.exe` zstd support), top-level generation
   manifest acceptance/verification, immutable generation activation and
   rollback, and FPK2/envelope v2 readers for all domain kinds (or a tested
   legacy projection). Old-format/v2/FPK2 reader compatibility tests pass; an
   old Fission build without the prerequisites rejects `fkb-1.0.0` cleanly.
7. Runtime archive passes outer SHA-256 against the distribution manifest,
   internal artifact digests, schema/pack compatibility, reference-integrity
   and smoke-query checks before activation. Installation uses immutable
   generations with atomic activation, no-op reinstall, failure-preserves-
   current and rollback to a previous generation.
8. Pinned Fission consumer E2E passes against the release with authoring-tree
   hidden dependencies, including domain lookup, trust filtering, language/ABI
   scoping, `resources status --json`, legacy compatibility and rollback, and
   meets the query performance budgets on the reference runner with reported
   measurements.
9. Release artifacts include source commit, pinned consumer commit, upstream/
   fixture/toolchain digests, license texts and SPDX metadata, coverage ledger,
   compatibility metadata, separate compat/legacy-alias table, and build
   provenance attestation. The internal manifest, external distribution
   manifest, `SHA256SUMS` and detached attestation follow the one-way hash DAG:
   no manifest or checksum file hashes itself, a file that contains it, or a
   downstream checksum/attestation file.
10. `fid-1` and `functiondb-1` artifacts remain unchanged and compatibility
    declarations/tests cover old release with new and old Fission combinations;
    no FID requirement is introduced into the new KB path. Ablation masks bind to
    the full manifest and verify present artifacts without relaxing unmasked
    integrity checks.
11. FreshBench-facing release facts and contamination policy hold: no
    FreshBench evaluation corpus content was used to build KB records; the
    release identifies exact KB inputs and supports manifest-bound ablation
    masks with explicit unavailable-dependency semantics.

[ADR 0005](adr/0005-release-contract.md) (proposed) says which targets these
gates bind, records new Fission with `fid-1` (gate 10) as not applicable and
redefines the cold-open measurement behind gate 8. Until it is accepted the
gates read as written.

---

## 14. Phased implementation plan and test strategy

Implementation is phased internally; no phase emits a public release. Each
phase ends with a vertical, validated slice across affected domains and packs,
and all phases feed the one FKB 1.0.0 release. The plan starts with shared
backbone and current C data migration before adding language depth.

### Phase 0 — Backbone, common contract and migration tooling

- Establish schemas/common (envelope v2 core and domain profiles, target
  contexts, canonical declaration/instance/implementation/compiler/build/
  symbol/type/layout/runtime-execution keys, reference-edge policies, claim/
  attestation/record hash preimages, trust decision table/conflict sets/
  supersession, JCS canonicalization), schema registry with per-domain and
  per-pack references, FPK2 specification and kind/index registry skeleton
  (including kind 29 compatibility aliases), ProvenanceDB/LibraryDB/
  CompilerDB contracts, internal generation manifest and external distribution
  manifest schemas, catalog schema and coverage ledger schema.
- Add deterministic v1→v2 migration tools preserving existing `function:`,
  `type:`, `semantic:` IDs as compatibility inputs, payloads, FPK1 kinds
  20/21/22 and SemanticDB review/fact policy; split TypeDB structural and
  layout records and FunctionDB implementation/instance/definition records,
  move legacy alias mappings into the dedicated compat table, and keep v1
  records unmodified. v1 reviews migrate only to claim/fact hashes with a
  human-approved migration-bridge attestation or explicit re-review, otherwise
  unverified/blocked.
- Audit Fission's complete FPK kind namespace and pin kinds 23–29 in the
  registry before new tables ship; document the source-contract audit. File
  the Fission installer/reader prerequisite work (tar.zst/native zstd and
  Windows path, generation manifest, generation activation, FPK2 + envelope v2
  readers) and verify the pinned baseline supports it before Phase 5.
- Tests: schema validation; domain-profile contradictions (LibraryDB has no
  build_refs, CompilerDB build does not self-reference, ProvenanceDB
  primitives carry no trust/attestation refs); valid/invalid target tuples;
  JCS/canonical hash golden vectors proving attestation → claim and record →
  trust+attestation has no cycle, that editing a claim or legacy alias stales
  its attestation, and that migration without a bridge leaves facts blocked;
  canonical identity tests for C++ overloads, same-version different compilers,
  same object/symbol across builds, Rust/C++ const generics and non-type
  template arguments, TU-scoped static symbols, build-independent
  typedef/typeinst and build-scoped typelayout; migration idempotence and
  dataset-scoped legacy resolution via compat table; forbidden authored trust/
  analysis_use fields; build/evidence DAG checks; allowed symbol/recursive-
  type/generic/observation cycles and forbidden by-value type cycles; FPK2
  multi-index round-trip and legacy FPK1 equivalence; legacy schema
  compatibility.

### Phase 1 — Cross-cutting domains on the existing C fixture

- Implement LibraryDB, CompilerDB and ProvenanceDB as real first datasets for
  zlib 1.3.1 / GCC 13.3.0 (build graph, flags, container/toolchain digests,
  target/ABI/data model, source/license/fixture/evidence records and
  attestations). Materialize record and fact trust from ProvenanceDB.
- Migrate FunctionDB/TypeDB/SemanticDB to envelope v2 and register them on the
  shared catalog. Begin SymbolDB for C symbols, header/ELF reconciliation and
  macro/platform unresolved relations; begin PatternDB and RuntimeDB with
  small positive/negative zlib fixtures and pinned legal executions using the
  raw/normalized/contract layers.
- Tests: deterministic rebuild byte equality for static outputs, RuntimeDB
  normalization determinism and contract replay on nondeterministic traces
  (ASLR, timestamps, scheduling), stable runtime execution IDs independent of
  raw trace hashes, cross-domain closure (catalog ↔ dataset ↔ evidence ↔
  manifest), license/SPDX notices, trust materialization table/fact-level
  policy separation, partial-applicability conflict detection/adjudication/
  supersession and stale-attestation tests, TypeDB structural refs staying
  valid when a new build/layout is added, existing FunctionDB effectiveness and
  TypeDB layout accuracy unchanged.

### Phase 2 — C++ Knowledge Pack vertical slice

- Add C++ pack schemas/descriptors: classes/bases/vtable/RTTI, templates and
  instantiation identity, constructors/destructors, Itanium mangling and
  definition/instance relations, RAII semantic vocabulary, minimal STL/library
  fixtures, GCC and Clang pinned builds proving compiler/ABI separation.
- Complete all nine domains for the C++ matrix cell with real generated records,
  evidence, independent review of required semantic facts and execution
  observations.
- Tests: class/vtable/RTTI layout assertions against compiler output, template
  instance identity and mangling round-trips, GCC vs Clang applicability
  separation, cross-domain Symbol/Type/Function links, deterministic rebuild.

### Phase 3 — Rust Knowledge Pack vertical slice

- Add Rust pack schemas/descriptors: enum/niche/struct layout, trait objects,
  generics/monomorphization, Drop/panic descriptors, Rust v0 demangling,
  definition/instance relations, `core`/`alloc`/`std` minimal fixtures and
  rustc build identity/layout ruleset.
- Complete all nine domains for Rust with real records, reviewed Drop/Panic
  facts, fixture executions, runtime/pattern positive-negative tests.
- Tests: layout assertions against rustc/compiler metadata (not hand-written
  assumptions), v0 demangling and instance identifiers, compiler-version
  applicability and stale-layout rejection, drop/panic execution observations,
  cross-link closure, deterministic rebuild.

### Phase 4 — Go Knowledge Pack vertical slice

- Add Go pack schemas/descriptors: pclntab and runtime type metadata decoding,
  slices/interfaces/structs/maps/strings, receiver/method identity, Go
  symbols, defer/goroutine/channel metadata, Go internal ABI and gc build
  identity, standard-library minimal fixtures.
- Complete all nine domains for Go with real records, reviewed Defer/Panic
  facts, legal fixture observations and runtime/pattern tests.
- Tests: pclntab/type metadata extraction fixtures, interface/slice/map layout
  assertions, symbol/method reconciliation, defer/panic observation replay,
  cross-domain closure, deterministic rebuild.

### Phase 5 — Packaging, consumer contract and migration hardening

- Implement manifest/packaging from one source, runtime and metadata archives,
  compatibility metadata, SPDX/provenance attestation, coverage ledger
  integration, single `fkb-X.Y.Z` release workflow depending on the full
  reproducibility gate.
- Implement/verify pinned Fission consumer contract including the required
  Fission-side installer/reader changes (tar.zst/native zstd with a Windows
  path independent of system tar.exe, generation manifest, generation install/
  activation/rollback, FPK2 and envelope v2 readers for all kinds) and query
  performance budgets on the pinned reference runner. Keep the FID
  compatibility/migration matrix. (Fission has since removed its FID reader;
  see section 10.)
- Compose internal generation manifest and external distribution manifest with
  one-way digest references and no self-referential hashes; the distribution
  manifest contains no `SHA256SUMS`/attestation digests. Verify manifest-bound
  ablation masks, masked verification semantics and unavailable-dependency
  behaviour with FreshBench-facing fixtures.
- Tests: release archive reconstruction and byte determinism of static outputs,
  RuntimeDB normalization/replay checks, outer/inner digest tamper rejection,
  manifest/checksum/attestation one-way DAG tests (distribution manifest does
  not contain downstream checksums or attestations; no self-hash), path
  traversal/symlink safety, schema incompatibility rejection, old/new
  release-Fission compatibility combinations, direct FPK1/v1 and FPK2/v2 reader
  tests for kinds 20/21/22 and new kinds, old reader clean rejection of
  FPK2/v2 generations, clean environment with authoring checkout hidden,
  failure/rollback/idempotence, no-FID default environment, performance budget
  gates, masked-view validation (present artifacts verified, only masked files
  absent), FreshBench identifier/path leakage rejection.

### Phase 6 — 1.0.0 acceptance and release

- Run all static, reproducibility, accuracy/trust, consumer E2E and FreshBench
  release-fact checks for the complete capability matrix; freeze the 1.0.0
  coverage ledger and independent review attestations; publish one tag
  `fkb-1.0.0`.
- Post-release, MINOR releases add data coverage and verified knowledge in the
  same single-generation contract; migrations are versioned and
  deterministic and never break legacy `fid-1`/`functiondb-1` artifacts.

### Cross-cutting test strategy

- **Unit and schema tests** for validators, canonicalization, hash inputs,
  pack extensions, extractors (including existing synthetic ELF tests and new
  Rust/Go fixtures), demanglers, FPK codec and manifest parsing.
- **Golden and negative fixture tests** for malformed records, dangling refs,
  duplicate IDs, wrong trust authorship, stale attestations, forbidden content,
  license failures and kind-registry mismatches.
- **Reproducibility tests** require byte-identical rebuilds of static committed
  outputs from clean state with pinned inputs; builds must not depend on host
  paths, time or network beyond pinned fetches. RuntimeDB tests verify raw
  evidence preservation, deterministic normalization under a pinned normalizer
  and observation-contract replay equivalence rather than raw trace byte
  equality, including deliberately nondeterministic frames (ASLR, pids,
  timestamps, goroutine/scheduler ordering).
- **Independent accuracy gates** separate from FreshBench and from the release
  tests: FunctionDB identification, TypeDB layout assertions per language,
  Symbol reconciliation, Pattern positive/negative thresholds, RuntimeDB replay,
  Semantic review policy. Failed reports remain artifacts.
- **Knowledge conflict tests** cover conflicting facts from independent sources,
  deterministic `conflicting`/`blocked` materialization, adjudication
  attestations, stale adjudications and release-cell failure until resolution.
- **Compatibility and installer tests** cover all release/source/consumer
  combinations, FID coexistence and removal from default flow, tar.zst (and
  Windows non-system-tar path) and manifest acceptance, direct FPK1/v1 and
  FPK2/v2 readers, atomic generation activation, rollback and
  offline/missing-artifact failure.
- **Performance tests** run the query contract on the pinned reference runner
  and synthetic large tables (including 1M-row tables), measuring cold
  verification/open, cold and warm lookup latency percentiles, peak RSS,
  per-index and total index storage overhead and 8-reader concurrency against
  the budgets in section 9; reports are release artifacts.
- **Manifest integrity tests** verify the one-way DAG domain artifacts →
  internal manifest → archives → distribution manifest → `SHA256SUMS`/
  detached attestation, absence of downstream/self digests in the distribution
  manifest, archive-to-distribution hash binding, and that installers never
  trust an internal manifest without the distribution/outer archive check.
- **Ablation verification tests** confirm masked views retain the full manifest,
  verify all present artifacts, reject missing artifacts without a valid mask,
  and report typed unavailable-domain/pack diagnostics without fallback.
- **Evaluation discipline** keeps FreshBench corpora and expected outputs out
  of this repository and out of datasets; ablation experiments use FreshBench
  with pinned KB release facts, manifest-bound masks and explicit contamination
  status.
