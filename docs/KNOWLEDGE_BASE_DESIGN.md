# Fission Knowledge Base — integrated design

Status: design specification for `fkb-1.0.0`. Not yet implemented.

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
├── tools/               builders, validators, pack framework, packaging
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
| `scripts/*-build.sh` and image pins | `toolchains/` definitions invoked by `tools/` |
| `.github/workflows/release.yml` packaging | `packaging/` composition sourced from one manifest |
| `upstream/inputs` | Unchanged local download cache (not committed) |

The runtime archive keeps the legacy-compatible `signatures/<domain>/...` tree
and `SHA256SUMS.<domain>` names (section 8). Moving authoring paths is not a
runtime consumer change.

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
| RuntimeDB | What was observed when this fixture executed? | Inputs/fixture digest, environment, build refs, trace/output/state observations, sanitizer results, replay records | General "always true" semantic claims, static runtime layout knowledge |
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
    └──────────────> PatternDB ──candidate matches──> FunctionDB / SymbolDB / TypeDB / LibraryDB
                           ▲
RuntimeDB ──executes──> CompilerDB build + LibraryDB variant + fixture digest
```

Allowed reference directions are acyclic at the release gate except for the
explicitly typed candidate or observation links:

- LibraryDB is referenced by all dataset-bearing domains; it does not reference
  FunctionDB/TypeDB/SemanticDB.
- CompilerDB references LibraryDB and sources; it does not reference semantic
  claims.
- FunctionDB references SymbolDB definitions/instances/symbols, CompilerDB
  builds, LibraryDB packages.
- SymbolDB relation records reference FunctionDB definition/instance entities
  and TypeDB type entities, and own the name/mangling mapping. A FunctionDB
  implementation carries the corresponding `symbol_ref`, `definition_ref` and
  `instance_ref`; the two directions are validated as one bidirectional
  mapping, not duplicated strings.
- TypeDB references SymbolDB symbols, LibraryDB and CompilerDB, and FunctionDB
  associated implementations.
- SemanticDB references SymbolDB entities, FunctionDB definitions/instances,
  TypeDB prototypes/types and CompilerDB build conditions.
- PatternDB references evidence, fixtures and positive/negative entities; its
  matches may target FunctionDB/SymbolDB/TypeDB/LibraryDB but never create a
  canonical identity.
- RuntimeDB references FunctionDB implementations, CompilerDB builds,
  LibraryDB variants and fixtures; it does not reference SemanticDB claims as
  proof of an observation (evidence links go through ProvenanceDB).
- ProvenanceDB and trust are cross-cutting; every domain references evidence
  and attestations, and ProvenanceDB references artifacts by digest.

---

## 3. Common envelope v2

Envelope v2 wraps every domain record. Domain payloads are validated by domain
schemas with language-pack extensions.

```json
{
  "schema": "fission-kb/functions/2",
  "domain": "function",
  "entity_id": "function:zlib:1.3.1:linux-x86_64:deflate.o:deflate",
  "record_id": "function:zlib:1.3.1:linux-x86_64:deflate.o:deflate",
  "record_sha256": "<JCS SHA-256>",
  "dataset_id": "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
  "language": "c",
  "library_ref": "library:native:zlib:1.3.1",
  "applicability": {
    "languages": ["c"],
    "platforms": ["linux-x86_64"],
    "architectures": ["x86_64"],
    "abis": ["sysv"],
    "build_refs": ["build:zlib:1.3.1:linux-x86_64:gcc-13.3.0:O2"]
  },
  "payload": {},
  "evidence_refs": ["evidence:source:sha256:..."],
  "attestation_refs": ["attestation:review:sha256:..."],
  "trust": {
    "origin": "source_verified",
    "derivation": "deterministic_generated",
    "verification": "tested",
    "consumer_policy": "hint"
  }
}
```

Rules:

1. **Authored vs derived.** `schema`, `domain`, ids, `dataset_id`, `language`,
   `applicability`, `payload`, `evidence_refs`, `attestation_refs` are authored
   or build-derived inputs. `record_sha256` and `trust` are derived by the
   builder from the canonical record and ProvenanceDB attestations. A validator
   rejects authored `trust`, `record_sha256`, `verification` or
   `consumer_policy` fields. This extends SemanticDB's existing rule.
2. **Record hash.** v2 hashes use RFC 8785 JSON Canonicalization Scheme (JCS)
   over the record without `record_sha256`. The hash covers identity, dataset,
   applicability, payload, language and evidence refs; attestation refs are
   excluded so adding evidence does not stale unrelated hashes. Fact-level
   hashes inside SemanticDB remain defined by `SEMANTIC_MODEL.md` and are
   recomputed over JCS-encoded fact inputs in v2; the v1→v2 migration records
   both legacy canonical and JCS hashes in a migration manifest so existing
   review bindings are not silently reinterpreted.
3. **Entity vs revision.** `entity_id` is stable across releases and dataset
   revisions. `record_id` identifies a revision where a domain can have more
   than one record for an entity (for example platform-scoped records); v2
   defaults `record_id == entity_id` and requires a domain-defined discriminator
   only where needed. `record_sha256` identifies the exact record bytes.
4. **Language.** `language` is one of `c`, `cpp`, `rust`, `go` for
   language-specific records. Domain records that describe shared artifacts
   (for example a GCC container build) use `language: "multi"` and enumerate
   languages in `applicability.languages`. Cross-language ABI sharing (C and
   C++ on System V) is explicit through `applicability.languages` and build
   refs, not an assumed equality.
5. **Applicability.** Every claim states where it applies. Empty applicability
   lists are not allowed in v2 release records; an intentionally universal
   claim is written as an explicit closed-world set or a `universal` marker
   with documented meaning per domain. Build refs must resolve to CompilerDB.
6. **Legacy compatibility.** v1 schemas and records remain readable. A v1
   record is mapped to the v2 envelope by a deterministic migration with a
   recorded mapping version; the v2 record preserves the v1 `function_id`,
   `type_id` or `semantic_id` unchanged as `entity_id`. New v2 fields (language,
   structured type expressions, trust axes) are additive where possible; FPK
   kind 20/21/22 remain valid.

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
  (SemanticDB and any future fact-structured domain), per fact. Record trust
  for a fact-structured record is the conservative aggregation of its facts and
  never upgrades an unverified fact.
- Attestations are immutable ProvenanceDB objects targeting a record or fact
  hash and a normative ruleset hash (pack version, schema version, review
  policy). Changing a claim, its evidence, or a normative pack rule makes an
  attestation stale; stale attestations do not contribute to trust and block
  release when the fact is required for completion claims.
- A source-verified artifact can still contain `ai_assisted` + `unverified` +
  `blocked` facts. An observation in RuntimeDB is `measured` and verifies
  itself as an observation, not as a universal semantic claim.
- Consumer policy is the only field consumers apply for gating analysis use.
  Default consumer behaviour is to ignore `blocked` facts and treat `hint` and
  `strong_hint` according to Fission's documented precedence.

---

## 4. Identity and reference model

### Identity namespaces

Existing v1 identifiers remain canonical:

```text
function:<library>:<version>:<platform>:<object>:<symbol>
type:<library>:<version>:<platform>:<kind>:<qualified-name>
semantic:<library>:<version>:<symbol>
```

New namespaces extend the same scheme. Segments use the existing safe charset;
qualified names and symbols use percent-encoding for `:`, `%`, `/` and control
characters so an ID parses unambiguously. Namespaces:

```text
# FunctionDB callable entities (build-independent)
fndef:<library>:<version>:<language>:<qualified-callable-name>
fninst:<library>:<version>:<fndef-sha256-prefix>:<type-args-sha256>

# SymbolDB names, definitions and instance relations
symbol:<library>:<version>:<scheme>:<mangled-sha256>
symdef:<library>:<version>:<language>:<definition-sha256>
syminst:<library>:<version>:<symdef-sha256-prefix>:<canonical-instance-sha256>

# LibraryDB, CompilerDB
library:<ecosystem-or-native>:<name>:<version>
compiler:<family>:<version>:<target-triple>
build:<library>:<version>:<platform>:<compiler-version>:<variant>

# ProvenanceDB, RuntimeDB, PatternDB
evidence:<kind>:sha256:<digest>
attestation:<kind>:sha256:<digest>
runtime:<library>:<version>:<scenario>:<execution-id>
pattern:<scope>:<kind>:<stable-name>
```

### Callable layers

The three callable layers are distinct entities:

| Layer | ID | Identity basis | Owner |
|---|---|---|---|
| Definition | `fndef:` | Language-level declared callable (function, method, trait method, generic origin) independent of build | FunctionDB entity; name and mangling relations in SymbolDB |
| Instance | `fninst:` | Definition plus canonical normalized type arguments; non-generic callables have an instance with empty type arguments only when an instance record is needed for an indirect call or function pointer; otherwise definition is directly realized | FunctionDB entity; mangling and definition↔instance relation in SymbolDB |
| Build implementation | `function:` (existing) | Concrete object file, symbol and build producing code; preserves the existing v1 ID and code hashes | FunctionDB |

Every v2 FunctionDB implementation references exactly one SymbolDB
`symdef:`/`syminst:` pair (or a documented `unresolved` state) and at most one
FunctionDB `fndef:`/`fninst:` realization. Multiple implementations of the same
instance across optimization levels, compiler versions, platforms or duplicate
code symbols are separate `function:` records. Generic monomorphizations are
separate `fninst:` entities with canonical type-argument hashes, never inferred
from a symbol string alone; SymbolDB records the mangled-symbol evidence and
definition↔instance relation, while FunctionDB records the code identity.
Demangling is a SymbolDB capability: records carry the scheme (`itanium`,
`msvc`, `rust-legacy`, `rust-v0`, `go`, `c-plain`, `unspecified`), mangled and
canonical forms, and evidence for any inferred mapping. A failed or ambiguous
demangling never invents a definition link.

Type identity follows the same principle: TypeDB owns nominal and instantiated
type entities (`type:` preserved; generic type instances use the existing
`kind` segment extended with pack-defined kinds), and SymbolDB owns the mangled
name forms that refer to them. Structural identity and layout identity are
separate hashes:

- `structural_sha256` is namespaced by language pack id/version and covers the
  canonical type expression, nominal references, generic arguments, variants
  and prototype shape, excluding names that are not semantically relevant and
  excluding layout.
- `layout_sha256` covers the canonical layout representation plus the ABI
  identity, target data model, layout ruleset id/version and compiler-relevant
  layout authority from CompilerDB. It does not include optimization levels
  that do not affect layout, but it does distinguish compiler/ABI rulesets when
  layout can differ (for example Rust compiler versions).

### Reference integrity

All `*_ref` and `*_ids` values must resolve within the same release manifest or
be declared as an external ref with a pinned digest and reason. Dangling
references fail the release gate. Required checks include:

```text
FunctionDB.symbol_ref              -> SymbolDB symbol
FunctionDB.definition_ref          -> FunctionDB fndef / SymbolDB symdef
FunctionDB.instance_ref            -> FunctionDB fninst / SymbolDB syminst
FunctionDB.build_ref               -> CompilerDB build
TypeDB.associated_function_ids     -> FunctionDB function
TypeDB.symbol_refs                 -> SymbolDB symbol
TypeDB.layout.applicability        -> CompilerDB ABI/build + pack version
SemanticDB.references              -> FunctionDB function/instance, TypeDB type, SymbolDB symbol
RuntimeDB.function_ref/build_ref   -> FunctionDB function + CompilerDB build
PatternDB.validation.matches[*]    -> FunctionDB/SymbolDB/TypeDB/LibraryDB entity
SymbolDB.definition/instance links -> FunctionDB fndef/fninst, TypeDB type
All library_ref                    -> LibraryDB library
All evidence_refs                  -> ProvenanceDB evidence
All attestation_refs               -> ProvenanceDB attestation
SemanticDB / fact-level claims     -> matching fact_sha256 / record_sha256
```

References name entities by ID, never embed the target's payload. The validator
runs closure checks within a domain, across all nine domains, and against the
release manifest artifact digests.

---

## 5. Language Knowledge Packs

A Language Knowledge Pack is a versioned, schema-validated extension and data
contract in `packs/<language>/`. It is not a separate DB and not a separate
release. Packs share the common envelope and domain base schemas and add:

- `manifest.toml`: pack id, version, language, supported language editions and
  toolchains, ABI/layout/mangling rule identifiers, extension schema versions,
  importer ids, vocabulary ids, trust requirements and fixture set;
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

A record may only use kinds and fields provided by a pack whose language it
declares. Pack version and extension version are recorded in dataset metadata
and included in applicability/attestation rule hashes. Pack upgrades that change
normative meaning stale dependent attestations.

### Initial pack scope for FKB 1.0.0

| Pack | Language/toolchain scope | ABI/layout/mangling rules in 1.0.0 | Minimal FKB 1.0.0 focus |
|---|---|---|---|
| `c` | C11/C17; GCC 13.3.0 and Clang (pinned version) on Linux x86_64 | System V AMD64 C data model; C linkage; existing zlib records migrated | Struct/layout/prototypes, function code identity, API semantics, symbol reconciliation, function-start patterns, execution observations |
| `cpp` | C++17/20; GCC 13.3.0 and Clang on Linux x86_64 | Itanium C++ ABI, Itanium mangling, vtable/RTTI layout rules; MSVC ABI is future scope | Methods, classes with single and virtual inheritance, vtable/RTTI layout, constructors/destructors, templates and instances, RAII semantics, Itanium demangling, STL minimal fixtures |
| `rust` | Rust stable line pinned in `toolchains/`; rustc | Rust v0 mangling, language layout descriptors keyed by compiler version, Drop/panic model | `Option`/`Result`/`Vec`/`String`-shaped facts, enums and niche layouts, traits/trait objects, monomorphizations, drop glue/panic observations, `core`/`alloc`/`std` minimal fixtures |
| `go` | Go stable line pinned in `toolchains/`; gc compiler | Go internal ABI identity, `pclntab` and runtime type metadata decoding rules, interface/slice/map/string layout | Functions/methods, slices/interfaces/struct layouts, goroutine/channel/defer metadata and observations, runtime types, Go symbols, GC/runtime patterns |

Supported languages are first-class in the schemas from the start. The table
above is the 1.0.0 validation scope; broader library, compiler, ABI, platform
and version coverage is MINOR-release data expansion.

### Structured TypeDB expressions

Type payloads use a tagged structured expression rather than free-text type
strings. Base forms are language-neutral; language packs add discriminated
forms. Every expression validates against the record's pack version.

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
- RuntimeDB executes scenarios in a pinned environment and records fixture
  digest, argv/env, exit/output hashes, observed state/lifecycle events,
  sanitizer results, runner version and build refs. Observations are
  reproducible by rerunning the scenario; nondeterminism is recorded as an
  observation property and cannot be promoted to a semantic claim.
- PatternDB patterns include producer, applicability, positive and negative
  fixture refs, and false-positive/false-negative reports. A match is a
  candidate; FunctionDB identity remains authoritative.
- Validation stages are separate jobs: static contract validation (schemas,
  JCS hashes, ordering, FPK equivalence, references, licenses, forbidden
  authored trust fields), deterministic rebuild equality, accuracy/trust gates
  (per-language layout/identity/recovery benchmarks, review policy, runtime
  fixture replay, pattern fixtures, symbol reconciliation), and consumer E2E.
  Report artifacts are uploaded even on failure. Existing FunctionDB and
  TypeDB benchmark coverage is not reduced; cross-version/compiler claims may
  only be made from completed evaluations.

---

## 7. License and redistribution policy

1. **No unverified redistribution.** Every source, fixture, standard-library
   extract and dataset has a ProvenanceDB record and LibraryDB license binding.
   A dataset without confirmed license and source basis is not released.
2. **Expressions and notices.** Licenses use canonical SPDX license expressions
   in catalog metadata. Full texts of every used license appear in the release
   `NOTICE` because Fission's installer accepts only `signatures/*`,
   `SHA256SUMS.*` and `NOTICE` from the runtime archive. The metadata archive
   carries SPDX metadata, per-artifact license mapping and provenance.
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
6. **Preserve legacy releases.** `fid-1`, `functiondb-1` and their artifacts are
   never overwritten or deleted. Compatibility metadata declares what the
   integrated release provides for them.

---

## 8. FPK format and kind registry

JSONL remains the canonical interchange and review format; FPK remains the
Fission runtime lookup format. Every domain's FPK rows decode byte-for-byte to
their canonical JSONL records, and validation checks FPK payload digests, row
order, record counts and exact JSONL equivalence. Existing FPK1 layout,
zlib/row encoding and kinds 20/21/22 stay valid.

The kind registry is the single source of truth at `schemas/fpk-kinds.toml`
(validated against this table and Fission's full kind audit):

| Kind | Domain | Status | Record key | Notes |
|---:|---|---|---|---|
| 20 | FunctionDB | existing | current symbol key; v2 adds lookup indexes | preserve existing table compatibility |
| 21 | TypeDB | existing | `type_id` | preserve existing table compatibility |
| 22 | SemanticDB | existing | semantic record/fact keys | preserve trust filtering fields |
| 23 | SymbolDB | proposed | deterministic symbol/definition key | assign only after Fission kind audit |
| 24 | LibraryDB | proposed | `library_id` | |
| 25 | CompilerDB | proposed | `build_id` / compiler key | |
| 26 | ProvenanceDB | proposed | `evidence_id`/`attestation_id` grouping | runtime archive carries trust material needed by consumers |
| 27 | RuntimeDB | proposed | `runtime_id`/scenario key | observation evidence, not semantic facts |
| 28 | PatternDB | proposed | `pattern_id` | candidate retrieval only |

Kinds 23–28 are provisional until the Fission repository-wide kind namespace
audit is completed and recorded; the audit result is frozen in the registry
before any table ships. Kind numbers are never reused or reassigned. The
registry records kind, domain, schema version, key encoding, sorting rule,
supported compression, whether the table is required in the runtime archive
and the consumer minimum version. FPK header validation rejects unknown kinds
and mismatched registry versions. If multiple key spaces are needed they use
distinct tables with explicit registry entries rather than overloading a kind.

Runtime archive layout keeps the legacy-compatible subtree:

```text
signatures/
  functions/...        # existing layout retained, v2 records inside
  types/...
  semantics/...
  symbols/...          # new domains, assigned after audit
  libraries/...
  compilers/...
  provenance/...
  runtime/...
  patterns/...
SHA256SUMS.functions
SHA256SUMS.types
SHA256SUMS.semantics
SHA256SUMS.<new-domain>...
fission-kb.json
NOTICE
```

The manifest inside the runtime archive is minimal and digest-bound. It declares
the nine domains, pack versions, schema versions, FPK kinds, required vs
optional tables, artifact hashes/counts and compatibility aliases. No domain is
installed later from a separate URL; all nine belong to one generation. Logical
pack files may be split within one archive, but the installer never mixes
versions.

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
   kind registry and reference-closure result. Report `match`, `mismatch`,
   `missing` or `invalid` and domain record counts/trust summary through
   `resources status --json`.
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
   predicate, condition and scope, applying consumer policy. Default filtering
   excludes `blocked`; the API returns fact hashes and trust axes so the
   consumer can display evidence and respect `analysis_use`. Existing
   SemanticDB unverified facts must remain blocked end-to-end.
5. **Language pack resolution.** Given a language hint or identified language,
   resolve only records valid for that pack/version and applicability; queries
   never merge C++ and Itanium-incompatible layouts or Rust layouts from a
   different compiler ruleset silently. Unknown language returns the
   language-neutral subset.
6. **Evidence and trust inspection.** Resolve ProvenanceDB evidence and
   attestations referenced by a returned record or fact, and report stale
   attestations as absent trust, not a crash.
7. **Diagnostics and compatibility.** `resources status --json` exposes KB
   version, manifest hash, generation path, state, per-domain presence/schema/
   record counts, pack versions and trust counts. The installer/CLI remains
   able to read legacy `fid-1` and `functiondb-1` resources through the
   compatibility layer.

Installation semantics:

- Immutable generation directories under the per-user data root (for example
  `knowledge/releases/fkb-X.Y.Z/`) with an atomic activation pointer
  (`current` symlink where supported, or `current.json`/atomic rename on
  Windows).
- Install sequence: download → outer archive SHA-256 → path traversal/symlink
  safety → manifest parse → every artifact digest → schema/pack compatibility →
  reference-integrity quick check → staging → smoke query → atomic activation.
  Failure leaves the previous generation untouched. Reinstall of the same pin is
  a no-op. Rollback reactivates the previous immutable generation.
- `resources.lock` pins one KB generation (tag, archive SHA-256, URL) while
  retaining old entries where needed for old binaries. The installer keeps
  double verification: outer archive hash and internal artifact/pack checksums.
  The existing `signatures/*`, `SHA256SUMS.*`, `NOTICE` installer allowlist is
  preserved; extending it is a separate Fission decision.

Consumer compatibility matrix: manifest schema, query result shapes and FPK
kind support use explicit minimum consumer versions in the manifest. A release
gate tests old Fission + old release, new Fission + old release, and new
Fission + new KB, and verifies environment behaviour with checkout-local
authoring files hidden.

---

## 10. Legacy FID migration

Context: the Ghidra-derived FID corpus was removed from this repository's main
branch; `fid-1` remains published and Fission currently pins it in
`resources.lock`. The FKB target is a native, reproducible knowledge product
that removes the default FID dependency without breaking existing installations.

Migration principles:

1. **Preserve, do not convert blindly.** `fid-1` artifacts stay published and
   unchanged. FID signature matches are not automatically relabeled as
   FunctionDB identities; only independently extracted FunctionDB code records
   with provenance create `function:` entities.
2. **Compatibility layer.** The integrated release provides a legacy-compatible
   runtime subtree (`signatures/functions`, `types`, `semantics`, and
   `SHA256SUMS.<domain>`) and `compatibility.json` declaring provided legacy
   resources. Old Fission versions can continue to install `fid-1` and
   `functiondb-1`; new Fission can install the single KB generation. FID remains
   an optional resource for libraries not yet covered by FunctionDB, read
   through the existing reader behind a compatibility path.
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
| KB ablation | Quality delta with domains/packs selectively disabled | FreshBench controls which domains/packs are enabled or absent in a clean install, not just query flags; report per-domain and per-language deltas |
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
  artifacts are not derivations of KB fixtures and that its holdouts are absent
  from released records and from the FKB source/build registry.
- A release records a `kb_build_manifest` (domain/pack versions, record counts,
  source/fixture/toolchain digests, release hash) so a FreshBench run is tied to
  an exact KB generation. Evaluating a KB generation on binaries that
  contributed to it is explicitly marked contaminated and never counted as
  generalization.
- Cross-version holdouts are selected before KB development for the evaluated
  compiler/ABI versions; released datasets must not add those held-out
  builds. Contamination checks are part of FreshBench scoring, not merely
  advisory documentation.
- Ablation uses clean installs or FreshBench-controlled absence of selected
  domains/packs and verified status; it must not accidentally fall back to legacy
  FID or another installed resource. The harness records which resources were
  present.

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

```text
tag fkb-X.Y.Z (only after gates)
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
                        deterministic rebuild gate (byte-identical committed outputs)
                                      │
                        runtime archive + metadata archive + single manifest
                                      │
                        SHA256SUMS · SPDX · compatibility · coverage ledger · provenance attestation
                                      │
                        pinned Fission consumer E2E (matrix, clean environment, rollback)
                                      │
                        publish tag/release: fkb-X.Y.Z
```

Release artifacts:

```text
fission-kb-X.Y.Z-runtime.tar.zst
fission-kb-X.Y.Z-metadata.tar.zst
SHA256SUMS
fission-kb.json          # machine manifest, JCS-hashed
fission-kb.toml          # human mirror
fission-kb.spdx.json
fission-kb.intoto.jsonl  # build provenance attestation where supported
compatibility.json
```

The manifest records schema and version, tag, source commit (full SHA), pinned
consumer baseline commit (full SHA), all nine domain dataset descriptors,
pack versions, FPK kind registry version, artifacts with path/media type/size/
SHA-256/record count, source/fixture/toolchain digests, licenses, provenance
references, compatibility aliases, knowledge-breaking changes and the coverage/
validation ledger summary. Manifest hash uses JCS. Build provenance (for
example SLSA-style attestation tying builder, inputs and outputs) is attached at
the strongest level the hosted build supports; it never substitutes for the
deterministic rebuild gate.

Every domain is built and deterministically regenerated in CI from pinned
inputs; the final gate checks the whole release closure, not only per-domain
success. Semantic annotations and independent reviews are human-authored inputs;
their generated downstream artifacts are deterministic. Accuracy reports from
the trust gate are preserved as release evidence even on failure and block
publication when required criteria are unmet.

---

## 13. FKB 1.0.0 completion criteria

FKB 1.0.0 is the first public release and must contain all nine domains with
implemented, non-placeholder data for all four languages, one manifest/version
and end-to-end verification. It is an architecture-completeness release, not a
large-coverage release. Later MINOR releases expand libraries, compilers, ABIs,
platforms, versions and verified facts without changing the public release unit.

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
| PatternDB | Validated C idiom/function-start pattern with positive/negative fixtures | Vtable/RTTI recognition patterns with evidence | Rust niche/trait-object/drop patterns | Go runtime/pclntab/interface patterns |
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

1. One tag and manifest `fkb-1.0.0` declare all nine domains; each domain has
   non-empty, actually built and validated record sets in the capability matrix
   for all four language packs; every cell passes validation and its required
   trust gates.
2. All entity, symbol, type, build, library, evidence, attestation and
   cross-domain references resolve with zero dangling references. Every
   analysis-relevant fact has ProvenanceDB evidence and materialized trust;
   authored trust fields are rejected.
3. Existing FunctionDB/TypeDB/SemanticDB zlib contracts and kinds 20/21/22 are
   preserved without effectiveness/layout regression. SemanticDB facts required
   for the reviewed 1.0.0 cells have independent human approval bound to their
   hashes; all other facts ship according to policy and remain marked blocked
   when unreviewed. No stale review counts as approval.
4. The 1.0.0 capability matrix is satisfied for C, C++, Rust and Go with
   distinct compiler/ABI evidence where required (C++, Rust, Go minimal
   fixtures; GCC/Clang distinction where claimed). Claims beyond the measured
   fixtures are not made.
5. Every generated artifact and the final manifest can be regenerated
   byte-identically from a clean checkout with pinned sources, fixtures,
   toolchains and containers. The deterministic rebuild gate applies to all
   nine domains.
6. Runtime archive passes outer SHA-256, internal artifact digests, schema/pack
   compatibility, reference-integrity and smoke-query checks before activation.
   Installation uses immutable generations with atomic activation, no-op
   reinstall, failure-preserves-current and rollback to a previous generation.
7. Pinned Fission consumer E2E passes against the release with authoring-tree
   hidden dependencies, including domain lookup, trust filtering, language/ABI
   scoping, `resources status --json`, legacy compatibility and rollback.
8. Release artifacts include source commit, pinned consumer commit, upstream/
   fixture/toolchain digests, license texts and SPDX metadata, coverage ledger,
   compatibility metadata and build provenance attestation.
9. `fid-1` and `functiondb-1` artifacts remain unchanged and compatibility
   declarations/tests cover old release with new and old Fission combinations;
   no FID requirement is introduced into the new KB path.
10. FreshBench-facing release facts and contamination policy hold: no
    FreshBench evaluation corpus content was used to build KB records; the
    release manifest identifies exact KB inputs for ablation.

---

## 14. Phased implementation plan and test strategy

Implementation is phased internally; no phase emits a public release. Each
phase ends with a vertical, validated slice across affected domains and packs,
and all phases feed the one FKB 1.0.0 release. The plan starts with shared
backbone and current C data migration before adding language depth.

### Phase 0 — Backbone, common contract and migration tooling

- Establish schemas/common (envelope v2, identity/reference types, trust axes,
  JCS canonicalization), schema registry with per-domain and per-pack
  references, FPK kind registry skeleton, ProvenanceDB/LibraryDB/CompilerDB
  contracts, catalog manifest schema, coverage ledger schema.
- Add deterministic v1→v2 migration tools preserving existing `function:`,
  `type:`, `semantic:` IDs, payloads, FPK kinds 20/21/22 and SemanticDB
  review/fact policy; ensure existing zlib datasets validate under v2 with
  dual-hash migration records where review bindings exist.
- Audit Fission's complete FPK kind namespace and pin kinds 23–28 in the
  registry before new tables ship; document the source-contract audit.
- Tests: schema validation, JCS/canonical hash golden vectors, migration
  idempotence and round-trip, forbidden authored trust fields, reference-cycle
  checks, FPK decode equivalence, legacy schema compatibility.

### Phase 1 — Cross-cutting domains on the existing C fixture

- Implement LibraryDB, CompilerDB and ProvenanceDB as real first datasets for
  zlib 1.3.1 / GCC 13.3.0 (build graph, flags, container/toolchain digests,
  target/ABI/data model, source/license/fixture/evidence records and
  attestations). Materialize record and fact trust from ProvenanceDB.
- Migrate FunctionDB/TypeDB/SemanticDB to envelope v2 and register them on the
  shared catalog. Begin SymbolDB for C symbols, header/ELF reconciliation and
  macro/platform unresolved relations; begin PatternDB and RuntimeDB with
  small positive/negative zlib fixtures and pinned legal executions.
- Tests: deterministic rebuild byte equality, cross-domain closure (catalog ↔
  dataset ↔ evidence ↔ manifest), license/SPDX notices, trust materialization
  and stale-attestation tests, existing FunctionDB effectiveness and TypeDB
  layout accuracy unchanged.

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
- Implement/verify pinned Fission consumer contract (discovery, all domain
  queries, trust filter, language scoping, `resources status --json`, immutable
  generation install, atomic activation, reinstall idempotence, rollback) and
  FID compatibility/migration matrix. Keep old FID reader path optional.
- Tests: release archive reconstruction and byte determinism, outer/inner digest
  tamper rejection, path traversal/symlink safety, schema incompatibility
  rejection, old/new release-Fission compatibility combinations, clean
  environment with authoring checkout hidden, failure/rollback/idempotence,
  no-FID default environment, FreshBench identifier/path leakage rejection.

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
- **Reproducibility tests** require byte-identical rebuilds of all committed
  generated outputs from clean state with pinned inputs; builds must not depend
  on host paths, time or network beyond pinned fetches.
- **Independent accuracy gates** separate from FreshBench and from the release
  tests: FunctionDB identification, TypeDB layout assertions per language,
  Symbol reconciliation, Pattern positive/negative thresholds, RuntimeDB replay,
  Semantic review policy. Failed reports remain artifacts.
- **Compatibility and installer tests** cover all release/source/consumer
  combinations, FID coexistence and removal from default flow, atomic generation
  activation, rollback and offline/missing-artifact failure.
- **Evaluation discipline** keeps FreshBench corpora and expected outputs out
  of this repository and out of datasets; ablation experiments use FreshBench
  with pinned KB release facts and explicit contamination status.
