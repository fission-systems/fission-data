# Phase 1 zlib vertical slice

Status: implemented initial O2 slice under
`datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/`.

The slice builds all nine FKB v2 domains from existing real zlib 1.3.1 O2
FunctionDB/TypeDB/SemanticDB records plus pinned catalog/provenance metadata
and real captured fixture artifacts:

| Domain | Kind | Source |
|---|---:|---|
| FunctionDB | 20 | Existing O2 FunctionDB records migrated to 130 `fndef` / 130 `fninst` / 130 `fnimpl` envelope v2 records |
| TypeDB | 21 | Existing O2 TypeDB DWARF records split into 178 platform/build-independent structural records and 178 build/target-scoped layout records |
| SemanticDB | 22 | Existing 94 API records and 146 facts migrated as unverified/blocked (no review is fabricated) |
| SymbolDB | 23 | Existing ELF symbols reconciled into 130 C symbol records with definition/instance relations |
| LibraryDB | 24 | zlib 1.3.1 package, license, object components and 94 public API symbols |
| CompilerDB | 25 | GCC 13.3.0 descriptor plus two distinct build specs: library O2 build (`-g -O2 -fno-ident`) and runtime fixture build (`-O2 -fno-ident` for zlib/fixture) |
| ProvenanceDB | 26 | Content-addressed source archive, toolchain, license, semantic citations, runtime observation and pattern fixture evidence |
| RuntimeDB | 27 | One plan and one `measured` observation from `fixtures/phase1/zlib_fixture.c` linked against pinned zlib in the gcc:13.3.0 container, bound to the runtime-fixture CompilerDB build record (`crc32`, `compress2`, `uncompress`) |
| PatternDB | 28 | Positive/negative function-start byte pattern validation from a real gcc:13.3.0-compiled standalone fixture object; no arbitrary zlib entity target is claimed |
| Compatibility | 29 | Dataset-scoped legacy alias table (`compatibility.{jsonl,fpk}`): `function:` -> `fnimpl:` and `type:` -> `typelayout:` with record-level `legacy_ids`; validated for exact bidirectional equality, dataset alignment, namespace prefix and target-domain/kind |

Each domain has canonical JSONL and a matching FPK2 table. `dataset.json`
records kind, record counts and JSONL/FPK SHA-256 digests. All envelope records
pass `kb_envelope.validate_record`; all tables pass FPK2 structural and
semantic cardinality/key validation; typed references (domain + record kind)
match `payload.references` exactly and close over entity, evidence and
attestation IDs; deterministic rebuild is checked in
`tests/test_phase1_zlib.py`.

SemanticDB facts are migrated with independent v2 fact-level `claim_sha256`
and `trust` objects (146 distinct fact claims; all remain unverified/blocked).
Each fact claim binds its parent semantic `subject_ref` and the parent record
applicability into the hash preimage, and `validate_record_against_provenance`
independently recomputes record/fact trust from verified attestations and
conflicts to detect tampered or omitted trust outcomes.
Runtime observations use `derivation = measured`. Pattern rules declare no
canonical KB entity target when their positive/negative fixtures are standalone
compilation fixtures.

Build/reproduce:

```sh
python3 tools/build_zlib_v2.py
python3 -m unittest discover -s tests -p 'test_phase1_zlib.py' -v
```

The captured real fixture artifacts under `fixtures/phase1/` can be recreated
in the pinned container with `scripts/phase1-capture-fixtures.sh`. Raw
observation and pattern fixture files are preserved as immutable evidence; the
builder derives normalized records deterministically from them.

Initial limitations (tracked for later Phase 1/1.x work):

- Only the O2 variant is included in this first vertical slice; the builder is
  structured to extend to O0/Os and additional libraries.
- Trust for generated and migrated records is materialized as
  `source_verified` + generated/measured derivation + `unverified` + `blocked`
  until registered authority attestations/reviews exist; no semantic review is
  fabricated.
- The deterministic rebuild test re-packages committed v1 datasets and
  preserved raw fixtures; it does not re-run a full GCC build/extraction from
  the source archive. `scripts/phase1-capture-fixtures.sh` verifies the pinned
  source archive digest and re-captures the real fixtures in the pinned
  container.
- The TypeDB structural declaration identity uses the existing real
  structural hash plus qualified name because a full language-pack type AST
  importer is not yet implemented.
- Fission Rust consumer and 1M-row performance benchmarks remain separate
  follow-ups.
