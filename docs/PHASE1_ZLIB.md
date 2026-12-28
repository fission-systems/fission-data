# Phase 1 zlib vertical slices (O0 / O2 / Os)

Status: implemented real zlib 1.3.1 cross-build slices under
`datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{O0,O2,Os}/`.

Each variant directory contains all nine FKB v2 domains (`functions`, `types`,
`semantics`, `symbols`, `libraries`, `compilers`, `provenance`, `runtime`,
`patterns`) plus a dataset-scoped `compatibility` table (kind 29). Data is built
from existing real zlib 1.3.1 FunctionDB/TypeDB/SemanticDB records for that
variant, pinned catalog/provenance metadata, and real captured fixture artifacts.

| Domain | Kind | Source |
|---|---:|---|
| FunctionDB | 20 | Existing variant FunctionDB records migrated to `fndef` / `fninst` / `fnimpl` envelope v2 records |
| TypeDB | 21 | Existing variant TypeDB DWARF records split into build-independent structural records and build/target-scoped layout records |
| SemanticDB | 22 | Existing 94 API records and 1,406 facts migrated with fact-level claim hashes and unverified/blocked trust; no review is fabricated |
| SymbolDB | 23 | Existing ELF symbols reconciled into C symbol records with definition/instance relations |
| LibraryDB | 24 | zlib 1.3.1 package, license, object components and 94 public API symbols |
| CompilerDB | 25 | GCC 13.3.0 descriptor plus two distinct variant build specs: library build and runtime-fixture build |
| ProvenanceDB | 26 | Content-addressed source archive, toolchain, license, semantic citations, runtime observation, pattern fixture and check result evidence, and attestations |
| RuntimeDB | 27 | One captured execution observation per variant from `fixtures/phase1/zlib_fixture.c` linked against pinned zlib built at the variant optimization, bound to that variant's runtime-fixture CompilerDB build |
| PatternDB | 28 | A function-start byte pattern taken from a real gcc:13.3.0-compiled standalone fixture object (no target), plus one metadata-tier toolchain rule: the ELF `.comment` string `GCC: (GNU) 13.3.0`, targeting the CompilerDB `compiler` descriptor. Both are tested by [executed checks](#executed-checks) |
| Compatibility | 29 | Dataset-scoped legacy alias table (`compatibility.{jsonl,fpk}`): `function:` -> `fnimpl:` and `type:` -> `typelayout:` with record-level `legacy_ids`, validated for exact bidirectional equality, dataset alignment, namespace prefix and target domain/kind |

Record counts by variant: O0 = 152 functions / 202 structural+layout type pairs
/ 152 symbols; O2 = 130 / 178 / 130; Os = 137 / 185 / 137. SemanticDB has 94
records and 1,406 facts in every variant; CompilerDB has 3 records (descriptor,
library build, runtime-fixture build); RuntimeDB has 2 records (plan +
`measured` observation); LibraryDB has 1 record and PatternDB 2.

## Integrity and cross-build identity

Every variant has canonical JSONL and matching FPK2 tables; `dataset.json`
records kind, record counts and JSONL/FPK SHA-256 digests plus compatibility
table metadata. Validation covers:

- envelope v2 profile/hash validation and typed reference closure (domain +
  record kind checks and exact `payload.references` equality);
- reference-edge policies: generation/build and evidence derivation DAGs,
  by-value type containment cycles, bounded generic expansion, bidirectional
  symbol association, and external references pinned by digest with a reason;
- FPK2 structural validation, semantic cardinality/key validation and reader
  round-trip;
- independent record/fact trust recomputation from verified attestations;
- fact claim hashes bound to parent `subject_ref` and applicability;
- exact bidirectional legacy alias validation;
- deterministic byte-identical rebuild of every variant.

`rust/fission-data/tests/kb/zlib.rs` also verifies the cross-build identity invariants:

| Identity | Optimization change |
|---|---|
| `fndef` / `fninst` | stable for shared functions |
| `symbol` | stable for the same logical symbol and scope |
| `typedef` / type structural record | stable for shared types |
| `build` | changes per variant |
| `fnimpl` | changes per variant implementation |
| `typelayout` | changes because the ID contract is build-scoped |
| `layout_sha256` | unchanged when the actual ABI layout is identical |

Function declarations use signatures collected across all three variants (with
consistency checks) so a prototype omitted by one optimization build cannot
drift `fndef`/`fninst` identities. Parameter names are excluded from the
declaration identity preimage; they are display metadata only.

## Generation assembler and composite alias resolution

`cargo xtask build-generation` assembles the O0/O2/Os shards into one logical
generation without merging FPK2 files.

### Validated shard input boundary

`load_shard` returns a `ValidatedShard`; `assemble_generation` accepts only that
type. Shard validation reuses all existing validators before assembly:

- JSONL/FPK2/manifest SHA-256 and record counts, canonical JSON parsing;
- envelope v2 validation and independent record/fact trust recomputation from
  verified evidence/attestations;
- typed reference closure and exact bidirectional legacy alias validation;
- FPK2 structural/deep validation, kind registry/cardinality/key semantics and
  byte-for-byte decoded-row equality with JSONL (including kind 29);

Manifest `rulesets` are recorded per shard and used for trust verification.
Shared prototype normalization and declaration identity exclude parameter names;
the Phase 1 `identity_ruleset_version` is bumped to `1.1.0` accordingly, and
prototype consistency compares parameter types (names are deterministic display
metadata).

### Logical generation and projections

- `datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/generation.json` records
  shard manifest hashes, explicit `sibling_directory` shard locators, rulesets,
  counts (including shared entities across/single shards), conflicts (empty),
  entity/alias index digests and output file digests.
- `generation-entities.jsonl` contains reconciled logical entities. Shared
  entities (library, compiler descriptor, function definitions/instances,
  symbols, structural types, semantic records, pattern rules) are **read-only
  projections of existing validated shard claims**, never new claims:
  - top-level shard `claim_sha256`/`record_sha256` and `dataset_id` are removed;
  - `projection` declares `is_new_claim: false`, every member claim
    `(dataset_id, record_id, claim_sha256, record_sha256)`, and per-member
    record/fact attestation refs, so attestations bind only to the shard
    claim/fact they target;
  - `content_sha256` compares shard-independent semantic content and excludes
    applicability/provenance, while `applicability_scopes` preserves per-shard
    applicability (so future target/platform scopes do not falsely conflict);
  - evidence refs are unioned; trust is merged per scope with overlap/schema
    validation and outcome-conflict detection; top-level `attestation_refs`
    equals the sorted union of merged trust scope refs; semantic fact trust is
    merged per fact and fact claim hashes must agree.
- Build-scoped entities must be unique per shard, retain their original claim
  and record hashes, and have `projection: null`.
- `generation-aliases.jsonl` indexes legacy aliases by the composite key
  `(dataset_id, legacy_id)`. `resolve_legacy_alias(generation, legacy_id,
  dataset_id=...)` requires an explicit dataset scope; shared legacy IDs map to
  distinct build-scoped targets per variant and are never resolved globally by
  legacy ID alone.

## Commands

```sh
cargo xtask build-zlib --opt O2
cargo xtask build-zlib --opt O0
cargo xtask build-zlib --opt Os
cargo xtask build-generation
cargo test --locked -p fission-data --test kb
```

The captures under `fixtures/phase1/` are made in the pinned container:

```sh
cargo xtask capture-fixtures --inputs upstream/inputs          # write them
cargo xtask capture-fixtures --inputs upstream/inputs --check  # compare only
```

`--out-root <dir>` writes the captures and the check results, or compares them,
below another directory; the lookups of the self-identification check still
build from the repository. `capture-phase1` is another name of the command.

The command verifies the pinned source archive, builds `libz.a` as the
FunctionDB build of each optimization level does, links the zlib fixture with it
and runs the program twice. It compiles the pattern fixture and links it into a
program, and it builds the library and the zlib fixture with gcc 14.4.0 as well.
A runtime capture holds what was measured: the exit status, standard output and
standard error of the run, the digest of the executable, and the kernel name,
machine, C library and compiler that the container reports. Last, the command
looks up the code of every function in a build of the knowledge base and writes
`fixtures/phase1/checks/function_self_identification.json`. Builders derive
normalized records from these files and refuse a capture of another toolchain,
library build or source file.

## Executed checks

A `test` attestation of a function implementation, a pattern rule or a runtime
record says that a check ran on that claim and passed. The result is
`test-result` evidence, which names the check, the claim and the files it comes
from, and the attestation cites it. A check that fails or does not run leaves no
attestation, so the record is `unverified` and `blocked`; a failed result stays
in ProvenanceDB. Verification of a record refuses a test attestation of these
kinds without such a result, and a result that names no file with its digest
does not count as one.

The files a result names are those of its own dataset: the extracted rows, the
captures and the license text. The shared catalogs (`catalog/matrix.toml`,
`catalog/licenses.toml`, `toolchains/toolchains.toml`) are compared but not
named, because a digest of a whole catalog would change the dataset whenever
the entry of another library or toolchain changed. What a check compares is in
the record, which the claim hash binds, and a rebuild runs the check again.

| Records | Check | Passes if |
|---|---|---|
| function implementations | `function-self-identification` | looking up the function's bytes in a generation of all three builds, through the reader that consumers use, gives that implementation, and no lookup gives it, or gives its bytes, another name |
| function-start rule | `pattern-match` | in the linked program the target function and no other starts with the rule, and in the gcc 14.4.0 program no function does |
| toolchain rule | `pattern-match` | the `.comment` of every fixture linked by the pinned toolchain matches, and that of the gcc 14.4.0 fixture does not |
| runtime plan and observation | `runtime-contract-replay` | a second run of the same executable in a new container satisfies the contract, with the same exit status, standard output and error, executable digest and environment |

The self-identification results are committed, because computing them needs the
compiled code. `capture-fixtures --check` computes them again. The builder
refuses results that do not cover the FunctionDB dataset of every build, and
does not use a result of a claim that has changed since. In the committed
results 360 of 419 function implementations pass. Of the 59 that fail, 44 have too little code to
identify, and 15 have code that a lookup cannot tell from that of a function
with another name, such as `gztell` and `gztell64`.

The builder takes the catalog entries of exactly its library, version,
platform, compiler and optimization level; other entries in the catalog do not
change its output. `cargo xtask validate` checks that every repository file
named by a provenance, compiler, pattern or runtime row of `datasets/fkb/`
exists and has the recorded digest.

## Remaining limitations

- Function definitions and instances, symbol, type, library, compiler and build
  records still carry a test attestation of `fkb-zlib-builder` that no executed
  check backs. Like the records that pass their check, they materialize as
  `source_verified` + `tested` + `strong_hint`. Origin and derivation are
  verified independently from referenced provenance evidence/domain content,
  not read from stored trust. SemanticDB records/facts remain `unverified` +
  `blocked` until independent human review; no semantic review is fabricated.
- The deterministic rebuild test re-packages committed v1 datasets and preserved
  raw fixtures; it does not re-run a full GCC build/extraction from the source
  archive. `capture-fixtures --check` does build the library again, in the
  pinned container, compares the captures and runs the self-identification
  check again.
- Full language-pack type ASTs and v2 layout-hash recomputation are still
  planned; TypeDB structural identity currently uses the existing real v1
  structural hash plus qualified name.
- The reference Rust reader (`rust/fission-kb`) and cross-language Rust
  golden-vector tests (`rust/fission-kb/tests/golden_vectors.rs`) are
  implemented, and Fission consumes the resolver through its
  `fission-knowledge` crate (Fission PRs #2632, #2648, #2662). Query
  performance budgets from the design are not yet gated in this repository.
