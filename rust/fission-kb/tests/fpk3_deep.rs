//! FPK3 `Deep` validator: a hand-built golden image, targeted corruptions,
//! a no-panic sweep and the equivalence check on a synthetic generation.
//!
//! The golden image is written out byte by byte from `docs/FPK3_SPEC.md`:
//! every row, ID and list offset below is assigned by hand, not computed by
//! sorting, so the test pins the layout independently of any writer.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use fission_kb::canonical::{canonical_json, jcs_sha256, sha256_hex};
use fission_kb::fpk3::deep::{
    check_equivalence, check_projection, validate_deep, Fpk3Error, Limits,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NONE: u32 = 0xFFFF_FFFF;
const PAGE: usize = 4096;

/// Pinned root digest of the golden image (SHA-256 of its 128-byte header).
const GOLDEN_ROOT: &str = "41affbc44f63eda5bee6c1e1dae4be65f4f0f1dba2f2e02b0ec76be57e22097b";

// ---------------------------------------------------------------------------
// Hand-assigned IDs.
// ---------------------------------------------------------------------------

/// `STRINGS`, in bytewise order; `StrId` is the position.
const STRINGS: &[&str] = &[
    "LP64",                                                // 0
    "P",                                                   // 1
    "P_t",                                                 // 2
    "a.c",                                                 // 3
    "a.o",                                                 // 4
    "abi:sysv-amd64",                                      // 5
    "att:sha256:",                                         // 6
    "build:z:sha256:",                                     // 7
    "c",                                                   // 8
    "deterministic_generated",                             // 9
    "ds/O0",                                               // 10
    "elf",                                                 // 11
    "entity.kind",                                         // 12
    "ev:sha256:",                                          // 13
    "fn:sha256:",                                          // 14
    "fn:sha256:+foo",                                      // 15
    "foo",                                                 // 16
    "function.code_sha256",                                // 17
    "function.normalized_code_sha256",                     // 18
    "function:z:foo",                                      // 19
    "global",                                              // 20
    "lib:z",                                               // 21
    "linux",                                               // 22
    "little",                                              // 23
    "s/1",                                                 // 24
    "semantic.symbol",                                     // 25
    "source_verified",                                     // 26
    "strong_hint",                                         // 27
    "struct",                                              // 28
    "symbol.name",                                         // 29
    "t:z:P",                                               // 30
    "tested",                                              // 31
    "tl:z:P",                                              // 32
    "type.layout_by_type",                                 // 33
    "type.name",                                           // 34
    "x86_64",                                              // 35
    r#"{"fields":[],"layout":{"alignment":8,"size":16}}"#, // 36
    r#"{"kind":"sibling_directory","path":"O0"}"#,         // 37
];

mod sid {
    pub const LP64: u32 = 0;
    pub const NAME_P: u32 = 1;
    pub const NAME_PT: u32 = 2;
    pub const A_C: u32 = 3;
    pub const A_O: u32 = 4;
    pub const ABI: u32 = 5;
    pub const ATT_PREFIX: u32 = 6;
    pub const BUILD_PREFIX: u32 = 7;
    pub const C: u32 = 8;
    pub const DETERMINISTIC: u32 = 9;
    pub const DATASET: u32 = 10;
    pub const ELF: u32 = 11;
    pub const IDX_ENTITY_KIND: u32 = 12;
    pub const EV_PREFIX: u32 = 13;
    pub const FN_PREFIX: u32 = 14;
    pub const FN_FOO: u32 = 15;
    pub const FOO: u32 = 16;
    pub const IDX_CODE: u32 = 17;
    pub const IDX_NORMALIZED: u32 = 18;
    pub const LEGACY: u32 = 19;
    pub const GLOBAL: u32 = 20;
    pub const LIB: u32 = 21;
    pub const LINUX: u32 = 22;
    pub const LITTLE: u32 = 23;
    pub const SCHEMA: u32 = 24;
    pub const IDX_SEMANTIC: u32 = 25;
    pub const SOURCE_VERIFIED: u32 = 26;
    pub const STRONG_HINT: u32 = 27;
    pub const STRUCT: u32 = 28;
    pub const IDX_SYMBOL: u32 = 29;
    pub const TYPE_PREFIX: u32 = 30;
    pub const TESTED: u32 = 31;
    pub const LAYOUT_PREFIX: u32 = 32;
    pub const IDX_LAYOUT: u32 = 33;
    pub const IDX_TYPE_NAME: u32 = 34;
    pub const X86_64: u32 = 35;
    pub const DETAIL: u32 = 36;
    pub const LOCATOR: u32 = 37;
}

/// `DIGESTS`: each digest is one byte repeated 32 times. Rows follow the
/// first entity that refers to the digest, then the digest value; the dataset
/// manifest, which no entity refers to, comes last.
const DIGEST_BYTES: &[u8] = &[
    0x11, 0x21, 0x31, 0x41, 0x51, 0xb0, // E0
    0x12, 0x22, 0x32, 0x71, 0x72, 0xc0, // E1
    0x13, 0x23, 0x33, 0x61, // E2
    0x91, 0x92, // E4
    0x81, // no entity
];

mod did {
    pub const B_CONTENT: u32 = 0; // 0x11
    pub const B_CLAIM: u32 = 1; // 0x21
    pub const B_RECORD: u32 = 2; // 0x31
    pub const ATT_TAIL: u32 = 3; // 0x41
    pub const SCOPE_ID: u32 = 4; // 0x51
    pub const BUILD_TAIL: u32 = 5; // 0xb0
    pub const I_CONTENT: u32 = 6; // 0x12
    pub const I_CLAIM: u32 = 7; // 0x22
    pub const I_RECORD: u32 = 8; // 0x32
    pub const CODE: u32 = 9; // 0x71
    pub const NORMALIZED: u32 = 10; // 0x72
    pub const IMPL_TAIL: u32 = 11; // 0xc0
    pub const S_CONTENT: u32 = 12; // 0x13
    pub const S_CLAIM: u32 = 13; // 0x23
    pub const S_RECORD: u32 = 14; // 0x33
    pub const EV_TAIL: u32 = 15; // 0x61
    pub const LAYOUT: u32 = 16; // 0x91
    pub const STRUCTURAL: u32 = 17; // 0x92
    pub const MANIFEST: u32 = 18; // 0x81
}

/// `DIGEST_INDEX`: the digests of `REFS` and of the digest-keyed
/// `KEY_INDEX` segments, sorted by value.
const DIGEST_INDEX: &[(u32, u32)] = &[
    (0x4141_4141, did::ATT_TAIL),
    (0x6161_6161, did::EV_TAIL),
    (0x7171_7171, did::CODE),
    (0x7272_7272, did::NORMALIZED),
    (0xb0b0_b0b0, did::BUILD_TAIL),
    (0xc0c0_c0c0, did::IMPL_TAIL),
];

/// `REFS` rows, sorted by `(prefix, digest)`.
mod rid {
    pub const ATT: u32 = 0;
    pub const BUILD: u32 = 1;
    pub const EV: u32 = 2;
    pub const IMPL: u32 = 3;
    pub const SYMBOL: u32 = 4;
    pub const LIB: u32 = 5;
    pub const TYPE: u32 = 6;
    pub const LAYOUT: u32 = 7;
}

/// `ENTITIES`: the build, then the implementation, which is placed with the
/// symbol that its payload names; then a type and its layout. Entity-ID text
/// order is B, S, I, T, L, so the lines of the JSONL are in another order.
mod eid {
    pub const BUILD: u32 = 0;
    pub const IMPL: u32 = 1;
    pub const SYMBOL: u32 = 2;
    pub const TYPE: u32 = 3;
    pub const LAYOUT: u32 = 4;
}

/// `LISTS` word offsets (section 5.4 layout, see `lists_words`).
mod lid {
    pub const STR_NAMES: u32 = 1;
    pub const STR_C: u32 = 4;
    pub const STR_LEGACY: u32 = 6;
    pub const REF_ATT: u32 = 8;
    pub const REF_EV: u32 = 10;
    pub const TARGET: u32 = 12;
    pub const ENTITY_BUILD: u32 = 14;
    pub const DATASET: u32 = 16;
    pub const APPLICABILITY_PLAIN: u32 = 18;
    pub const SCOPE: u32 = 20;
    pub const CLAIM_B: u32 = 22;
    pub const CLAIM_I: u32 = 24;
    pub const CLAIM_S: u32 = 26;
}

/// `APPLICABILITY` rows sorted as u32 tuples: `(4, 12, 14, NONE)` before
/// `(4, 12, NONE, NONE)`.
const APPLICABILITY_IMPL: u32 = 0;
const APPLICABILITY_PLAIN: u32 = 1;

fn digest_of(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn hex_of(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn u32s(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

// ---------------------------------------------------------------------------
// The canonical generation the image is compiled from.
// ---------------------------------------------------------------------------

fn build_id() -> String {
    format!("build:z:sha256:{}", hex_of(0xb0))
}

fn impl_id() -> String {
    format!("fn:sha256:{}", hex_of(0xc0))
}

const SYMBOL_ID: &str = "fn:sha256:+foo";

const TYPE_ID: &str = "t:z:P";
const LAYOUT_ID: &str = "tl:z:P";

fn att_id() -> String {
    format!("att:sha256:{}", hex_of(0x41))
}

fn ev_id() -> String {
    format!("ev:sha256:{}", hex_of(0x61))
}

fn target() -> Value {
    json!({"abi_ref": "abi:sysv-amd64", "architecture": "x86_64", "binary_format": "elf",
           "data_model": "LP64", "endianness": "little", "os": "linux", "pointer_width": 64})
}

fn trust() -> Value {
    json!({
        "derivation": "deterministic_generated",
        "origin": "source_verified",
        "scopes": [{
            "attestation_refs": [att_id()],
            "consumer_policy": "strong_hint",
            "languages": ["c"],
            "scope_id": hex_of(0x51),
            "targets": [target()],
            "verification": "tested"
        }]
    })
}

fn impl_payload() -> Value {
    json!({
        "address": 4096,
        "binding": "global",
        "code_sha256": hex_of(0x71),
        "instance_ref": "fninst:z:missing",
        "normalized_code_sample": "a1b2c3d4e5f60718",
        "normalized_code_sha256": hex_of(0x72),
        "object": "a.o",
        "relocations": [
            {"offset": 4, "type": 2, "width": 4},
            {"offset": 6, "type": 2, "width": 4},
            {"offset": 20, "type": 4, "width": 2}
        ],
        "size": 32,
        "source": {"file": "a.c", "line": 7},
        "symbol_ref": SYMBOL_ID
    })
}

/// Records in `EntityIx` order: build, implementation, symbol, type, layout.
fn records() -> Vec<Value> {
    let build = json!({
        "applicability": {"languages": ["c"], "targets": [target()]},
        "attestation_refs": [],
        "claim_sha256": hex_of(0x21),
        "content_sha256": hex_of(0x11),
        "dataset_id": "ds/O0",
        "dataset_ids": ["ds/O0"],
        "domain": "compiler",
        "entity_id": build_id(),
        "evidence_refs": [],
        "language": "c",
        "members": [{"claim_sha256": hex_of(0x21), "dataset_id": "ds/O0",
                     "record_id": build_id(), "record_sha256": hex_of(0x31)}],
        "payload": {"build_role": "library"},
        "projection": null,
        "record_id": build_id(),
        "record_kind": "build",
        "record_sha256": hex_of(0x31),
        "schema": "s/1",
        "sharing": "build_scoped",
        "trust": trust()
    });
    let implementation = json!({
        "applicability": {"build_refs": [build_id()], "languages": ["c"], "targets": [target()]},
        "attestation_refs": [att_id()],
        "claim_sha256": hex_of(0x22),
        "content_sha256": hex_of(0x12),
        "dataset_id": "ds/O0",
        "dataset_ids": ["ds/O0"],
        "domain": "function",
        "entity_id": impl_id(),
        "evidence_refs": [],
        "language": "c",
        "legacy_ids": ["function:z:foo"],
        "members": [{"attestation_refs": [att_id()], "claim_sha256": hex_of(0x22),
                     "dataset_id": "ds/O0", "fact_attestation_refs": {},
                     "record_id": impl_id(), "record_sha256": hex_of(0x32)}],
        "payload": impl_payload(),
        "record_id": impl_id(),
        "record_kind": "implementation",
        "record_sha256": hex_of(0x32),
        "schema": "s/1",
        "sharing": "build_scoped",
        "trust": trust()
    });
    let claim = json!({"attestation_refs": [att_id()], "claim_sha256": hex_of(0x23),
                       "dataset_id": "ds/O0", "fact_attestation_refs": {},
                       "record_id": SYMBOL_ID, "record_sha256": hex_of(0x33)});
    let symbol = json!({
        "applicability": {"languages": ["c"], "targets": [target()]},
        "applicability_scopes": [{"languages": ["c"], "targets": [target()]}],
        "attestation_refs": [att_id()],
        "content_sha256": hex_of(0x13),
        "dataset_ids": ["ds/O0"],
        "domain": "symbol",
        "entity_id": SYMBOL_ID,
        "evidence_refs": [ev_id()],
        "language": "c",
        "library_ref": "lib:z",
        "members": [claim.clone()],
        "payload": {"canonical_name": "foo", "definition_ref": impl_id(), "kind": "global",
                    "mangled": "foo"},
        "projection": {"claims": [claim]},
        "record_id": SYMBOL_ID,
        "record_kind": "symbol",
        "schema": "s/1",
        "sharing": "shared",
        "trust": trust()
    });
    let of_type = |entity_id: &str, record_kind: &str, payload: Value| {
        json!({
            "applicability": {"languages": ["c"], "targets": [target()]},
            "dataset_ids": ["ds/O0"],
            "domain": "type",
            "entity_id": entity_id,
            "language": "c",
            "payload": payload,
            "record_id": entity_id,
            "record_kind": record_kind,
            "schema": "s/1",
            "sharing": "build_scoped",
            "trust": trust()
        })
    };
    let structural = of_type(
        TYPE_ID,
        "structural",
        json!({"kind": "struct", "names": ["P", 1, "P_t"], "qualified_name": "P"}),
    );
    // `names` and `source` are not part of the detail.
    let layout = of_type(
        LAYOUT_ID,
        "layout",
        json!({"fields": [], "layout": {"alignment": 8, "size": 16},
               "layout_sha256": hex_of(0x91), "names": ["P"], "source": {"line": 3},
               "structural_sha256": hex_of(0x92), "type_ref": TYPE_ID}),
    );
    vec![build, implementation, symbol, structural, layout]
}

fn alias_line() -> String {
    canonical_json(
        &json!({"dataset_id": "ds/O0", "legacy_id": "function:z:foo",
                           "target_ref": impl_id()}),
    )
    .unwrap()
}

struct Generation {
    manifest: Vec<u8>,
    entities_jsonl: Vec<u8>,
    aliases_jsonl: Vec<u8>,
    entity_index_sha256: String,
    alias_index_sha256: String,
}

fn generation() -> Generation {
    generation_of(records())
}

fn generation_of(mut sorted: Vec<Value>) -> Generation {
    let record_count = sorted.len();
    sorted.sort_by(|left, right| {
        left["entity_id"]
            .as_str()
            .unwrap()
            .cmp(right["entity_id"].as_str().unwrap())
    });
    let entities_jsonl: String = sorted
        .iter()
        .map(|record| canonical_json(record).unwrap() + "\n")
        .collect();
    let aliases_jsonl = alias_line() + "\n";
    let entity_index_sha256 = jcs_sha256(&Value::Array(sorted)).unwrap();
    let alias_index_sha256 = jcs_sha256(&Value::Array(vec![
        serde_json::from_str(&alias_line()).unwrap()
    ]))
    .unwrap();
    let manifest = json!({
        "alias_index_sha256": alias_index_sha256,
        "conflicts": [],
        "counts": {},
        "entity_index_sha256": entity_index_sha256,
        "files": {
            "aliases": {"path": "generation-aliases.jsonl", "record_count": 1,
                        "sha256": sha256_hex(aliases_jsonl.as_bytes())},
            "entities": {"path": "generation-entities.jsonl", "record_count": record_count,
                         "sha256": sha256_hex(entities_jsonl.as_bytes())}
        },
        "generation_id": "test/golden",
        "projection_schema": "fission-kb/shared-entity-projection/1",
        "schema": "fission-kb/generation/1",
        "shards": [{"dataset_id": "ds/O0", "domains": {},
                    "locator": {"kind": "sibling_directory", "path": "O0"},
                    "manifest_sha256": hex_of(0x81)}]
    });
    Generation {
        manifest: serde_json::to_vec_pretty(&manifest).unwrap(),
        entities_jsonl: entities_jsonl.into_bytes(),
        aliases_jsonl: aliases_jsonl.into_bytes(),
        entity_index_sha256,
        alias_index_sha256,
    }
}

fn write_generation(directory: &Path, generation: &Generation) {
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("generation.json"), &generation.manifest).unwrap();
    std::fs::write(
        directory.join("generation-entities.jsonl"),
        &generation.entities_jsonl,
    )
    .unwrap();
    std::fs::write(
        directory.join("generation-aliases.jsonl"),
        &generation.aliases_jsonl,
    )
    .unwrap();
}

fn scratch_dir(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "fission-kb-fpk3-deep-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    directory
}

// ---------------------------------------------------------------------------
// Segment bytes, written out by hand.
// ---------------------------------------------------------------------------

fn offset_pool(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u64).to_le_bytes());
    let mut offset = 0_u64;
    out.extend_from_slice(&offset.to_le_bytes());
    for item in items {
        offset += item.len() as u64;
        out.extend_from_slice(&offset.to_le_bytes());
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn meta_json(generation: &Generation) -> Vec<u8> {
    let meta = json!({
        "counts": {
            "aliases": 1, "applicability": 2, "claims": 3, "datasets": 1,
            "digest_index": 6, "digests": 19, "entities": 5, "function_impls": 1,
            "mask_groups": 1, "payload_blocks": 1, "refs": 8, "relocations": 3, "strings": 38,
            "targets": 1, "trust": 1, "trust_scopes": 1, "type_layouts": 1
        },
        "enums": {
            "domain": {"compiler": 6, "function": 1, "library": 5, "pattern": 9, "provenance": 7,
                       "runtime": 8, "semantic": 3, "symbol": 4, "type": 2},
            "record_kind": {
                "compiler": {"build": 2, "compiler": 1},
                "function": {"definition": 1, "implementation": 3, "instance": 2},
                "library": {"package": 1, "variant": 2},
                "pattern": {"rule": 1, "validation": 2},
                "provenance": {"attestation": 2, "evidence": 1},
                "runtime": {"observation": 2, "plan": 1},
                "semantic": {"fact": 2, "record": 1},
                "symbol": {"definition": 2, "instance": 3, "symbol": 1},
                "type": {"layout": 2, "structural": 1}
            },
            "sharing": {"build_scoped": 2, "shared": 1}
        },
        "generation_id": "test/golden",
        "indexes": [
            {"key": "enum", "name": "entity.kind", "value": "entity"},
            {"key": "digest", "name": "function.code_sha256", "value": "impl_row"},
            {"key": "digest", "name": "function.normalized_code_sha256", "value": "impl_row"},
            {"key": "str", "name": "semantic.symbol", "value": "entity"},
            {"key": "str", "name": "symbol.name", "value": "entity"},
            {"key": "entity", "name": "type.layout_by_type", "value": "entity"},
            {"key": "str", "name": "type.name", "value": "entity"}
        ],
        "schema": "fission-kb/fpk3-meta/1",
        "source": {
            "alias_index_sha256": generation.alias_index_sha256,
            "entity_index_sha256": generation.entity_index_sha256,
            "generation_manifest_sha256": sha256_hex(&generation.manifest),
            "shards": [{"dataset_id": "ds/O0", "manifest_sha256": hex_of(0x81)}]
        },
        "writer": {
            "compressor": {"level": 9, "name": "miniz_oxide", "strategy": "default",
                           "version": "0.9.1"},
            "name": "fission-kb/fpk3-golden-test",
            "page_size": PAGE,
            "payload_block_target": 65_536,
            "version": "0.0.0"
        }
    });
    canonical_json(&meta).unwrap().into_bytes()
}

fn lists_words() -> Vec<u32> {
    vec![
        0, // word 0: the empty list
        // StrId lists: [P, P_t] < [c] < [function:z:foo]
        2,
        sid::NAME_P,
        sid::NAME_PT, //
        1,
        sid::C, //
        1,
        sid::LEGACY, //
        // RefIx lists: [att] < [ev]
        1,
        rid::ATT, //
        1,
        rid::EV, //
        // TargetIx, EntityIx, DatasetIx lists
        1,
        0, //
        1,
        eid::BUILD, //
        1,
        0, //
        // ApplicabilityIx lists
        1,
        APPLICABILITY_PLAIN, //
        // ScopeIx lists
        1,
        0, //
        // ClaimIx lists: [0] < [1] < [2]
        1,
        0, //
        1,
        1, //
        1,
        2,
    ]
}

#[allow(clippy::too_many_arguments)]
fn entity_row(
    reference: u32,
    domain: u8,
    record_kind: u8,
    sharing: u8,
    flags: u8,
    library_ref: u32,
    applicability: u32,
    applicability_scopes: u32,
    content: u32,
    claim: u32,
    record: u32,
    evidence: u32,
    attestation: u32,
    legacy: u32,
    typed_row: u32,
    dataset_id: u32,
    claims: u32,
    payload_columns: [u32; 4],
    type_columns: [u32; 2],
) -> Vec<u8> {
    let mut row = Vec::with_capacity(128);
    row.extend_from_slice(&reference.to_le_bytes()); // 0 ref
    row.extend_from_slice(&[domain, record_kind, sharing, flags]); // 4..8
    row.extend_from_slice(&sid::C.to_le_bytes()); // 8 language
    row.extend_from_slice(&library_ref.to_le_bytes()); // 12 library_ref
    row.extend_from_slice(&applicability.to_le_bytes()); // 16 applicability
    row.extend_from_slice(&applicability_scopes.to_le_bytes()); // 20 applicability_scopes
    row.extend_from_slice(&0_u32.to_le_bytes()); // 24 trust
    row.extend_from_slice(&lid::DATASET.to_le_bytes()); // 28 dataset_ids
    row.extend_from_slice(&content.to_le_bytes()); // 32 content_sha256
    row.extend_from_slice(&claim.to_le_bytes()); // 36 claim_sha256
    row.extend_from_slice(&record.to_le_bytes()); // 40 record_sha256
    row.extend_from_slice(&evidence.to_le_bytes()); // 44 evidence_refs
    row.extend_from_slice(&attestation.to_le_bytes()); // 48 attestation_refs
    row.extend_from_slice(&legacy.to_le_bytes()); // 52 legacy_ids
    row.extend_from_slice(&typed_row.to_le_bytes()); // 56 typed_row
    row.extend_from_slice(&sid::SCHEMA.to_le_bytes()); // 60 schema
    row.extend_from_slice(&reference.to_le_bytes()); // 64 record_id (= own ref)
    row.extend_from_slice(&dataset_id.to_le_bytes()); // 68 dataset_id
    row.extend_from_slice(&claims.to_le_bytes()); // 72 claims
    row.extend(u32s(&payload_columns)); // 76..92 canonical_name, mangled, definition_ref, kind
    row.extend_from_slice(&0_u32.to_le_bytes()); // 92 payload_block
    row.extend(u32s(&type_columns)); // 96 qualified_name, 100 names
    row.resize(128, 0); // 104..128 reserved
    row
}

fn entities_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    // E0: compiler/build (6, 2), build_scoped.
    out.extend(entity_row(
        rid::BUILD,
        6,
        2,
        2,
        0,
        NONE,
        APPLICABILITY_PLAIN,
        0,
        did::B_CONTENT,
        did::B_CLAIM,
        did::B_RECORD,
        0,
        0,
        0,
        NONE,
        0,
        lid::CLAIM_B,
        [NONE; 4],
        [NONE, 0],
    ));
    // E1: function/implementation (1, 3), build_scoped.
    out.extend(entity_row(
        rid::IMPL,
        1,
        3,
        2,
        0,
        NONE,
        APPLICABILITY_IMPL,
        0,
        did::I_CONTENT,
        did::I_CLAIM,
        did::I_RECORD,
        0,
        lid::REF_ATT,
        lid::STR_LEGACY,
        0,
        0,
        lid::CLAIM_I,
        [NONE; 4],
        [NONE, 0],
    ));
    // E2: symbol/symbol (4, 1), shared, with applicability_scopes.
    out.extend(entity_row(
        rid::SYMBOL,
        4,
        1,
        1,
        1,
        rid::LIB,
        APPLICABILITY_PLAIN,
        lid::APPLICABILITY_PLAIN,
        did::S_CONTENT,
        NONE,
        NONE,
        lid::REF_EV,
        lid::REF_ATT,
        0,
        NONE,
        NONE,
        lid::CLAIM_S,
        [sid::FOO, sid::FOO, rid::IMPL, sid::GLOBAL],
        [NONE, 0],
    ));
    // E3 and E4: type/structural (2, 1) and type/layout (2, 2), build_scoped.
    for (reference, record_kind, typed_row, kind, type_columns) in [
        (
            rid::TYPE,
            1,
            NONE,
            sid::STRUCT,
            [sid::NAME_P, lid::STR_NAMES],
        ),
        (rid::LAYOUT, 2, 0, NONE, [NONE, 0]),
    ] {
        out.extend(entity_row(
            reference,
            2,
            record_kind,
            2,
            0,
            NONE,
            APPLICABILITY_PLAIN,
            0,
            NONE,
            NONE,
            NONE,
            0,
            0,
            0,
            typed_row,
            NONE,
            0,
            [NONE, NONE, NONE, kind],
            type_columns,
        ));
    }
    out
}

fn impl_bytes() -> Vec<u8> {
    let mut row = u32s(&[
        eid::IMPL,       // 0 entity
        NONE,            // 4 instance: fninst:z:missing is not in the image
        eid::SYMBOL,     // 8 symbol
        eid::BUILD,      // 12 build
        32,              // 16 size
        did::CODE,       // 20 code_sha256
        did::NORMALIZED, // 24 normalized_code_sha256
        0,               // 28 relocs_start
        3,               // 32 relocs_count
        0,               // 36 mask_group
        sid::A_O,        // 40 object
        sid::GLOBAL,     // 44 binding
    ]);
    row.extend_from_slice(&4096_u64.to_le_bytes()); // 48 address
    row.extend(u32s(&[sid::A_C, 7])); // 56 source_file, 60 source_line
    row
}

fn relocation(offset: u32, width: u8, kind: u16) -> Vec<u8> {
    let mut row = offset.to_le_bytes().to_vec();
    row.push(width);
    row.push(0);
    row.extend_from_slice(&kind.to_le_bytes());
    row
}

/// The raw bytes of a `PAYLOADS` block: end offsets, then the payloads.
fn payload_block(payloads: &[&[u8]]) -> Vec<u8> {
    let mut end = 0;
    let mut out = u32s(&[end]);
    for payload in payloads {
        end += payload.len() as u32;
        out.extend_from_slice(&end.to_le_bytes());
    }
    out.extend(payloads.concat());
    out
}

fn payloads(records: &[Value]) -> Vec<Vec<u8>> {
    records
        .iter()
        .map(|record| canonical_json(&record["payload"]).unwrap().into_bytes())
        .collect()
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(9));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A block-compressed segment from `(entity count, raw bytes)` per block.
fn blocks(blocks: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut table = (blocks.len() as u64).to_le_bytes().to_vec(); // block_count
    let mut data = Vec::new();
    let mut first_entity = 0;
    for (entity_count, raw) in blocks {
        let compressed = zlib(raw);
        let stored_offset = 8 + 32 * blocks.len() + data.len();
        table.extend_from_slice(&(stored_offset as u64).to_le_bytes());
        table.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        table.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        table.extend_from_slice(&u32s(&[first_entity, *entity_count, 0, 0]));
        first_entity += entity_count;
        data.extend(compressed);
    }
    table.extend(data);
    table
}

/// One directory entry before layout.
struct Seg {
    segment_type: u16,
    codec: u16,
    flags: u32,
    row_size: u32,
    row_count: u64,
    name: u32,
    data: Vec<u8>,
}

fn seg(segment_type: u16, row_size: u32, data: Vec<u8>) -> Seg {
    let row_count = if row_size == 0 {
        0
    } else {
        data.len() as u64 / u64::from(row_size)
    };
    Seg {
        segment_type,
        codec: 0,
        flags: 1,
        row_size,
        row_count,
        name: NONE,
        data,
    }
}

fn key_index(name: u32, rows: &[(u32, u32)]) -> Seg {
    let data = rows
        .iter()
        .flat_map(|(key, value)| u32s(&[*key, *value]))
        .collect();
    Seg {
        name,
        ..seg(40, 8, data)
    }
}

fn golden_segments(generation: &Generation) -> Vec<Seg> {
    let records = records();
    let payloads = payloads(&records);
    let payload_slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let digest_index: Vec<u32> = DIGEST_INDEX
        .iter()
        .flat_map(|(head, digest)| [*head, *digest])
        .collect();
    let strings: Vec<&[u8]> = STRINGS.iter().map(|text| text.as_bytes()).collect();
    let digests: Vec<u8> = DIGEST_BYTES
        .iter()
        .flat_map(|byte| digest_of(*byte))
        .collect();
    let refs = u32s(&[
        sid::ATT_PREFIX,
        did::ATT_TAIL,
        NONE,
        0, //
        sid::BUILD_PREFIX,
        did::BUILD_TAIL,
        eid::BUILD,
        0, //
        sid::EV_PREFIX,
        did::EV_TAIL,
        NONE,
        0, //
        sid::FN_PREFIX,
        did::IMPL_TAIL,
        eid::IMPL,
        0, //
        sid::FN_FOO,
        NONE,
        eid::SYMBOL,
        0, //
        sid::LIB,
        NONE,
        NONE,
        0, //
        sid::TYPE_PREFIX,
        NONE,
        eid::TYPE,
        0, //
        sid::LAYOUT_PREFIX,
        NONE,
        eid::LAYOUT,
        0,
    ]);
    let targets = u32s(&[
        sid::X86_64,
        sid::LINUX,
        sid::ELF,
        sid::ABI,
        sid::LP64,
        sid::LITTLE,
        64,
        0,
    ]);
    let datasets = u32s(&[sid::DATASET, did::MANIFEST, sid::LOCATOR, 0]);
    let applicability = u32s(&[
        lid::STR_C,
        lid::TARGET,
        lid::ENTITY_BUILD,
        NONE, // 0: implementation
        lid::STR_C,
        lid::TARGET,
        NONE,
        NONE, // 1: plain
    ]);
    let trust = u32s(&[sid::SOURCE_VERIFIED, sid::DETERMINISTIC, lid::SCOPE, 0]);
    let mut scope = u32s(&[
        sid::TESTED,
        sid::STRONG_HINT,
        lid::STR_C,
        lid::TARGET,
        NONE, // build_refs absent
        NONE, // conditions absent
        lid::REF_ATT,
        NONE, // conflict_refs absent
        did::SCOPE_ID,
    ]);
    scope.resize(64, 0);
    let claims = u32s(&[
        0,
        rid::BUILD,
        did::B_CLAIM,
        did::B_RECORD,
        0,
        0,
        0,
        0, // no attestation_refs key
        0,
        rid::IMPL,
        did::I_CLAIM,
        did::I_RECORD,
        lid::REF_ATT,
        1,
        0,
        0, //
        0,
        rid::SYMBOL,
        did::S_CLAIM,
        did::S_RECORD,
        lid::REF_ATT,
        1,
        0,
        0,
    ]);
    let relocations = [
        relocation(4, 4, 2),
        relocation(6, 4, 2),
        relocation(20, 2, 4),
    ]
    .concat();
    let mut group = u32s(&[32, 0, 2, 0, 1, 1]);
    group.resize(32, 0);
    let mut members = vec![0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
    members.extend(u32s(&[did::NORMALIZED, 0]));
    let intervals = u32s(&[4, 6, 20, 2]);
    let mut type_layout = u32s(&[
        eid::LAYOUT,
        eid::TYPE,
        sid::DETAIL,
        did::LAYOUT,
        did::STRUCTURAL,
    ]);
    type_layout.resize(32, 0);
    let aliases = u32s(&[sid::DATASET, sid::LEGACY, eid::IMPL, 0]);
    vec![
        seg(1, 0, meta_json(generation)),
        seg(2, 32, Vec::new()), // filled by `assemble`
        seg(10, 0, offset_pool(&strings)),
        seg(11, 32, digests),
        seg(12, 16, refs),
        seg(13, 0, u32s(&lists_words())),
        seg(14, 32, targets),
        seg(15, 16, datasets),
        seg(16, 8, u32s(&digest_index)),
        seg(20, 128, entities_bytes()),
        seg(21, 16, applicability),
        seg(22, 16, trust),
        seg(23, 64, scope),
        seg(24, 32, claims),
        seg(30, 64, impl_bytes()),
        seg(31, 8, relocations),
        seg(32, 32, group),
        seg(33, 16, members),
        seg(34, 8, intervals),
        seg(35, 32, type_layout),
        // entity.kind keys are (domain << 8) | record_kind.
        key_index(
            sid::IDX_ENTITY_KIND,
            &[
                ((1 << 8) | 3, eid::IMPL),
                ((2 << 8) | 1, eid::TYPE),
                ((2 << 8) | 2, eid::LAYOUT),
                ((4 << 8) | 1, eid::SYMBOL),
                ((6 << 8) | 2, eid::BUILD),
            ],
        ),
        key_index(sid::IDX_CODE, &[(did::CODE, 0)]),
        key_index(sid::IDX_NORMALIZED, &[(did::NORMALIZED, 0)]),
        key_index(sid::IDX_SEMANTIC, &[]),
        key_index(sid::IDX_SYMBOL, &[(sid::FOO, eid::SYMBOL)]),
        key_index(sid::IDX_LAYOUT, &[(eid::TYPE, eid::LAYOUT)]),
        key_index(
            sid::IDX_TYPE_NAME,
            &[(sid::NAME_P, eid::TYPE), (sid::NAME_PT, eid::TYPE)],
        ),
        Seg {
            codec: 1,
            ..seg(50, 0, blocks(&[(5, payload_block(&payload_slices))]))
        },
        seg(51, 16, aliases),
    ]
}

fn round_up(value: usize) -> usize {
    value.div_ceil(PAGE) * PAGE
}

/// Lay segments out after the header and directory, fill `PAGE_DIGESTS`,
/// write the directory and the header.
fn assemble(mut segments: Vec<Seg>, entity_count: u64) -> Vec<u8> {
    let directory_end = round_up(128 + 64 * segments.len());
    let pages: usize = segments
        .iter()
        .filter(|segment| segment.segment_type != 2)
        .map(|segment| round_up(segment.data.len()) / PAGE)
        .sum();
    for segment in &mut segments {
        if segment.segment_type == 2 {
            segment.data = vec![0; 32 * pages];
            segment.row_count = pages as u64;
        }
    }
    let total: usize = directory_end
        + segments
            .iter()
            .map(|segment| round_up(segment.data.len()))
            .sum::<usize>();
    let mut file = vec![0_u8; total];
    let mut offset = directory_end;
    let mut first_page = 0_u64;
    let mut placed = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let page_count = if segment.segment_type == 2 {
            0
        } else {
            (round_up(segment.data.len()) / PAGE) as u64
        };
        file[offset..offset + segment.data.len()].copy_from_slice(&segment.data);
        let entry = 128 + 64 * index;
        file[entry..entry + 2].copy_from_slice(&segment.segment_type.to_le_bytes());
        file[entry + 2..entry + 4].copy_from_slice(&segment.codec.to_le_bytes());
        file[entry + 4..entry + 8].copy_from_slice(&segment.flags.to_le_bytes());
        file[entry + 8..entry + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        file[entry + 16..entry + 24].copy_from_slice(&(segment.data.len() as u64).to_le_bytes());
        file[entry + 24..entry + 32].copy_from_slice(&segment.row_count.to_le_bytes());
        file[entry + 32..entry + 36].copy_from_slice(&segment.row_size.to_le_bytes());
        file[entry + 36..entry + 40].copy_from_slice(&segment.name.to_le_bytes());
        file[entry + 40..entry + 48].copy_from_slice(&first_page.to_le_bytes());
        file[entry + 48..entry + 56].copy_from_slice(&page_count.to_le_bytes());
        placed.push((segment.segment_type, offset, page_count, first_page));
        offset += round_up(segment.data.len());
        first_page += page_count;
    }
    file[0..4].copy_from_slice(b"FPK3");
    file[4..6].copy_from_slice(&1_u16.to_le_bytes());
    file[6..8].copy_from_slice(&128_u16.to_le_bytes());
    file[12..16].copy_from_slice(&(segments.len() as u32).to_le_bytes());
    file[16..20].copy_from_slice(&(PAGE as u32).to_le_bytes());
    file[24..32].copy_from_slice(&(total as u64).to_le_bytes());
    file[32..40].copy_from_slice(&entity_count.to_le_bytes());
    reseal(&mut file);
    file
}

struct Entry {
    segment_type: u16,
    offset: usize,
    stored_len: usize,
    name: u32,
    first_page: usize,
    page_count: usize,
}

fn directory(file: &[u8]) -> Vec<Entry> {
    let count = u32::from_le_bytes(file[12..16].try_into().unwrap()) as usize;
    (0..count)
        .map(|index| {
            let entry = &file[128 + 64 * index..192 + 64 * index];
            let u64_at = |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().unwrap());
            Entry {
                segment_type: u16::from_le_bytes(entry[0..2].try_into().unwrap()),
                offset: u64_at(8) as usize,
                stored_len: u64_at(16) as usize,
                name: u32::from_le_bytes(entry[36..40].try_into().unwrap()),
                first_page: u64_at(40) as usize,
                page_count: u64_at(48) as usize,
            }
        })
        .collect()
}

/// Recompute every page digest, `PAGE_DIGESTS` and both header digests from
/// the (unchanged) directory, so that structural checks are reached.
fn reseal(file: &mut [u8]) {
    let entries = directory(file);
    let table = entries
        .iter()
        .find(|entry| entry.segment_type == 2)
        .unwrap();
    for entry in &entries {
        if entry.segment_type == 2 {
            continue;
        }
        for page in 0..entry.page_count {
            let start = entry.offset + page * PAGE;
            let digest = sha256(&file[start..start + PAGE]);
            let row = table.offset + 32 * (entry.first_page + page);
            file[row..row + 32].copy_from_slice(&digest);
        }
    }
    let table_extent = sha256(&file[table.offset..table.offset + round_up(table.stored_len)]);
    file[72..104].copy_from_slice(&table_extent);
    reseal_directory(file);
}

/// Recompute only `directory_sha256`, for directory corruptions.
fn reseal_directory(file: &mut [u8]) {
    let count = u32::from_le_bytes(file[12..16].try_into().unwrap()) as usize;
    let end = round_up(128 + 64 * count);
    let digest = sha256(&file[128..end]);
    file[40..72].copy_from_slice(&digest);
}

/// Absolute byte range of a segment's stored data.
fn segment(file: &[u8], segment_type: u16, name: Option<u32>) -> std::ops::Range<usize> {
    let entries = directory(file);
    let entry = entries
        .iter()
        .find(|entry| entry.segment_type == segment_type && name.is_none_or(|n| n == entry.name))
        .unwrap();
    entry.offset..entry.offset + entry.stored_len
}

fn directory_entry(file: &[u8], segment_type: u16) -> usize {
    let entries = directory(file);
    let index = entries
        .iter()
        .position(|entry| entry.segment_type == segment_type)
        .unwrap();
    128 + 64 * index
}

fn golden() -> Vec<u8> {
    assemble(golden_segments(&generation()), 5)
}

fn put_u32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(file: &mut [u8], at: usize, value: u64) {
    file[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn deep(file: &[u8]) -> Result<fission_kb::fpk3::deep::DeepReport, Fpk3Error> {
    validate_deep(file, &Limits::default())
}

/// Mutate a golden image, reseal its digests and validate it.
fn mutated(change: impl FnOnce(&mut Vec<u8>)) -> Result<(), Fpk3Error> {
    let mut file = golden();
    change(&mut file);
    reseal(&mut file);
    deep(&file).map(|_| ())
}

// ---------------------------------------------------------------------------
// Golden vector.
// ---------------------------------------------------------------------------

#[test]
fn hand_assigned_ids_follow_the_spec_sort_orders() {
    assert!(STRINGS
        .windows(2)
        .all(|pair| pair[0].as_bytes() < pair[1].as_bytes()));
    let heads: Vec<u32> = DIGEST_INDEX.iter().map(|(head, _)| *head).collect();
    assert!(heads.is_sorted());
    // REFS texts: the split rule applies only to the long IDs.
    assert_eq!(build_id().len(), "build:z:sha256:".len() + 64);
    assert!(SYMBOL_ID.len() <= 64);
}

#[test]
fn golden_image_passes_deep_validation_with_the_pinned_root() {
    let file = golden();
    let report = deep(&file).unwrap();
    assert_eq!(report.root_sha256_hex(), GOLDEN_ROOT);
    assert_eq!(report.root_sha256, sha256(&file[..128]));
    assert_eq!(report.page_size, 4096);
    assert_eq!(report.entity_count, 5);
    // 27 data pages; plus the directory page and the PAGE_DIGESTS page.
    assert_eq!(report.page_count, 27);
    assert_eq!(report.file_size, 29 * 4096);
    assert_eq!(file.len(), 29 * 4096);
    assert_eq!(report.generation_id, "test/golden");
    assert_eq!(report.segments.len(), 29);
    let names: Vec<_> = report
        .segments
        .iter()
        .filter(|segment| segment.segment_type == 40)
        .map(|segment| segment.name.clone().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "entity.kind",
            "function.code_sha256",
            "function.normalized_code_sha256",
            "semantic.symbol",
            "symbol.name",
            "type.layout_by_type",
            "type.name"
        ]
    );
}

#[test]
fn golden_image_is_a_checked_projection_of_its_generation() {
    let directory = scratch_dir("projection");
    write_generation(&directory, &generation());
    let report = check_projection(&golden(), &directory).unwrap();
    assert_eq!(report.entities_checked, 5);
    assert_eq!(report.aliases_checked, 1);
    assert_eq!(report.datasets_checked, 1);
    assert_eq!(report.shards_verified, 0);
    // Step 4 runs VerifiedGeneration::load, which needs the shard
    // directories this synthetic generation does not have.
    assert!(matches!(
        check_equivalence(&golden(), &directory),
        Err(Fpk3Error::Generation { .. })
    ));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn equivalence_detects_a_hot_field_that_differs_from_the_record() {
    let directory = scratch_dir("hot-field");
    write_generation(&directory, &generation());
    // source_line 7 -> 8: structurally valid, but not the projection.
    let mut file = golden();
    let at = segment(&file, 30, None).start + 60;
    put_u32(&mut file, at, 8);
    reseal(&mut file);
    deep(&file).unwrap();
    let error = check_projection(&file, &directory).unwrap_err();
    assert!(
        matches!(&error, Fpk3Error::Equivalence { what, .. } if what.contains("source_line")),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn equivalence_detects_entities_that_differ_from_the_generation() {
    let renamed = |records: &mut Vec<Value>| {
        let id = records[0]["entity_id"]
            .as_str()
            .unwrap()
            .replace(":z:", ":y:");
        records[0]["entity_id"] = json!(id);
    };
    let extra = |records: &mut Vec<Value>| {
        let mut record = records[0].clone();
        record["entity_id"] = json!("build:extra");
        records.push(record);
    };
    let missing = |records: &mut Vec<Value>| drop(records.pop());
    let repeated = |records: &mut Vec<Value>| records[1] = records[0].clone();
    type Change<'a> = &'a dyn Fn(&mut Vec<Value>);
    let changes: [(&str, Change); 4] = [
        ("renamed", &renamed),
        ("extra", &extra),
        ("missing", &missing),
        ("repeated", &repeated),
    ];
    for (name, change) in changes {
        let mut records = records();
        change(&mut records);
        // The image names this generation, but holds the golden entities.
        let generation = generation_of(records);
        let directory = scratch_dir(name);
        write_generation(&directory, &generation);
        let file = assemble(golden_segments(&generation), 5);
        deep(&file).unwrap();
        let error = check_projection(&file, &directory).unwrap_err();
        assert!(
            matches!(&error, Fpk3Error::Equivalence { what, .. }
                if what == "generation-entities.jsonl"),
            "{name}: {error}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}

#[test]
fn equivalence_detects_an_entities_file_changed_after_its_manifest() {
    let directory = scratch_dir("entities-file");
    let mut generation = generation();
    let at = generation.entities_jsonl.len() - 1;
    generation.entities_jsonl.insert(at, b' ');
    write_generation(&directory, &generation);
    let error = check_projection(&golden(), &directory).unwrap_err();
    assert!(
        matches!(&error, Fpk3Error::Equivalence { what, detail }
            if what == "generation-entities.jsonl" && detail.contains("SHA-256")),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn equivalence_detects_a_generation_digest_mismatch() {
    let directory = scratch_dir("digest");
    let mut generation = generation();
    write_generation(&directory, &generation);
    // A different entities file changes generation.json, which META binds.
    generation.entities_jsonl.push(b'\n');
    std::fs::write(
        directory.join("generation-entities.jsonl"),
        &generation.entities_jsonl,
    )
    .unwrap();
    let mut manifest: Value = serde_json::from_slice(&generation.manifest).unwrap();
    manifest["files"]["entities"]["sha256"] = json!(sha256_hex(&generation.entities_jsonl));
    std::fs::write(
        directory.join("generation.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        check_projection(&golden(), &directory),
        Err(Fpk3Error::Equivalence { .. })
    ));
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Targeted corruptions.
// ---------------------------------------------------------------------------

#[test]
fn bad_magic_is_rejected() {
    let mut file = golden();
    file[0] = b'X';
    assert!(matches!(deep(&file), Err(Fpk3Error::BadMagic { .. })));
}

#[test]
fn wrong_page_digest_is_rejected() {
    let mut file = golden();
    let at = segment(&file, 10, None).start + 300;
    file[at] ^= 0x20;
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::PageDigestMismatch { .. })
    ));
}

#[test]
fn wrong_directory_and_page_table_digests_are_rejected() {
    let mut file = golden();
    file[40] ^= 1;
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::DirectoryDigestMismatch)
    ));
    let mut file = golden();
    file[72] ^= 1;
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::PageTableDigestMismatch)
    ));
}

#[test]
fn non_zero_directory_padding_is_rejected() {
    let mut file = golden();
    file[128 + 30 * 64 + 5] = 1;
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::NonZeroPadding {
            region: "directory padding",
            ..
        })
    ));
}

#[test]
fn non_zero_segment_padding_is_rejected() {
    let result = mutated(|file| {
        let end = segment(file, 12, None).end;
        file[end + 1] = 1;
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::NonZeroPadding {
            region: "segment padding",
            ..
        })
    ));
}

#[test]
fn overlapping_and_misaligned_segments_are_rejected() {
    let mut file = golden();
    let entry = directory_entry(&file, 10);
    let meta_offset = segment(&file, 1, None).start as u64;
    put_u64(&mut file, entry + 8, meta_offset);
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::InvalidDirectory { .. })
    ));

    let mut file = golden();
    let entry = directory_entry(&file, 10);
    let offset = segment(&file, 10, None).start as u64;
    put_u64(&mut file, entry + 8, offset + 8);
    reseal_directory(&mut file);
    let error = deep(&file).unwrap_err();
    assert!(
        matches!(&error, Fpk3Error::InvalidDirectory { detail, .. } if detail.contains("aligned")),
        "{error}"
    );
}

#[test]
fn duplicate_missing_and_unknown_required_segments_are_rejected() {
    // Two STRINGS segments: the DIGESTS entry claims type 10.
    let mut file = golden();
    let entry = directory_entry(&file, 11);
    file[entry..entry + 2].copy_from_slice(&10_u16.to_le_bytes());
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::DuplicateSegment { .. })
    ));

    // An unknown type with `required` set.
    let mut file = golden();
    let entry = directory_entry(&file, 51);
    file[entry..entry + 2].copy_from_slice(&52_u16.to_le_bytes());
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::UnknownRequiredSegment {
            segment_type: 52,
            ..
        })
    ));

    // The same entry made optional is ignored, so ALIASES is missing.
    file[entry + 4..entry + 8].copy_from_slice(&0_u32.to_le_bytes());
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::MissingSegment { segment }) if segment == "ALIASES"
    ));
}

#[test]
fn unsorted_strings_are_rejected() {
    // "a.c" and "a.o" swap their last bytes.
    let result = mutated(|file| {
        let range = segment(file, 10, None);
        let bytes = 8 + 8 * 39;
        let start = range.start + bytes + "LP64PP_t".len();
        assert_eq!(&file[start..start + 6], b"a.ca.o");
        file[start + 2] = b'o';
        file[start + 5] = b'c';
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::NotSorted {
            segment: "STRINGS",
            row: 4
        })
    ));
}

#[test]
fn invalid_utf8_is_rejected() {
    let result = mutated(|file| {
        let start = segment(file, 10, None).start + 8 + 8 * 39;
        file[start] = 0xFF;
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidUtf8 {
            segment: "STRINGS",
            item: 0
        })
    ));
}

#[test]
fn out_of_range_reference_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 8; // E0 language
        put_u32(file, at, 999);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::ReferenceOutOfRange {
            segment: "ENTITIES",
            field: "language",
            value: 999,
            ..
        })
    ));
}

#[test]
fn unexpected_none_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 12, None).start; // REFS row 0 prefix
        put_u32(file, at, NONE);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::UnexpectedNone {
            segment: "REFS",
            field: "prefix",
            ..
        })
    ));
}

#[test]
fn list_running_past_the_pool_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 13, None).start + 4 * lid::CLAIM_S as usize;
        put_u32(file, at, 5);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::ListOutOfBounds {
            list: lid::CLAIM_S,
            ..
        })
    ));
}

#[test]
fn broken_list_ordering_is_rejected() {
    // Swap the items of the two RefIx lists: [ev] now precedes [att].
    let result = mutated(|file| {
        let start = segment(file, 13, None).start;
        put_u32(file, start + 4 * (lid::REF_ATT as usize + 1), rid::EV);
        put_u32(file, start + 4 * (lid::REF_EV as usize + 1), rid::ATT);
    });
    assert!(
        matches!(result, Err(Fpk3Error::InvalidListLayout { list, .. }) if list == lid::REF_EV),
        "{result:?}"
    );
}

#[test]
fn list_group_order_and_tiling_are_enforced() {
    // The ScopeIx list is referenced as ClaimIx: two kinds for one list.
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 72; // E0 claims
        put_u32(file, at, lid::SCOPE);
    });
    assert!(matches!(result, Err(Fpk3Error::InvalidListLayout { .. })));
}

/// Swap rows `left` and `right` of a fixed-width segment.
fn swap_rows(file: &mut [u8], segment_type: u16, row_size: usize, left: usize, right: usize) {
    let start = segment(file, segment_type, None).start;
    for byte in 0..row_size {
        file.swap(
            start + left * row_size + byte,
            start + right * row_size + byte,
        );
    }
}

#[test]
fn entities_that_their_refs_do_not_name_are_rejected() {
    let result = mutated(|file| swap_rows(file, 20, 128, 0, 1));
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidValue {
                segment: "REFS",
                field: "entity",
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn digests_out_of_owner_or_value_order_are_rejected() {
    // Rows 0 and 1 both belong to E0; rows 5 and 6 to E0 and E1. The digests
    // stay sorted by value within neither.
    for (left, right, unsorted) in [(0, 1, 1), (5, 6, 5)] {
        let result = mutated(|file| swap_rows(file, 11, 32, left, right));
        assert!(
            matches!(
                result,
                Err(Fpk3Error::NotSorted { segment: "DIGESTS", row }) if row == unsorted
            ),
            "{result:?}"
        );
    }
    // E0 takes over E1's content digest, so row 6 no longer follows its owner.
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 32;
        put_u32(file, at, did::I_CONTENT);
        put_u32(file, at + 128, did::B_CONTENT);
    });
    assert!(
        matches!(
            result,
            Err(Fpk3Error::NotSorted {
                segment: "DIGESTS",
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn a_digest_stored_twice_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 11, None).start + 32 * did::I_CONTENT as usize;
        file[at..at + 32].copy_from_slice(&digest_of(0x11));
    });
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidValue {
                segment: "DIGESTS",
                row: 6,
                field: "digest",
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn a_digest_index_that_is_not_the_derived_one_is_rejected() {
    let wrong_row = |result: Result<(), Fpk3Error>, expected: u64| {
        assert!(
            matches!(
                &result,
                Err(Fpk3Error::InvalidIndex { index, row, .. })
                    if index == "DIGEST_INDEX" && *row == expected
            ),
            "{result:?}"
        );
    };
    // A wrong head, a wrong digest, and two rows out of order.
    wrong_row(
        mutated(|file| {
            let at = segment(file, 16, None).start + 8;
            put_u32(file, at, 0x6161_6160);
        }),
        1,
    );
    wrong_row(
        mutated(|file| {
            let at = segment(file, 16, None).start + 2 * 8 + 4;
            put_u32(file, at, did::B_CONTENT);
        }),
        2,
    );
    wrong_row(mutated(|file| swap_rows(file, 16, 8, 3, 4)), 3);
    // A missing row.
    let mut segments = golden_segments(&generation());
    let index = segments
        .iter_mut()
        .find(|segment| segment.segment_type == 16)
        .unwrap();
    index.data.truncate(5 * 8);
    index.row_count = 5;
    let meta = String::from_utf8(segments[0].data.clone()).unwrap();
    segments[0].data = meta
        .replace("\"digest_index\":6", "\"digest_index\":5")
        .into_bytes();
    wrong_row(deep(&assemble(segments, 5)).map(|_| ()), 5);
}

/// The golden image with other `PAYLOADS` bytes and block count.
fn with_payloads(data: Vec<u8>, block_count: usize) -> Vec<u8> {
    let mut segments = golden_segments(&generation());
    let meta = String::from_utf8(segments[0].data.clone()).unwrap();
    segments[0].data = meta
        .replace(
            "\"payload_blocks\":1",
            &format!("\"payload_blocks\":{block_count}"),
        )
        .into_bytes();
    segments
        .iter_mut()
        .find(|segment| segment.segment_type == 50)
        .unwrap()
        .data = data;
    assemble(segments, 5)
}

#[test]
fn malformed_payload_blocks_are_rejected() {
    let payloads = payloads(&records());
    let slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let raw = payload_block(&slices);
    assert!(deep(&with_payloads(blocks(&[(5, raw.clone())]), 1)).is_ok());

    let mut late_start = raw.clone();
    late_start[0] = 1;
    let mut decreasing = raw.clone();
    put_u32(&mut decreasing, 4, raw.len() as u32);
    let mut trailing = raw.clone();
    trailing.push(b' ');
    for (name, block) in [
        ("first offset", late_start),
        ("decreasing offsets", decreasing),
        ("bytes after the last payload", trailing),
        ("offsets cut short", raw[..8].to_vec()),
    ] {
        let result = deep(&with_payloads(blocks(&[(5, block)]), 1));
        assert!(
            matches!(
                result,
                Err(Fpk3Error::InvalidBlock {
                    segment: "PAYLOADS",
                    block: 0,
                    ..
                })
            ),
            "{name}: {result:?}"
        );
    }

    // Two blocks where the fill rule allows only one.
    let split = blocks(&[
        (1, payload_block(&slices[..1])),
        (4, payload_block(&slices[1..])),
    ]);
    let result = deep(&with_payloads(split, 2));
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidBlock {
                segment: "PAYLOADS",
                block: 1,
                ..
            })
        ),
        "{result:?}"
    );

    // A block count that META does not state.
    let result = deep(&with_payloads(blocks(&[(5, raw)]), 2));
    assert!(
        matches!(result, Err(Fpk3Error::InvalidMeta { .. })),
        "{result:?}"
    );
}

#[test]
fn payload_contents_are_checked() {
    let payloads = payloads(&records());
    let with_symbol_payload = |payload: &[u8]| {
        let raw = payload_block(&[
            &payloads[0],
            &payloads[1],
            payload,
            &payloads[3],
            &payloads[4],
        ]);
        deep(&with_payloads(blocks(&[(5, raw)]), 1))
    };
    let result = with_symbol_payload(br#"{ "canonical_name":"foo"}"#);
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidValue {
                segment: "PAYLOADS",
                row: 2,
                ..
            })
        ),
        "{result:?}"
    );
    let result = with_symbol_payload(b"\xff");
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidUtf8 {
                segment: "PAYLOADS",
                item: 2
            })
        ),
        "{result:?}"
    );
    // ENTITIES still names block 0 for the entity without a payload.
    let result = with_symbol_payload(b"");
    assert!(
        matches!(
            result,
            Err(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: 2,
                field: "payload_block",
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn payload_blocks_are_bounded_before_inflating() {
    let bomb = mutated(|file| {
        let start = segment(file, 50, None).start;
        put_u32(file, start + 16, 16); // stored_len 16 ...
        put_u32(file, start + 20, 15 << 20); // ... raw_len 15 MiB
    });
    assert!(
        matches!(
            bomb,
            Err(Fpk3Error::ExpansionLimit {
                segment: "PAYLOADS",
                block: 0,
                ..
            })
        ),
        "{bomb:?}"
    );
    let limits = Limits {
        max_payload_block_len: 100,
        ..Limits::default()
    };
    let result = validate_deep(&golden(), &limits);
    assert!(
        matches!(result, Err(Fpk3Error::LimitExceeded { limit: 100, .. })),
        "{result:?}"
    );
}

#[test]
fn equivalence_detects_payload_columns_that_differ_from_the_payload() {
    let directory = scratch_dir("payload-columns");
    write_generation(&directory, &generation());
    for (field, offset, value) in [
        ("canonical_name", 76, sid::LINUX),
        ("mangled", 80, NONE),
        ("definition_ref", 84, rid::BUILD),
        ("kind", 88, sid::LINUX),
    ] {
        let mut file = golden();
        let at = segment(&file, 20, None).start + 2 * 128 + offset;
        put_u32(&mut file, at, value);
        reseal(&mut file);
        deep(&file).unwrap();
        let error = check_projection(&file, &directory).unwrap_err();
        assert!(
            matches!(&error, Fpk3Error::Equivalence { what, .. } if what.contains(field)),
            "{field}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// Offset in the file of the first byte of string `id`.
fn string_start(file: &[u8], id: u32) -> usize {
    let start = segment(file, 10, None).start;
    let before: usize = STRINGS[..id as usize].iter().map(|text| text.len()).sum();
    start + 8 + 8 * (STRINGS.len() + 1) + before
}

#[test]
fn malformed_type_layout_rows_are_rejected() {
    let row = |field: usize, value: u32| {
        mutated(|file| {
            let at = segment(file, 35, None).start + field;
            put_u32(file, at, value);
        })
    };
    // The row names an entity of another kind.
    let result = row(0, eid::TYPE);
    assert!(
        matches!(result, Err(Fpk3Error::TypedRowMismatch { entity: 3, .. })),
        "{result:?}"
    );
    let result = row(8, NONE);
    assert!(
        matches!(
            result,
            Err(Fpk3Error::UnexpectedNone {
                segment: "TYPE_LAYOUTS",
                field: "detail",
                ..
            })
        ),
        "{result:?}"
    );
    // Without a type, `type.layout_by_type` has an entry too many.
    let result = row(4, NONE);
    assert!(
        matches!(&result, Err(Fpk3Error::InvalidIndex { index, .. }) if index == "type.layout_by_type"),
        "{result:?}"
    );
    assert!(matches!(row(20, 1), Err(Fpk3Error::NonZeroPadding { .. })));
    // A layout must have a row.
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 4 * 128 + 56;
        put_u32(file, at, NONE);
    });
    assert!(
        matches!(result, Err(Fpk3Error::TypedRowMismatch { entity: 4, .. })),
        "{result:?}"
    );
}

#[test]
fn a_layout_detail_must_be_a_canonical_object_of_known_fields() {
    let invalid = |result: Result<(), Fpk3Error>| {
        assert!(
            matches!(
                result,
                Err(Fpk3Error::InvalidValue {
                    segment: "TYPE_LAYOUTS",
                    row: 0,
                    field: "detail",
                    ..
                })
            ),
            "{result:?}"
        );
    };
    // The locator is an object with other keys, "x86_64" is not an object.
    for other in [sid::LOCATOR, sid::X86_64] {
        invalid(mutated(|file| {
            let at = segment(file, 35, None).start + 8;
            put_u32(file, at, other);
        }));
    }
    // `"fields":[]` becomes `"fields": 1`, which is not canonical.
    invalid(mutated(|file| {
        let at = string_start(file, sid::DETAIL) + r#"{"fields":"#.len();
        file[at..at + 2].copy_from_slice(b" 1");
    }));
}

#[test]
fn type_columns_belong_to_structural_types_only() {
    // The symbol gets the columns of the type.
    for (offset, value, name) in [
        (96, sid::NAME_P, "qualified_name"),
        (100, lid::STR_NAMES, "names"),
    ] {
        let result = mutated(|file| {
            let at = segment(file, 20, None).start + 2 * 128 + offset;
            put_u32(file, at, value);
        });
        assert!(
            matches!(
                result,
                Err(Fpk3Error::InvalidValue { segment: "ENTITIES", row: 2, field, .. })
                    if field == name
            ),
            "{result:?}"
        );
    }
}

#[test]
fn equivalence_detects_columns_that_differ_from_the_payload() {
    type Change = fn(&mut Vec<u8>);
    let directory = scratch_dir("columns");
    write_generation(&directory, &generation());
    let changes: [(&str, Change); 7] = [
        ("qualified_name", |file| {
            let at = segment(file, 20, None).start + 3 * 128 + 96;
            put_u32(file, at, sid::NAME_PT);
        }),
        ("names", |file| {
            // The list becomes [P_t, P_t].
            let at = segment(file, 13, None).start + 4 * (lid::STR_NAMES as usize + 1);
            put_u32(file, at, sid::NAME_PT);
        }),
        ("TYPE_LAYOUTS.type", |file| {
            let at = segment(file, 35, None).start + 4;
            put_u32(file, at, eid::SYMBOL);
            let at = segment(file, 40, Some(sid::IDX_LAYOUT)).start;
            put_u32(file, at, eid::SYMBOL);
        }),
        ("TYPE_LAYOUTS.detail", |file| {
            // Size 16 becomes 17.
            let at = string_start(file, sid::DETAIL + 1) - "6}}".len();
            assert_eq!(&file[at..at + 3], b"6}}");
            file[at] = b'7';
        }),
        ("MASK_MEMBERS.sample", |file| {
            let at = segment(file, 33, None).start;
            file[at] ^= 1;
        }),
        ("MASK_GROUPS row 0 sampled", |file| {
            let at = segment(file, 32, None).start + 20;
            put_u32(file, at, 0);
            let at = segment(file, 33, None).start;
            file[at..at + 8].fill(0);
        }),
        ("TYPE_LAYOUTS.layout_sha256", |file| {
            let at = segment(file, 35, None).start + 12;
            put_u32(file, at, did::STRUCTURAL);
            put_u32(file, at + 4, did::LAYOUT);
        }),
    ];
    for (field, change) in changes {
        let mut file = golden();
        change(&mut file);
        reseal(&mut file);
        deep(&file).unwrap_or_else(|error| panic!("{field}: {error}"));
        let error = check_projection(&file, &directory).unwrap_err();
        assert!(
            matches!(&error, Fpk3Error::Equivalence { what, .. } if what.contains(field)),
            "{field}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn equivalence_detects_a_payload_that_differs_from_the_record() {
    let directory = scratch_dir("payload");
    write_generation(&directory, &generation());
    let mut payloads = payloads(&records());
    // The build payload feeds no column and no index.
    payloads[0] = br#"{"build_role":"librarx"}"#.to_vec();
    let slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let file = with_payloads(blocks(&[(5, payload_block(&slices))]), 1);
    deep(&file).unwrap();
    let error = check_projection(&file, &directory).unwrap_err();
    assert!(
        matches!(&error, Fpk3Error::Equivalence { what, .. } if what.contains("payload")),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn typed_row_mismatch_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 128 + 56; // E1 typed_row
        put_u32(file, at, NONE);
    });
    assert!(matches!(result, Err(Fpk3Error::TypedRowMismatch { .. })));
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 56; // E0 typed_row
        put_u32(file, at, 0);
    });
    assert!(matches!(result, Err(Fpk3Error::TypedRowMismatch { .. })));
}

#[test]
fn mask_interval_past_size_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 34, None).start + 12; // interval 1 len
        put_u32(file, at, 20);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidMask {
            segment: "MASK_GROUPS",
            ..
        })
    ));
}

#[test]
fn mask_that_is_not_the_canonical_mask_is_rejected() {
    // Interval 0 becomes (4, 5): still in range, but not the merged mask.
    let result = mutated(|file| {
        let at = segment(file, 34, None).start + 4;
        put_u32(file, at, 5);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidMask {
            segment: "MASK_MEMBERS",
            ..
        })
    ));
}

#[test]
fn samples_of_an_unsampled_group_are_zero() {
    // The group says that it has no samples, but its member has one.
    let result = mutated(|file| {
        let at = segment(file, 32, None).start + 20;
        put_u32(file, at, 0);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidMask {
            segment: "MASK_MEMBERS",
            ..
        })
    ));
    // Without samples anywhere, the tables are consistent again.
    let result = mutated(|file| {
        let at = segment(file, 32, None).start + 20;
        put_u32(file, at, 0);
        let at = segment(file, 33, None).start;
        file[at..at + 8].fill(0);
    });
    assert!(result.is_ok(), "{result:?}");
    let result = mutated(|file| {
        let at = segment(file, 32, None).start + 20;
        put_u32(file, at, 2);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidMask {
            segment: "MASK_GROUPS",
            ..
        })
    ));
}

#[test]
fn derived_index_mismatch_is_rejected() {
    let result = mutated(|file| {
        let at = segment(file, 40, Some(sid::IDX_ENTITY_KIND)).start + 4;
        put_u32(file, at, eid::SYMBOL);
    });
    assert!(matches!(result, Err(Fpk3Error::InvalidIndex { .. })));
}

#[test]
fn unreferenced_pool_entry_is_rejected() {
    // Drop the only reference to "lib:z" (REFS row 5).
    let result = mutated(|file| {
        let at = segment(file, 20, None).start + 256 + 12; // E2 library_ref
        put_u32(file, at, NONE);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::UnreferencedEntry {
            segment: "REFS",
            row: 5
        })
    ));
}

#[test]
fn unsplit_long_identifier_is_rejected() {
    // STRINGS[37] becomes "{" + 64 hex characters (still the last string),
    // and REFS row 5 uses it as an unsplit prefix: the split rule requires
    // it to be stored as prefix "{" plus a digest.
    let generation = generation();
    let mut segments = golden_segments(&generation);
    let long = format!("{{{}", hex_of(0x99));
    let mut strings: Vec<&[u8]> = STRINGS.iter().map(|text| text.as_bytes()).collect();
    strings[37] = long.as_bytes();
    segments[2].data = offset_pool(&strings);
    let refs = &mut segments[4].data;
    refs[16 * 5..16 * 5 + 4].copy_from_slice(&sid::LOCATOR.to_le_bytes());
    let file = assemble(segments, 5);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::InvalidValue {
            segment: "REFS",
            field: "prefix",
            row: 5,
            ..
        })
    ));
}

#[test]
fn meta_with_wrong_enums_is_rejected() {
    let result = mutated(|file| {
        let range = segment(file, 1, None);
        let text = std::str::from_utf8(&file[range.clone()])
            .unwrap()
            .to_owned();
        let changed = text.replace("\"plan\":1", "\"plan\":3");
        assert_eq!(changed.len(), text.len());
        file[range].copy_from_slice(changed.as_bytes());
    });
    assert!(matches!(result, Err(Fpk3Error::InvalidMeta { .. })));
}

#[test]
fn compression_bomb_is_rejected_before_inflating() {
    let result = mutated(|file| {
        let start = segment(file, 50, None).start;
        put_u32(file, start + 8 + 8, 16); // stored_len 16 ...
        put_u32(file, start + 8 + 12, 15 << 20); // ... raw_len 15 MiB
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::ExpansionLimit { block: 0, .. })
    ));
}

#[test]
fn understated_raw_len_is_bounded_and_rejected() {
    let result = mutated(|file| {
        let start = segment(file, 50, None).start;
        let raw = u32::from_le_bytes(file[start + 20..start + 24].try_into().unwrap());
        put_u32(file, start + 20, raw - 1);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::Decompression { block: 0, .. })
    ));
}

#[test]
fn corrupt_and_truncated_zlib_streams_are_rejected() {
    // A wrong Adler-32 trailer.
    let result = mutated(|file| {
        let end = segment(file, 50, None).end;
        file[end - 1] ^= 0x01;
    });
    assert!(
        matches!(result, Err(Fpk3Error::Decompression { block: 0, .. })),
        "{result:?}"
    );
    // A stream cut before its trailer, with stored_len and the segment
    // shortened to match: the inflated bytes are complete, the stream is not.
    let generation = generation();
    let mut segments = golden_segments(&generation);
    let payloads = segments
        .iter_mut()
        .find(|segment| segment.segment_type == 50)
        .unwrap();
    payloads.data.truncate(payloads.data.len() - 4);
    let stored_len = (payloads.data.len() - 40) as u32;
    payloads.data[16..20].copy_from_slice(&stored_len.to_le_bytes());
    let file = assemble(segments, 5);
    let result = deep(&file);
    assert!(
        matches!(result, Err(Fpk3Error::Decompression { block: 0, .. })),
        "{result:?}"
    );
}

#[test]
fn truncated_files_are_rejected() {
    let file = golden();
    assert!(matches!(
        deep(&file[..100]),
        Err(Fpk3Error::Truncated { .. })
    ));
    assert!(matches!(
        deep(&file[..50_000]),
        Err(Fpk3Error::FileSizeMismatch { .. })
    ));
    assert!(matches!(
        deep(&file[..file.len() - PAGE]),
        Err(Fpk3Error::FileSizeMismatch { .. })
    ));
}

#[test]
fn overflowing_offsets_are_rejected() {
    // A stored_len near u64::MAX overflows the extent computation.
    let mut file = golden();
    let entry = directory_entry(&file, 10);
    put_u64(&mut file, entry + 16, u64::MAX - 10);
    reseal_directory(&mut file);
    assert!(matches!(deep(&file), Err(Fpk3Error::Overflow { .. })));

    // An offset near u64::MAX is not where the segment must start.
    let mut file = golden();
    let entry = directory_entry(&file, 10);
    put_u64(&mut file, entry + 8, u64::MAX - 4095);
    reseal_directory(&mut file);
    assert!(matches!(
        deep(&file),
        Err(Fpk3Error::InvalidDirectory { .. })
    ));

    // A block stored_offset near u64::MAX.
    let result = mutated(|file| {
        let start = segment(file, 50, None).start;
        put_u64(file, start + 8, u64::MAX - 1);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidBlock {
            segment: "PAYLOADS",
            ..
        })
    ));

    // A STRINGS offset of u64::MAX.
    let result = mutated(|file| {
        let start = segment(file, 10, None).start;
        put_u64(file, start + 16, u64::MAX);
    });
    assert!(result.is_err());

    // A block_count of u64::MAX.
    let result = mutated(|file| {
        let start = segment(file, 50, None).start;
        put_u64(file, start, u64::MAX);
    });
    assert!(matches!(
        result,
        Err(Fpk3Error::InvalidBlock {
            segment: "PAYLOADS",
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// No-panic sweep.
// ---------------------------------------------------------------------------

#[test]
fn no_panic_on_flipped_or_truncated_bytes() {
    let file = golden();
    // Every header and directory byte, then every 127th byte after it. The
    // digest chain rejects most of these early.
    let positions = (0..PAGE).chain((PAGE..file.len()).step_by(127));
    for position in positions {
        let mut copy = file.clone();
        copy[position] ^= 0xFF;
        assert!(deep(&copy).is_err(), "flipped byte {position} was accepted");
    }
    for length in (0..=512).chain((512..file.len()).step_by(509)) {
        assert!(deep(&file[..length]).is_err());
    }
}

/// Recompute the digest of the page holding `position`, `PAGE_DIGESTS`'
/// extent digest and the header, after a change inside one segment page.
fn reseal_page(file: &mut [u8], entries: &[Entry], position: usize) {
    let table = entries
        .iter()
        .find(|entry| entry.segment_type == 2)
        .unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.offset <= position && position < entry.offset + entry.stored_len)
        .unwrap();
    if entry.segment_type != 2 {
        let page = (position - entry.offset) / PAGE;
        let start = entry.offset + page * PAGE;
        let digest = sha256(&file[start..start + PAGE]);
        let row = table.offset + 32 * (entry.first_page + page);
        file[row..row + 32].copy_from_slice(&digest);
    }
    let extent = sha256(&file[table.offset..table.offset + round_up(table.stored_len)]);
    file[72..104].copy_from_slice(&extent);
}

#[test]
fn no_panic_on_resealed_mutations_of_segment_bytes() {
    let file = golden();
    let entries = directory(&file);
    let mut accepted = 0_usize;
    let mut rejected = 0_usize;
    for entry in &entries {
        // Every byte of the fixed-width tables and LISTS; every 5th byte of
        // the large pools, META and the compressed blocks.
        let (step, masks): (usize, &[u8]) = match entry.segment_type {
            1 | 10 | 11 | 50 => (5, &[0xFF]),
            2 => continue,
            _ => (1, &[0x01, 0xFF]),
        };
        for position in (entry.offset..entry.offset + entry.stored_len).step_by(step) {
            for mask in masks {
                let mut copy = file.clone();
                copy[position] ^= mask;
                reseal_page(&mut copy, &entries, position);
                match deep(&copy) {
                    Ok(_) => accepted += 1,
                    Err(_) => rejected += 1,
                }
            }
        }
    }
    // Most single-byte changes break an invariant. Some leave a consistent
    // image (a META hex digit, a digest byte that keeps the
    // digest orders); only the equivalence check can reject those.
    assert!(
        rejected > accepted,
        "{accepted} accepted, {rejected} rejected"
    );
}

// ---------------------------------------------------------------------------
// Fuzzing seed corpus.
// ---------------------------------------------------------------------------

/// Seeds for `fuzz/fuzz_targets/fpk3_deep.rs`: the golden image plus one seed
/// per corruption class the spec names for the fuzzing corpus (FKB-PERF-04):
/// broken sort orders, out-of-range references, integer overflow,
/// compression bombs and truncated extents.
fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let resealed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut file = golden();
        change(&mut file);
        reseal(&mut file);
        file
    };
    let mut overflowing_stored_len = golden();
    let entry = directory_entry(&overflowing_stored_len, 10);
    put_u64(&mut overflowing_stored_len, entry + 16, u64::MAX - 10);
    reseal_directory(&mut overflowing_stored_len);
    let mut truncated_extent = golden();
    truncated_extent.truncate(truncated_extent.len() - PAGE);
    vec![
        ("golden.fpk3", golden()),
        (
            "unsorted-digests.fpk3",
            resealed(&|file| swap_rows(file, 11, 32, 0, 1)),
        ),
        (
            "out-of-range-reference.fpk3",
            resealed(&|file| {
                let at = segment(file, 20, None).start + 8;
                put_u32(file, at, 999);
            }),
        ),
        (
            "compression-bomb.fpk3",
            resealed(&|file| {
                let start = segment(file, 50, None).start;
                put_u32(file, start + 16, 16);
                put_u32(file, start + 20, 15 << 20);
            }),
        ),
        (
            "overflowing-block-offset.fpk3",
            resealed(&|file| {
                let start = segment(file, 50, None).start;
                put_u64(file, start + 8, u64::MAX - 1);
            }),
        ),
        (
            "overflowing-strings-offset.fpk3",
            resealed(&|file| {
                let start = segment(file, 10, None).start;
                put_u64(file, start + 16, u64::MAX);
            }),
        ),
        ("overflowing-stored-len.fpk3", overflowing_stored_len),
        ("truncated-extent.fpk3", truncated_extent),
    ]
}

#[test]
fn committed_fuzz_seeds_match_the_golden_builder() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/fpk3_deep");
    let seeds = fuzz_seeds();
    for (name, bytes) in &seeds {
        let result = deep(bytes);
        if *name == "golden.fpk3" {
            assert!(result.is_ok(), "{name}: {result:?}");
        } else {
            assert!(result.is_err(), "{name} must be rejected");
        }
    }
    if std::env::var_os("FPK3_UPDATE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &seeds {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
    let mut committed: Vec<String> = std::fs::read_dir(&directory)
        .expect("run with FPK3_UPDATE_FUZZ_SEEDS=1 to create the seeds")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    committed.sort();
    let mut expected: Vec<String> = seeds.iter().map(|(name, _)| (*name).to_owned()).collect();
    expected.sort();
    assert_eq!(
        committed, expected,
        "fuzz seed files differ from the builder"
    );
    for (name, bytes) in &seeds {
        assert!(
            std::fs::read(directory.join(name)).unwrap() == *bytes,
            "{name} is stale; rerun with FPK3_UPDATE_FUZZ_SEEDS=1"
        );
    }
}
