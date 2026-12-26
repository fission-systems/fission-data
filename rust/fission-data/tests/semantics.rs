//! The SemanticDB rules, on a small repository with its own pinned source
//! archive.

mod common;

use std::fs;

use common::semantic::{
    annotation, cited_sha256, zlib_version_fact, Fixture, DEFLATE_INIT, DEFLATE_INIT_, REQUEST,
    UNRESOLVED_MACRO, ZLIB_H, ZLIB_VERSION, ZUTIL_C,
};
use common::{assert_clean, assert_rejected, repository_root};
use fission_data::fpk::{inspect_bytes, read_zlib_row_records};
use fission_data::json::{canonical, parse};
use fission_data::semantic_build::{render_outputs, render_review_request};
use fission_data::value::Value;

#[test]
fn a_clean_repository_has_no_errors() {
    let fixture = Fixture::new();
    assert_clean(&fixture.check());
    assert_clean(&fixture.check_sources());
}

#[test]
fn tampered_records_are_detected() {
    let fixture = Fixture::new();
    let path = "databases/semantics/zlib/1.3.1/semantics.jsonl";
    let mut data = fs::read(fixture.repo.path(path)).unwrap();
    data[10] ^= 0x01;
    fixture.repo.write(path, data);
    assert_rejected(&fixture.check(), &["differs from rebuild"]);
}

#[test]
fn a_stale_catalog_is_detected() {
    let fixture = Fixture::new();
    fixture
        .repo
        .replace(DEFLATE_INIT_, "compression.configure", "uncategorized");
    let dataset = fixture.build();
    for (name, data) in render_outputs(&dataset.records, &dataset.stats).unwrap() {
        fixture
            .repo
            .write(&format!("databases/semantics/zlib/1.3.1/{name}"), data);
    }
    assert_rejected(
        &fixture.check(),
        &["catalog/semantics.toml: differs from regenerated catalog"],
    );
}

#[test]
fn citations_must_match_the_pinned_source() {
    let fixture = Fixture::new();
    fixture
        .repo
        .replace(ZLIB_VERSION, &cited_sha256(ZUTIL_C, 2, 4), &"f".repeat(64));
    fixture.regenerate();
    assert_clean(&fixture.check());
    assert_rejected(
        &fixture.check_sources(),
        &["evidence zutil.c:2-4 does not match pinned source"],
    );

    let fixture = Fixture::new();
    fixture
        .repo
        .replace(ZLIB_VERSION, "line_end = 4", "line_end = 40");
    fixture.regenerate();
    assert_rejected(
        &fixture.check_sources(),
        &["evidence zutil.c:2-40 does not match pinned source"],
    );
}

#[test]
fn the_public_api_must_match_the_pinned_header() {
    let fixture = Fixture::new();
    fixture.repin(&format!("{ZLIB_H}ZEXTERN int ZEXPORT extra(void);\n"));
    assert_rejected(
        &fixture.check_sources(),
        &["public API differs from pinned zlib.h: missing annotations ['extra'], not declared []"],
    );
}

#[test]
fn named_constants_must_match_the_pinned_header() {
    let fixture = Fixture::new();
    fixture.repin(&ZLIB_H.replace("Z_DEFLATED   8", "Z_DEFLATED   9"));
    assert_rejected(
        &fixture.check_sources(),
        &["named constant Z_DEFLATED does not match pinned zlib.h"],
    );
}

#[test]
fn the_pinned_archive_is_verified() {
    let fixture = Fixture::new();
    let path = "upstream/inputs/zlib-1.3.1.tar.gz";
    let mut data = fs::read(fixture.repo.path(path)).unwrap();
    data.push(0);
    fixture.repo.write(path, data);
    assert_rejected(
        &fixture.check_sources(),
        &["does not match pinned archive digest"],
    );

    fixture.repo.remove(path);
    assert_rejected(
        &fixture.check_sources(),
        &[
            "cannot read pinned sources: missing ",
            "run cargo xtask fetch-sources first",
        ],
    );
}

#[test]
fn stale_review_requests_are_detected() {
    let fixture = Fixture::new();
    fixture.write_review_request();
    assert_clean(&fixture.check());

    fixture.repo.replace(
        ZLIB_VERSION,
        "value = \"static_string\"",
        "value = \"pointer\"",
    );
    fixture.regenerate();
    assert_rejected(&fixture.check(), &["stale review request"]);
}

#[test]
fn a_review_request_lists_the_fact_hashes() {
    let fixture = Fixture::new();
    fixture.write_review_request();
    let request = fixture.repo.read(REQUEST);
    let records = fixture.build().records;
    let record = records
        .iter()
        .find(|record| record.at("symbol").unwrap().to_string() == "zlibVersion")
        .unwrap();
    for fact in record.items_of("facts").unwrap() {
        assert!(request.contains(&fact.at("fact_sha256").unwrap().to_string()));
    }
    assert!(request.contains("<!-- functions: zlibVersion -->"));
    assert!(request.contains("review_id = \"zlib-1.3.1-r1-<reviewer-slug>\""));
    assert_eq!(
        request.matches("[[entry]]").count(),
        record.items_of("facts").unwrap().len()
    );
    assert_eq!(
        render_review_request(&records, &["zlibVersion".to_owned()], "r1").unwrap(),
        Some(request)
    );
    assert_eq!(
        render_review_request(&records, &["nope".to_owned()], "r1").unwrap(),
        None
    );
}

fn record<'a>(records: &'a [Value], symbol: &str) -> &'a Value {
    records
        .iter()
        .find(|record| record.at("symbol").unwrap().to_string() == symbol)
        .unwrap()
}

fn json(text: &str) -> Value {
    parse(text).unwrap()
}

#[test]
fn a_clean_build_resolves_what_functiondb_has() {
    let dataset = Fixture::new().build();
    assert_eq!(dataset.errors, Vec::<String>::new());
    let symbols: Vec<String> = dataset
        .records
        .iter()
        .map(|record| record.at("symbol").unwrap().to_string())
        .collect();
    assert_eq!(symbols, ["deflateInit", "deflateInit_", "zlibVersion"]);
    assert_eq!(*dataset.stats.at("api_entries").unwrap(), Value::Int(3));
    assert_eq!(*dataset.stats.at("resolved").unwrap(), Value::Int(2));
    assert_eq!(
        *dataset.stats.at("unresolved").unwrap(),
        json(r#"{"macro": 1, "platform_specific": 0, "not_in_functiondb": 0}"#)
    );

    let resolved = record(&dataset.records, "zlibVersion");
    assert_eq!(
        resolved.at("semantic_id").unwrap().to_string(),
        "semantic:zlib:1.3.1:zlibVersion"
    );
    assert_eq!(
        *resolved.at("references").unwrap(),
        json(
            r#"{"resolution": "resolved",
                "function_ids": ["function:zlib:1.3.1:linux-x86_64:zutil.o:zlibVersion"],
                "prototype_ids": ["type:zlib:1.3.1:linux-x86_64:prototype:zlibVersion"]}"#
        )
    );
    assert_eq!(
        *resolved.at("library").unwrap(),
        json(r#"{"name": "zlib", "version": "1.3.1", "license": "Zlib"}"#)
    );
    let fact = resolved.items_of("facts").unwrap().remove(0);
    assert_eq!(
        fact.at("fact_id").unwrap().to_string(),
        "semantic:zlib:1.3.1:zlibVersion#return.kind"
    );
    assert!(fact.at("condition").unwrap().is_none());
    let status = fact.at("verification").unwrap().at("status").unwrap();
    assert_eq!(*status, Value::str("unverified"));
    assert_eq!(*fact.at("analysis_use").unwrap(), Value::str("blocked"));

    assert_eq!(
        *record(&dataset.records, "deflateInit")
            .at("references")
            .unwrap(),
        json(
            r#"{"resolution": "unresolved", "function_ids": [], "prototype_ids": [],
                "unresolved_reason": "macro", "macro_target": "deflateInit_"}"#
        )
    );
}

#[test]
fn missing_predicates_are_not_synthesized() {
    let dataset = Fixture::new().build();
    let facts = |symbol| {
        record(&dataset.records, symbol)
            .items_of("facts")
            .unwrap()
            .len()
    };
    assert_eq!((facts("zlibVersion"), facts("deflateInit_")), (1, 0));
    let stat = |key| dataset.stats.at(key).unwrap().clone();
    assert_eq!(stat("records_with_facts"), Value::Int(1));
    assert_eq!(stat("unknown_rate"), Value::Float(0.9));
    assert_eq!(stat("conflict_rate"), Value::Float(0.0));
    assert_eq!(
        stat("coverage"),
        json(
            r#"{"reference_resolution_rate": 0.666667, "fact_authoring_rate": 0.333333,
                "reviewed_record_rate": 0.0, "verified_fact_rate": 0.0, "usable_fact_rate": 0.0}"#
        )
    );
}

#[test]
fn outputs_are_deterministic_and_canonical() {
    let fixture = Fixture::new();
    let render = || {
        let dataset = fixture.build();
        render_outputs(&dataset.records, &dataset.stats).unwrap()
    };
    let outputs = render();
    assert_eq!(outputs, render());
    let [(_, jsonl), (_, fpk), _] = outputs;
    assert_eq!(inspect_bytes(&fpk).unwrap().kind, 22);
    let jsonl = String::from_utf8(jsonl).unwrap();
    let records: Vec<Value> = jsonl.lines().map(json).collect();
    let symbols: Vec<String> = records
        .iter()
        .map(|record| record.at("symbol").unwrap().to_string())
        .collect();
    assert_eq!(symbols, ["deflateInit", "deflateInit_", "zlibVersion"]);
    for (line, record) in jsonl.lines().zip(&records) {
        assert_eq!(line, canonical(record).unwrap());
    }
    let packed: Vec<String> = jsonl
        .lines()
        .zip(&records)
        .map(|(line, record)| format!("{}|{line}", record.at("semantic_id").unwrap()))
        .collect();
    assert_eq!(read_zlib_row_records(&fpk).unwrap(), packed);
}

/// The committed facts of `symbol` with `predicate`.
fn committed_facts(symbol: &str, predicate: &str) -> Vec<Value> {
    let path = repository_root().join("databases/semantics/zlib/1.3.1/semantics.jsonl");
    let records: Vec<Value> = fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(json)
        .collect();
    let facts: Vec<Value> = record(&records, symbol)
        .items_of("facts")
        .unwrap()
        .into_iter()
        .filter(|fact| fact.at("predicate").unwrap().to_string() == predicate)
        .collect();
    assert!(!facts.is_empty(), "{symbol} {predicate}");
    facts
}

/// Pins corpus facts whose unconditional form would overclaim: `x2nmodp` never
/// terminates for a negative `len2` (crc32.c:176-187), and `adler32_z` reads
/// `buf[0]` before its NULL check when `len == 1`.
#[test]
fn returns_normally_is_conditional_where_inputs_can_hang_or_fault() {
    for (symbol, atom) in [
        (
            "crc32_combine",
            r#"{"param": "len2", "op": "ge", "value": 0}"#,
        ),
        ("adler32", r#"{"param": "buf", "op": "not_null"}"#),
    ] {
        for fact in committed_facts(symbol, "properties.returns_normally") {
            assert_eq!(*fact.at("condition").unwrap(), json(atom), "{symbol}");
        }
    }
}

/// `compress2` and `uncompress2` dereference `destLen` first (compress.c:29,
/// uncompr.c:36); a NULL `destLen` faults before any write.
#[test]
fn must_access_through_a_nullable_pointer_requires_not_null() {
    for (symbol, predicate) in [
        ("compress", "memory.reads"),
        ("compress", "memory.writes"),
        ("uncompress", "memory.reads"),
    ] {
        let facts: Vec<Value> = committed_facts(symbol, predicate)
            .into_iter()
            .filter(|fact| {
                let target = fact.at("value").unwrap().at("target").unwrap();
                target.to_string() == "param:destLen"
            })
            .collect();
        assert!(!facts.is_empty(), "{symbol} {predicate}");
        for fact in facts {
            assert_eq!(
                *fact.at("condition").unwrap(),
                json(r#"{"param": "destLen", "op": "not_null"}"#),
                "{symbol}"
            );
        }
    }
}

#[test]
fn resolution_claims_must_agree_with_the_datasets() {
    let fixture = Fixture::new();
    fixture.repo.write(
        ZLIB_VERSION,
        annotation(
            "zlibVersion",
            "uncategorized",
            "\n[unresolved]\nreason = \"not_in_functiondb\"\n",
            false,
        ),
    );
    fixture.repo.write(
        "source/semantics/annotations/zlib/1.3.1/ghost.toml",
        annotation("ghost", "uncategorized", "", true),
    );
    assert_rejected(
        &fixture.check(),
        &[
            "zlibVersion.toml: zlibVersion declared unresolved but FunctionDB has",
            "ghost.toml: ghost has no FunctionDB match and no unresolved reason",
        ],
    );
}

#[test]
fn annotations_are_checked() {
    let fixture = Fixture::new();
    fixture
        .repo
        .replace(DEFLATE_INIT, "\"deflateInit_\"", "\"nope_\"");
    assert_rejected(
        &fixture.check(),
        &["macro_target 'nope_' is not in FunctionDB"],
    );

    let fixture = Fixture::new();
    fixture.repo.write(
        "source/semantics/annotations/zlib/1.3.1/other.toml",
        annotation("deflateInit_", "uncategorized", "", true),
    );
    assert_rejected(
        &fixture.check(),
        &["other.toml: file name must equal symbol 'deflateInit_'"],
    );

    let fixture = Fixture::new();
    fixture
        .repo
        .append(ZLIB_VERSION, "verification = { status = \"reviewed\" }\n");
    assert_rejected(&fixture.check(), &["zlibVersion.toml: ", "verification"]);

    let fixture = Fixture::new();
    fixture.repo.write(
        DEFLATE_INIT,
        annotation(
            "deflateInit",
            "uncategorized",
            &format!("{UNRESOLVED_MACRO}{}", zlib_version_fact()),
            false,
        ),
    );
    assert_rejected(
        &fixture.check(),
        &["deflateInit.toml: unresolved records must not carry facts"],
    );

    let fixture = Fixture::new();
    fixture.repo.append(ZLIB_VERSION, &zlib_version_fact());
    assert_rejected(&fixture.check(), &["zlibVersion.toml: duplicate fact id"]);

    let fixture = Fixture::new();
    fixture
        .repo
        .replace(ZLIB_VERSION, "\"static_string\"", "\"mystery\"");
    assert_rejected(
        &fixture.check(),
        &["zlibVersion.toml: fact[0]: return.kind value: "],
    );
}

fn review(record: &Value, decision: &str) -> String {
    let fact = record.items_of("facts").unwrap().remove(0);
    format!(
        "schema_version = 1\nreview_id = \"zlib-1.3.1-r1-alice\"\n\
         reviewer = {{ name = \"Alice\", kind = \"human\", affiliation = \"Example\" }}\n\
         independence = {{ authored_reviewed_facts = false, statement = \"Did not author.\" }}\n\
         date = \"2027-01-05\"\nmethod = \"source_review\"\nsource = \"zlib-1.3.1\"\n\
         annotation_commit = \"{}\"\n\n\
         [[entry]]\nfact_id = \"{}\"\nfact_sha256 = \"{}\"\ndecision = \"{decision}\"\n\
         comment = \"ok\"\n",
        "a".repeat(40),
        fact.at("fact_id").unwrap(),
        fact.at("fact_sha256").unwrap(),
    )
}

fn zlib_version(records: &[Value]) -> &Value {
    records
        .iter()
        .find(|record| record.at("symbol").unwrap().to_string() == "zlibVersion")
        .unwrap()
}

#[test]
fn reviews_are_checked_and_derive_the_status() {
    const REVIEW: &str = "source/semantics/reviews/zlib/1.3.1/zlib-1.3.1-r1-alice.toml";
    let fixture = Fixture::new();
    let approval = review(zlib_version(&fixture.build().records), "approve");
    fixture.repo.write(REVIEW, &approval);

    let dataset = fixture.build();
    assert_eq!(dataset.errors, Vec::<String>::new());
    let fact = zlib_version(&dataset.records)
        .items_of("facts")
        .unwrap()
        .remove(0);
    let status = fact.at("verification").unwrap().at("status").unwrap();
    assert_eq!(*status, Value::str("reviewed"));
    assert_eq!(*fact.at("analysis_use").unwrap(), Value::str("hint"));
    assert_eq!(*dataset.stats.at("reviews_total").unwrap(), Value::Int(1));
    let coverage = dataset.stats.at("coverage").unwrap();
    for (rate, expected) in [
        ("reviewed_record_rate", 0.333333),
        ("verified_fact_rate", 1.0),
        ("usable_fact_rate", 1.0),
    ] {
        assert_eq!(
            *coverage.at(rate).unwrap(),
            Value::Float(expected),
            "{rate}"
        );
    }

    // The committed outputs predate the review.
    assert_rejected(&fixture.check(), &["differs from rebuild"]);
    fixture.regenerate();
    assert_clean(&fixture.check());

    fixture
        .repo
        .replace(REVIEW, "kind = \"human\"", "kind = \"ai-assisted\"");
    assert_rejected(
        &fixture.check(),
        &["zlib-1.3.1-r1-alice: reviewer.kind must be 'human'"],
    );

    fixture.repo.write(
        REVIEW,
        approval.replace("zlib-1.3.1-r1-alice", "zlib-1.3.1-r1-bob"),
    );
    assert_rejected(
        &fixture.check(),
        &["zlib-1.3.1-r1-alice.toml: file name must equal review_id 'zlib-1.3.1-r1-bob'"],
    );
}
