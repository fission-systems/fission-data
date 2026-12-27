//! A `test` attestation of a function implementation, a pattern rule or a
//! runtime record rests on an executed check of that record. Without a passing
//! result the record is unverified, and so blocked.

use std::collections::{BTreeMap, BTreeSet};

use fission_data::kb::common::sha256_hex;
use fission_data::kb::envelope::Provenance;
use fission_data::kb::provenance::{make_attestation, make_evidence, Approval};
use fission_data::kb::self_identification::{unconfused, Lookup};
use fission_data::kb::zlib::{build_zlib, rulesets};
use fission_data::value::Value;

use crate::common::Repo;
use crate::support::{
    committed, member, member_mut, rejects, repository_root, rows, set, text, value,
};

/// The record kinds that need a check, and its name.
const CHECKS: [(&str, &str, &str); 12] = [
    ("function", "implementation", "function-self-identification"),
    ("function", "definition", "function-signature-check"),
    ("function", "instance", "function-signature-check"),
    ("pattern", "rule", "pattern-match"),
    ("runtime", "plan", "runtime-contract-replay"),
    ("runtime", "observation", "runtime-contract-replay"),
    ("type", "layout", "type-layout-probe"),
    ("type", "structural", "type-structural-check"),
    ("compiler", "compiler", "compiler-pin-check"),
    ("compiler", "build", "compiler-pin-check"),
    ("library", "package", "library-source-check"),
    ("symbol", "symbol", "symbol-extraction-check"),
];

const SELF_IDENTIFICATION: &str = "fixtures/phase1/checks/function_self_identification.json";
const LAYOUT_PROBES: &str = "fixtures/phase1/checks/type_layout_probes.json";
const PATTERN: &str = "fixtures/phase1/pattern/pattern_fixture.raw.json";
const COMMENT: &str = "fixtures/phase1/pattern/toolchain_comment.raw.json";
const REPLAY: &str = "fixtures/phase1/observations/zlib_compress_roundtrip.O2.replay.json";

fn check_of(record: &Value) -> Option<&'static str> {
    CHECKS
        .into_iter()
        .find(|(domain, kind, _)| {
            text(record, &["domain"]) == *domain && text(record, &["record_kind"]) == *kind
        })
        .map(|(_, _, check)| check)
}

fn tested(record: &Value) -> bool {
    member(record, &["trust", "scopes"])
        .items()
        .unwrap()
        .iter()
        .any(|scope| text(scope, &["verification"]) == "tested")
}

#[test]
fn a_committed_record_is_tested_only_with_a_passing_result_of_its_check() {
    let mut checked = BTreeMap::new();
    for shard in &committed().shards {
        let shard = shard.shard();
        let provenance: BTreeMap<&str, &Value> = shard
            .evidence
            .iter()
            .map(|row| (text(row, &["id"]), row))
            .collect();
        for record in &shard.records {
            let Some(check) = check_of(record) else {
                continue;
            };
            let attestations = member(record, &["attestation_refs"]).items().unwrap();
            assert_eq!(tested(record), !attestations.is_empty());
            for attestation in &attestations {
                let attestation = provenance[attestation.as_str().unwrap()];
                let results: Vec<&Value> = member(attestation, &["evidence_refs"])
                    .items()
                    .unwrap()
                    .iter()
                    .filter_map(|reference| provenance.get(reference.as_str().unwrap()).copied())
                    .filter(|evidence| text(evidence, &["kind"]) == "test-result")
                    .collect();
                assert_eq!(results.len(), 1, "{}", text(record, &["entity_id"]));
                let payload = member(results[0], &["payload"]);
                assert_eq!(text(payload, &["check"]), check);
                assert_eq!(text(payload, &["result"]), "pass");
                assert_eq!(
                    text(payload, &["claim_sha256"]),
                    text(record, &["claim_sha256"])
                );
                let inputs = payload.items_of("inputs").unwrap();
                assert!(!inputs.is_empty(), "{}", text(record, &["entity_id"]));
                for input in &inputs {
                    let path = text(input, &["path"]);
                    let data = std::fs::read(repository_root().join(path)).unwrap();
                    assert_eq!(sha256_hex(&data), text(input, &["sha256"]), "{path}");
                }
                *checked.entry(check).or_insert(0) += 1;
            }
        }
    }
    assert_eq!(checked.len(), 9, "{checked:?}");
}

#[test]
fn records_without_an_executed_check_are_unverified_and_unattested() {
    for shard in &committed().shards {
        let shard = shard.shard();
        for record in &shard.records {
            if check_of(record).is_some() {
                continue;
            }
            let id = text(record, &["entity_id"]);
            assert!(
                member(record, &["attestation_refs"])
                    .items()
                    .unwrap()
                    .is_empty(),
                "{id}: a record without an executed check has a test attestation"
            );
            assert!(!tested(record), "{id}");
            for scope in member(record, &["trust", "scopes"]).items().unwrap() {
                assert_eq!(text(&scope, &["verification"]), "unverified", "{id}");
                assert_eq!(text(&scope, &["consumer_policy"]), "blocked", "{id}");
            }
        }
    }
}

#[test]
fn a_test_attestation_needs_a_passing_result_of_the_check_of_its_record() {
    let committed = committed();
    let shard = committed.shards[1].shard();
    let record = shard
        .records
        .iter()
        .find(|record| check_of(record) == Some("runtime-contract-replay"))
        .unwrap();
    let claim = text(record, &["claim_sha256"]);
    let other = "0".repeat(64);
    let author = value(
        r#"{"authority_id": "fkb-zlib-runtime-fixture", "name": "fkb-zlib-runtime-fixture",
            "kind": "tool", "independent": true}"#,
    );
    // The error of verifying the record with one attestation that cites its
    // evidence and `result`: a check, its outcome, its claim and its inputs.
    let verify = |result: Option<(&str, &str, &str, &str)>| {
        let mut evidence: Vec<Value> = shard
            .evidence
            .iter()
            .filter(|row| text(row, &["id"]).starts_with("evidence:"))
            .cloned()
            .collect();
        let mut refs: Vec<String> = member(record, &["evidence_refs"])
            .items()
            .unwrap()
            .iter()
            .map(|reference| reference.as_str().unwrap().to_owned())
            .collect();
        if let Some((check, result, claim, inputs)) = result {
            let mut payload = value(r#"{"subject": "a record", "detail": {}}"#);
            set(&mut payload, "inputs", value(inputs));
            set(&mut payload, "check", Value::str(check));
            set(&mut payload, "result", Value::str(result));
            set(&mut payload, "claim_sha256", Value::str(claim));
            let result = make_evidence("test-result", &payload).unwrap();
            refs.push(text(&result, &["id"]).to_owned());
            evidence.push(result);
        }
        refs.sort();
        let attestation = make_attestation(
            "test",
            claim,
            &rulesets(),
            member(record, &["applicability"]),
            &Approval::new(&author, &refs),
        )
        .unwrap();
        committed
            .validators
            .rules
            .validate_record_against_provenance(
                record,
                &Provenance {
                    evidence_records: &evidence,
                    attestations: std::slice::from_ref(&attestation),
                    authority_registry: &committed.validators.authority,
                    rulesets: &rulesets(),
                    conflicts_by_claim: None,
                    claim_authors: None,
                },
            )
    };
    let needed = "has to cite a passing runtime-contract-replay result";
    rejects(verify(None), needed);
    let file = format!(r#"[{{"path": "a/capture.json", "sha256": "{other}"}}]"#);
    rejects(
        verify(Some(("pattern-match", "pass", claim, &file))),
        needed,
    );
    rejects(
        verify(Some(("runtime-contract-replay", "fail", claim, &file))),
        "cites a test result that did not pass",
    );
    rejects(
        verify(Some(("runtime-contract-replay", "pass", &other, &file))),
        "cites the test result of another claim",
    );
    // A result that names no file with its digest rests on nothing that can be
    // checked.
    for inputs in [
        "[]",
        r#""a/capture.json""#,
        r#"[{"path": "a/capture.json"}]"#,
        r#"[{"path": "a/capture.json", "sha256": "0"}]"#,
    ] {
        rejects(
            verify(Some(("runtime-contract-replay", "pass", claim, inputs))),
            needed,
        );
    }
    // With its file the result is accepted: what is left to differ is the trust
    // of the record, which names the attestation it was built with.
    rejects(
        verify(Some(("runtime-contract-replay", "pass", claim, &file))),
        "trust does not match",
    );
}

#[test]
fn bytes_that_give_another_name_or_none_confuse_every_candidate() {
    let lookup = |id: &str, found: &[(&str, &str)]| Lookup {
        id: id.to_owned(),
        name: found
            .iter()
            .find(|(found, _)| *found == id)
            .map_or_else(|| id.to_owned(), |(_, name)| (*name).to_owned()),
        found: found
            .iter()
            .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()))
            .collect(),
    };
    let lookups = [
        lookup("alone", &[("alone", "a")]),
        lookup("one", &[("one", "one"), ("other", "other")]),
        lookup("other", &[("other", "other")]),
        lookup("short", &[]),
        lookup("twice-o0", &[("twice-o0", "twice"), ("twice-o2", "twice")]),
        lookup("twice-o2", &[("twice-o2", "twice")]),
    ];
    assert_eq!(
        unconfused(&lookups),
        BTreeSet::from(["alone", "twice-o0", "twice-o2"])
    );
}

/// The rows of one table of the O2 dataset built from a copy of the inputs that
/// `change` edited, and the evidence of that build.
fn build_after(change: impl FnOnce(&Repo), table: &str) -> Vec<Value> {
    let repo = Repo::copy();
    change(&repo);
    let out = tempfile::tempdir().unwrap();
    let directory = out.path().join("O2");
    build_zlib(repo.root(), &directory, "O2").unwrap();
    rows(&directory.join(format!("{table}.jsonl")))
}

/// The entity ids of the records of `kind`, by whether they are tested.
fn by_outcome(records: &[Value], kind: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let (yes, no): (Vec<&Value>, Vec<&Value>) = records
        .iter()
        .filter(|record| text(record, &["record_kind"]) == kind)
        .partition(|record| tested(record));
    let ids = |records: Vec<&Value>| {
        records
            .into_iter()
            .map(|record| text(record, &["entity_id"]).to_owned())
            .collect()
    };
    (ids(yes), ids(no))
}

/// The first implementation of the O2 build that passes the committed check.
fn a_passing_implementation() -> String {
    let records = &committed().shards[1].shard().rows_by_domain["function"];
    by_outcome(records, "implementation")
        .0
        .into_iter()
        .next()
        .unwrap()
}

#[test]
fn an_implementation_without_a_self_identification_result_is_unverified() {
    let records = build_after(|repo| repo.remove(SELF_IDENTIFICATION), "functions");
    let (tested, unverified) = by_outcome(&records, "implementation");
    assert_eq!(tested, BTreeSet::new());
    assert_eq!(unverified.len(), 130);
    // Function definitions are checked by `function-signature-check`,
    // independent of `function_self_identification.json`.
    let (tested_definitions, unverified_definitions) = by_outcome(&records, "definition");
    assert_eq!(tested_definitions.len(), 130);
    assert_eq!(unverified_definitions, BTreeSet::new());
}

/// The layout record of the O2 type `name`.
fn o2_layout(name: &str) -> String {
    let records = &committed().shards[1].shard().rows_by_domain["type"];
    records
        .iter()
        .find(|record| {
            text(record, &["record_kind"]) == "layout"
                && text(record, &["payload", "names", "0"]) == name
        })
        .unwrap_or_else(|| panic!("no O2 layout of {name}"))
        .get("entity_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_type_layout_without_a_probe_result_is_unverified() {
    let records = build_after(|repo| repo.remove(LAYOUT_PROBES), "types");
    let (tested, unverified) = by_outcome(&records, "layout");
    assert_eq!(tested, BTreeSet::new());
    assert_eq!(unverified.len(), 178);
    let (tested_structural, unverified_structural) = by_outcome(&records, "structural");
    assert_eq!(tested_structural, BTreeSet::new());
    assert_eq!(unverified_structural.len(), 178);
}

#[test]
fn a_failed_or_stale_layout_probe_leaves_that_layout_unverified() {
    let chosen = o2_layout("z_stream_s");
    let before = by_outcome(
        &committed().shards[1].shard().rows_by_domain["type"],
        "layout",
    );
    assert!(before.0.contains(&chosen));
    assert_eq!(before.0.len(), 178);
    for (key, changed) in [
        ("result", "fail".to_owned()),
        // A result of the claim the record had before.
        ("claim_sha256", "0".repeat(64)),
    ] {
        let records = build_after(
            |repo| {
                repo.edit_json(LAYOUT_PROBES, |document| {
                    let layouts = document.get_mut("layouts").unwrap();
                    set(
                        member_mut(layouts, &[&chosen]),
                        key,
                        Value::Str(changed.clone()),
                    );
                });
            },
            "types",
        );
        let (tested, unverified) = by_outcome(&records, "layout");
        assert!(unverified.contains(&chosen), "{key}");
        let mut expected = before.0.clone();
        expected.remove(&chosen);
        assert_eq!(tested, expected, "{key}");
        assert_eq!(unverified.len(), 1, "{key}");
    }
}

#[test]
fn layout_probe_results_that_leave_a_build_out_are_refused() {
    for left_out in ["/O0/", "/Os/"] {
        let repo = Repo::copy();
        repo.edit_json(LAYOUT_PROBES, |document| {
            let Some(Value::List(inputs)) = document.get_mut("inputs") else {
                panic!("no inputs");
            };
            let count = inputs.len();
            inputs.retain(|input| !text(input, &["path"]).contains(left_out));
            assert_eq!(inputs.len(), count - 1);
        });
        let out = tempfile::tempdir().unwrap();
        rejects(
            build_zlib(repo.root(), &out.path().join("O2"), "O2"),
            "does not hold the layout probes of",
        );
    }
}

#[test]
fn a_failed_or_stale_self_identification_leaves_that_function_unverified() {
    let records = &committed().shards[1].shard().rows_by_domain["function"];
    let before = by_outcome(records, "implementation");
    let chosen = a_passing_implementation();
    for (key, changed) in [
        ("result", "fail".to_owned()),
        // A result of the claim the record had before.
        ("claim_sha256", "0".repeat(64)),
    ] {
        let records = build_after(
            |repo| {
                repo.edit_json(SELF_IDENTIFICATION, |document| {
                    let implementations = document.get_mut("implementations").unwrap();
                    set(
                        member_mut(implementations, &[&chosen]),
                        key,
                        Value::Str(changed.clone()),
                    );
                });
            },
            "functions",
        );
        let (tested, unverified) = by_outcome(&records, "implementation");
        assert!(unverified.contains(&chosen), "{key}");
        let mut expected = before.0.clone();
        expected.remove(&chosen);
        assert_eq!(tested, expected, "{key}");
    }
}

/// The lookups have to run against every build: a name that one build alone
/// cannot confuse may be confused by the bytes of another.
#[test]
fn self_identification_results_that_leave_a_build_out_are_refused() {
    for left_out in ["/O0/", "/Os/"] {
        let repo = Repo::copy();
        repo.edit_json(SELF_IDENTIFICATION, |document| {
            let Some(Value::List(inputs)) = document.get_mut("inputs") else {
                panic!("no inputs");
            };
            let count = inputs.len();
            inputs.retain(|input| !text(input, &["path"]).contains(left_out));
            assert_eq!(inputs.len(), count - 1);
        });
        let out = tempfile::tempdir().unwrap();
        rejects(
            build_zlib(repo.root(), &out.path().join("O2"), "O2"),
            "does not hold the self-identification results of",
        );
    }
}

/// What a built rule says: whether it is tested, and whether it matched what
/// it must and what it must not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    tested: bool,
    positive_match: bool,
    negative_match: bool,
}

const PASSED: Rule = Rule {
    tested: true,
    positive_match: true,
    negative_match: false,
};

/// Unverified, although its own two matches are as they should be.
const FAILED_ELSEWHERE: Rule = Rule {
    tested: false,
    ..PASSED
};

const MISSED: Rule = Rule {
    tested: false,
    positive_match: false,
    negative_match: false,
};

const MATCHED_THE_NEGATIVE: Rule = Rule {
    tested: false,
    positive_match: true,
    negative_match: true,
};

/// The function-start rule and the toolchain rule.
fn rules_after(change: impl FnOnce(&Repo)) -> [Rule; 2] {
    let records = build_after(change, "patterns");
    ["function-start", "toolchain-metadata"].map(|kind| {
        let record = records
            .iter()
            .find(|record| text(record, &["payload", "pattern_kind"]) == kind)
            .unwrap();
        let matched = |key: &str| *member(record, &["payload", key]) == Value::Bool(true);
        Rule {
            tested: tested(record),
            positive_match: matched("positive_match"),
            negative_match: matched("negative_match"),
        }
    })
}

/// Edits the JSON file `file` of a copy of the inputs.
fn edit<'a>(file: &'a str, change: impl FnOnce(&mut Value) + 'a) -> impl FnOnce(&Repo) + 'a {
    move |repo| {
        let mut document = value(&repo.read(file));
        change(&mut document);
        repo.write(
            file,
            fission_data::json::indented(&document).unwrap() + "\n",
        );
    }
}

/// The function starts of one program of the pattern capture.
fn starts<'a>(document: &'a mut Value, program: &str) -> &'a mut Vec<Value> {
    match member_mut(document, &[program, "function_starts"]) {
        Value::List(starts) => starts,
        other => panic!("{}", other.repr()),
    }
}

/// Sets the first bytes of the function `name` in one program of the capture.
fn start_of(document: &mut Value, program: &str, name: &str, bytes: &str) {
    let mut found = false;
    for start in starts(document, program) {
        if text(start, &["name"]) == name {
            set(start, "bytes_hex", Value::str(bytes));
            found = true;
        }
    }
    assert!(found, "{program} has no {name}");
}

/// The start of the target as a capture holds it; the rule is its first four
/// bytes.
const PREFIX_BYTES: &str = "8d447f07c3662e0f";

#[test]
fn a_function_start_rule_that_fails_its_check_is_unverified() {
    assert_eq!(rules_after(|_| {}), [PASSED, PASSED]);
    let elsewhere = value(&format!(
        r#"{{"name": "elsewhere", "bytes_hex": "{PREFIX_BYTES}"}}"#
    ));
    // The target no longer starts with the rule in the linked program.
    let missed = edit(PATTERN, |document| {
        start_of(
            document,
            "linked",
            "phase1_pattern_target",
            "0000000000000000",
        );
    });
    assert_eq!(rules_after(missed), [MISSED, PASSED]);
    // Another function of the linked program starts with it too.
    let twice = edit(PATTERN, |document| {
        starts(document, "linked").push(elsewhere.clone());
    });
    assert_eq!(rules_after(twice), [FAILED_ELSEWHERE, PASSED]);
    // A function of the other toolchain's program starts with it.
    let foreign = edit(PATTERN, |document| {
        starts(document, "other_toolchain").push(elsewhere.clone());
    });
    assert_eq!(rules_after(foreign), [FAILED_ELSEWHERE, PASSED]);
    // Nothing was shown about another toolchain if its program has no function.
    let empty = edit(PATTERN, |document| {
        starts(document, "other_toolchain").clear();
    });
    assert_eq!(rules_after(empty), [FAILED_ELSEWHERE, PASSED]);
}

#[test]
fn a_function_start_rule_that_matches_its_negative_function_says_so() {
    // In the linked program.
    let linked = edit(PATTERN, |document| {
        start_of(document, "linked", "phase1_pattern_negative", PREFIX_BYTES);
    });
    assert_eq!(rules_after(linked), [MATCHED_THE_NEGATIVE, PASSED]);
    // In the object the rule is taken from.
    let object = edit(PATTERN, |document| {
        set(
            member_mut(document, &["functions", "phase1_pattern_negative"]),
            "bytes_hex",
            Value::str(PREFIX_BYTES),
        );
    });
    assert_eq!(rules_after(object), [MATCHED_THE_NEGATIVE, PASSED]);
}

#[test]
fn a_toolchain_rule_that_fails_its_check_is_unverified() {
    // "GCC: (GNU) 13.3.0", which the rule looks for.
    let same = edit(COMMENT, |document| {
        let positive = value(r#""4743433a2028474e55292031332e332e3000""#);
        set(member_mut(document, &["negative"]), "comment_hex", positive);
    });
    assert_eq!(rules_after(same), [PASSED, MATCHED_THE_NEGATIVE]);
    // A negative without a .comment section shows nothing about another
    // toolchain.
    let empty = edit(COMMENT, |document| {
        set(
            member_mut(document, &["negative"]),
            "comment_hex",
            Value::str(""),
        );
    });
    assert_eq!(rules_after(empty), [PASSED, FAILED_ELSEWHERE]);
    // One build of the pinned toolchain does not carry the string.
    let without = edit(COMMENT, |document| {
        set(
            member_mut(document, &["positive", "Os"]),
            "comment_hex",
            Value::str("00"),
        );
    });
    assert_eq!(rules_after(without), [PASSED, MISSED]);
}

#[test]
fn a_pattern_capture_of_the_wrong_toolchain_is_refused() {
    let comment = value(&Repo::copy().read(COMMENT));
    let pinned = text(&comment, &["image"]);
    let other = text(&comment, &["negative", "image"]);
    assert_ne!(pinned, other);
    // The image of one program, replaced by that of the other toolchain.
    for (file, anchor, old, new) in [
        (COMMENT, "\"image\"", pinned, other),
        (COMMENT, "\"negative\"", other, pinned),
        (PATTERN, "\"linked\"", pinned, other),
        (PATTERN, "\"other_toolchain\"", other, pinned),
    ] {
        let repo = Repo::copy();
        repo.replace_after(file, anchor, old, new);
        let out = tempfile::tempdir().unwrap();
        rejects(
            build_zlib(repo.root(), &out.path().join("O2"), "O2"),
            "is not a capture of",
        );
    }
}

#[test]
fn a_runtime_record_without_a_matching_replay_is_unverified() {
    let outcome = |change: &dyn Fn(&Repo)| {
        let records = build_after(|repo| change(repo), "runtime");
        records.iter().map(tested).collect::<Vec<_>>()
    };
    assert_eq!(outcome(&|_| {}), [true, true]);
    assert_eq!(outcome(&|repo| repo.remove(REPLAY)), [false, false]);
    for (old, new) in [
        ("compressed=35", "compressed=36"),
        ("\"exit_code\": 0", "\"exit_code\": 1"),
        ("\"stderr\": \"\"", "\"stderr\": \"warning: something\\n\""),
    ] {
        let changed = outcome(&|repo| repo.replace(REPLAY, old, new));
        assert_eq!(changed, [false, false], "{new}");
    }
}
