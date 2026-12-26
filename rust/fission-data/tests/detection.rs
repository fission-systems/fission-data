//! The detection rules, their fixtures and the records and image that are
//! built from them.

mod common;

use std::collections::BTreeSet;

use common::{assert_clean, assert_rejected, repository_root, Repo};
use fission_data::detection::dataset::{self, DATASET_ROOT, IMAGE, REPORT};
use fission_data::json::{indented, parse};
use fission_data::value::Value;
use fission_data::{validate, Options};

const RULES: &str = "catalog/detection-rules.json";
const CASES: &str = "fixtures/detection/cases.toml";
const GCC: &str = "fixtures/detection/facts/gcc-14.4.0-c.stripped.json";

fn edit_json(repo: &Repo, path: &str, edit: impl FnOnce(&mut Value)) {
    let mut value = parse(&repo.read(path)).unwrap();
    edit(&mut value);
    repo.write(path, indented(&value).unwrap() + "\n");
}

fn entry<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    value.as_map_mut().unwrap().get_mut(key).unwrap()
}

fn set_text(value: &mut Value, key: &str, text: &str) {
    *entry(value, key) = Value::str(text);
}

/// Adds a section with strings to the facts of a fixture.
fn add_section(fixture: &mut Value, name: &str, strings: &[&str]) {
    let section = Value::table([
        ("name", Value::str(name)),
        (
            "strings",
            Value::List(strings.iter().map(|text| Value::str(*text)).collect()),
        ),
    ]);
    match entry(entry(fixture, "facts"), "sections") {
        Value::List(sections) => sections.push(section),
        other => panic!("sections are {}", other.repr()),
    }
}

#[track_caller]
fn assert_refused(repo: &Repo, expected: &[&str]) {
    let error = match dataset::build(repo.root()) {
        Ok(_) => panic!("built in spite of {expected:?}"),
        Err(error) => error.message,
    };
    for message in expected {
        assert!(error.contains(message), "{message:?} not in {error}");
    }
}

#[test]
fn the_committed_outputs_are_the_rebuild_of_the_rules_and_the_fixtures() {
    let differences = dataset::check(&repository_root()).unwrap();
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn every_rule_has_stripped_and_unstripped_positives_and_no_unknown_wrong_answer() {
    let built = dataset::build(&repository_root()).unwrap();
    let names: BTreeSet<&str> = built.rules.iter().map(|rule| rule.name.as_str()).collect();
    for name in ["clang", "gcc", "glibc", "go", "mingw-w64", "rustc"] {
        assert!(names.contains(name), "no rule reports {name}");
    }
    for rule in &built.rules {
        for binary in ["unstripped", "stripped"] {
            assert!(
                rule.positives
                    .iter()
                    .any(|fixture| fixture.split('.').any(|part| part == binary)),
                "{} has no {binary} positive",
                rule.id
            );
        }
        assert!(!rule.negatives.is_empty(), "{} has no negative", rule.id);
    }
}

#[test]
fn every_rule_is_tried_against_every_other_toolchain_of_its_format() {
    let built = dataset::build(&repository_root()).unwrap();
    let toolchains = || built.rules.iter().filter(|rule| !rule.library);
    for rule in toolchains() {
        for other in toolchains() {
            if other.format != rule.format || other.name == rule.name {
                continue;
            }
            assert!(
                other
                    .positives
                    .iter()
                    .any(|fixture| rule.negatives.contains(fixture)),
                "{} is not tried against {}",
                rule.id,
                other.name
            );
        }
    }
}

/// A wrong answer is added to the case list only on purpose. These are all of
/// them; every other rule holds for no binary that is not its own.
#[test]
fn the_false_positives_are_these_and_no_more() {
    let built = dataset::build(&repository_root()).unwrap();
    let wrong: BTreeSet<&str> = built
        .rules
        .iter()
        .flat_map(|rule| rule.false_positives.iter().map(String::as_str))
        .collect();
    assert_eq!(
        wrong,
        BTreeSet::from([
            "clang-20.1.8-fno-ident.stripped",
            "clang-20.1.8-fno-ident.unstripped",
            "mingw-12.0.0-gcc-decoy.stripped.exe",
            "mingw-12.0.0-gcc-decoy.unstripped.exe",
            "mingw-12.0.0-gcc-go-data.stripped.exe",
            "mingw-12.0.0-gcc-go-data.unstripped.exe",
        ])
    );
}

#[test]
fn the_report_lists_the_wrong_and_missing_answers_and_what_is_not_measured() {
    let built = dataset::build(&repository_root()).unwrap();
    let report = std::str::from_utf8(&built.files[REPORT]).unwrap();
    let section = |title: &str| {
        let from = report
            .find(title)
            .unwrap_or_else(|| panic!("no {title} in {report}"));
        let rest = &report[from + title.len()..];
        &rest[..rest.find("\n## ").unwrap_or(rest.len())]
    };
    assert!(section("## Matrix").contains("`mingw-pe`"));
    let false_positives = section("## False positives");
    for fixture in [
        "clang-20.1.8-fno-ident",
        "mingw-12.0.0-gcc-decoy",
        "mingw-12.0.0-gcc-go-data",
    ] {
        assert!(
            false_positives.contains(fixture),
            "{fixture}: {false_positives}"
        );
    }
    let false_negatives = section("## False negatives");
    for fixture in [
        "gcc-14.4.0-nocomment",
        "gcc-14.4.0-static",
        "mingw-12.0.0-gcc-decoy",
        "mingw-12.0.0-gcc-freestanding",
        "mingw-12.0.0-gcc-gc-sections",
        "mingw-12.0.0-gcc-gc-sections-only",
        "gcc-14.4.0-rust-path-data",
        "rustc-1.72.1",
        "rustc-1.101.0-staticlib-in-c",
        "go-1.27.5-c-archive-in-c",
    ] {
        assert!(
            false_negatives.contains(fixture),
            "{fixture}: {false_negatives}"
        );
    }
    assert!(section("## Not measured").contains("MSVC"));
}

#[test]
fn the_glibc_record_names_no_version_and_its_rule_points_at_it() {
    let built = dataset::build(&repository_root()).unwrap();
    let rows = |file: &str| -> Vec<Value> {
        std::str::from_utf8(&built.files[&format!("{DATASET_ROOT}/{file}")])
            .unwrap()
            .lines()
            .map(|line| parse(line).unwrap())
            .collect()
    };
    let libraries = rows("libraries.jsonl");
    let [library] = libraries.as_slice() else {
        panic!("{} library records", libraries.len());
    };
    assert_eq!(
        library.at("entity_id").unwrap().as_str().unwrap(),
        "library:native:glibc:any"
    );
    assert_eq!(
        library.at("payload").unwrap(),
        &Value::table([
            ("name", Value::str("glibc")),
            ("references", Value::List(Vec::new())),
            ("version", Value::str("any"))
        ])
    );
    let patterns = rows("patterns.jsonl");
    let rule = patterns
        .iter()
        .find(|record| {
            record.at("entity_id").unwrap().as_str().unwrap()
                == "pattern:c:binary-detection:glibc-elf"
        })
        .expect("no record of the glibc rule");
    assert_eq!(
        rule.at("payload").unwrap().at("targets").unwrap(),
        &Value::List(vec![Value::str("library:native:glibc:any")])
    );
}

#[test]
fn a_missed_positive_is_refused() {
    let repo = Repo::copy();
    edit_json(&repo, GCC, |fixture| {
        *entry(entry(fixture, "facts"), "sections") = Value::List(Vec::new());
    });
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "does not report gcc"]);
}

#[test]
fn a_matched_negative_is_refused() {
    let repo = Repo::copy();
    edit_json(&repo, GCC, |fixture| {
        add_section(fixture, ".go.buildinfo", &[" Go buildinf:", "go1.99.9"]);
    });
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "reports go"]);
}

#[test]
fn a_wrong_version_is_refused() {
    let repo = Repo::copy();
    repo.replace(GCC, "GCC: (GNU) 14.4.0", "GCC: (GNU) 14.9.9");
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "14.9.9", "14.4.0"]);
}

#[test]
fn fixtures_captured_for_other_rules_are_refused() {
    let repo = Repo::copy();
    repo.replace(RULES, "\"GCC: (\"", "\"GCC: \"");
    assert_refused(&repo, &["captured for other rules"]);
}

#[test]
fn fixtures_that_the_case_list_does_not_describe_are_refused() {
    let repo = Repo::copy();
    repo.replace(CASES, "\"-O2\", \"-o\"", "\"-O3\", \"-o\"");
    assert_refused(&repo, &["other commands"]);

    let repo = Repo::copy();
    repo.append("fixtures/detection/sources/hello.c", "\n");
    assert_refused(&repo, &["other sources"]);

    let repo = Repo::copy();
    repo.remove(GCC);
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "missing"]);

    let repo = Repo::copy();
    repo.write(
        "fixtures/detection/facts/gcc-14.4.0-c.other.json",
        repo.read(GCC),
    );
    assert_refused(&repo, &["gcc-14.4.0-c.other", "no case"]);
}

#[test]
fn a_fixture_of_another_toolchain_than_the_pinned_one_is_refused() {
    let repo = Repo::copy();
    edit_json(&repo, GCC, |fixture| {
        set_text(fixture, "image", "docker.io/library/gcc:latest");
    });
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "not the pinned image"]);

    let repo = Repo::copy();
    repo.replace(GCC, "\"version\": \"14.4.0\"", "\"version\": \"12.1.0\"");
    assert_refused(&repo, &["gcc-14.4.0-c.stripped", "toolchain"]);
}

#[test]
fn a_known_limit_has_to_be_listed_and_to_hold() {
    let repo = Repo::copy();
    repo.replace_after(
        CASES,
        "clang-20.1.8-fno-ident",
        "limit = { reports = [\"gcc\", \"glibc\"]",
        "limit = { reports = [\"clang\", \"glibc\"]",
    );
    assert_refused(&repo, &["clang-20.1.8-fno-ident", "limit"]);

    let repo = Repo::copy();
    let cases = repo.read(CASES);
    let at = cases.find("clang-20.1.8-fno-ident").unwrap();
    let limit = at + cases[at..].find("limit = ").unwrap();
    let end = limit + cases[limit..].find('\n').unwrap();
    repo.write(CASES, format!("{}{}", &cases[..limit], &cases[end..]));
    assert_refused(&repo, &["clang-20.1.8-fno-ident", "reports gcc"]);
}

#[test]
fn compiler_records_are_family_level_and_patterns_point_at_them() {
    let built = dataset::build(&repository_root()).unwrap();
    let rows = |file: &str| -> Vec<Value> {
        std::str::from_utf8(&built.files[&format!("{DATASET_ROOT}/{file}")])
            .unwrap()
            .lines()
            .map(|line| parse(line).unwrap())
            .collect()
    };
    let compilers = rows("compilers.jsonl");
    let mut families = BTreeSet::new();
    for record in &compilers {
        let payload = record.at("payload").unwrap();
        families.insert(payload.at("family").unwrap().as_str().unwrap().to_owned());
        let descriptor = payload.at("descriptor").unwrap();
        assert_eq!(
            descriptor,
            &Value::table([("scope", Value::str("family"))]),
            "a family record names no version"
        );
    }
    assert_eq!(
        families.iter().map(String::as_str).collect::<Vec<_>>(),
        ["clang", "gcc", "go", "mingw-w64", "rustc"]
    );
    let libraries = rows("libraries.jsonl");
    let ids: BTreeSet<&str> = compilers
        .iter()
        .chain(&libraries)
        .map(|record| record.at("entity_id").unwrap().as_str().unwrap())
        .collect();
    let patterns = rows("patterns.jsonl");
    assert_eq!(patterns.len(), built.rules.len());
    for record in &patterns {
        let payload = record.at("payload").unwrap();
        let targets = payload.at("targets").unwrap().items().unwrap();
        assert!(ids.contains(targets[0].as_str().unwrap()));
        assert!(!record
            .at("evidence_refs")
            .unwrap()
            .items()
            .unwrap()
            .is_empty());
        let entity_id = record.at("entity_id").unwrap().as_str().unwrap();
        let rule_id = entity_id.rsplit(':').next().unwrap();
        let rule = built.rules.iter().find(|r| r.id == rule_id).unwrap();
        let has_attestation = !record
            .at("attestation_refs")
            .unwrap()
            .items()
            .unwrap()
            .is_empty();
        assert_eq!(
            has_attestation,
            rule.false_positives.is_empty(),
            "{entity_id}"
        );
    }
}

#[test]
fn validate_compares_the_committed_outputs() {
    let repo = Repo::copy();
    assert_clean(&validate(repo.root(), &Options::default()));
    let mut image = std::fs::read(repo.path(IMAGE)).unwrap();
    *image.last_mut().unwrap() ^= 1;
    repo.write(IMAGE, image);
    assert_rejected(&validate(repo.root(), &Options::default()), &[IMAGE]);
}
