//! Detection rules: the rule file format, the facts a caller passes in, and
//! which rules hold for them.
//!
//! The rules and facts here are made up for these tests. They show that the
//! format can express each row of the design's evidence table; which markers
//! are real is for fixtures built from real binaries to decide.

use std::time::{Duration, Instant};

use fission_kb::detection::{
    BinaryFacts, BinaryFormat, Evidence, LinkerVersion, RuleMatch, RuleSet, RuleTarget, Section,
    MAX_EVIDENCE_TEXT, MAX_REQUIRED_VERSIONS, MAX_RULES, MAX_RULE_FILE_BYTES, MAX_SECTIONS,
    MAX_SECTION_BYTES, MAX_TEXT, MAX_VERSION_NAME,
};
use fission_kb::error::Error;

const RULES: &str = r#"{
  "schema": "fission-kb/detection-rules/1",
  "rules": [
    {
      "id": "go-elf",
      "target": {"compiler": "go"},
      "binary_format": "elf",
      "requires": [
        {"section_string": {"section": ".go.buildinfo", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".go.buildinfo", "contains": "go1."}}
      ],
      "version": {"in_string_after": "go"}
    },
    {
      "id": "go-pe",
      "target": {"compiler": "go"},
      "binary_format": "pe",
      "requires": [
        {"section_string": {"section": ".data", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".data", "contains": "go1."}}
      ],
      "version": {"in_string_after": "go"}
    },
    {
      "id": "rust-elf",
      "target": {"compiler": "rust"},
      "binary_format": "elf",
      "requires": [{"section_string": {"section": ".comment", "contains": "rustc version "}}],
      "excludes": [{"section_string": {"section": ".go.buildinfo", "contains": "Go buildinf:"}}],
      "version": {"in_string_after": "rustc version "}
    },
    {
      "id": "rust-pe",
      "target": {"compiler": "rust"},
      "binary_format": "pe",
      "requires": [
        {"section_string": {"section": ".rdata", "contains": "/rustc/",
                            "followed_by": {"hex_digits": 40}}}
      ],
      "excludes": [{"section_string": {"section": ".data", "contains": "Go buildinf:"}}]
    },
    {
      "id": "clang-elf",
      "target": {"compiler": "clang"},
      "binary_format": "elf",
      "requires": [{"section_string": {"section": ".comment", "contains": "clang version "}}],
      "excludes": [
        {"section_string": {"section": ".go.buildinfo", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".comment", "contains": "rustc version "}}
      ],
      "version": {"in_string_after": "clang version "}
    },
    {
      "id": "gcc-elf",
      "target": {"compiler": "gcc"},
      "binary_format": "elf",
      "requires": [{"section_string": {"section": ".comment", "contains": "GCC: ("}}],
      "excludes": [
        {"section_string": {"section": ".go.buildinfo", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".comment", "contains": "rustc version "}},
        {"section_string": {"section": ".comment", "contains": "clang version "}}
      ],
      "version": {"in_string_after": ") "}
    },
    {
      "id": "mingw-pe",
      "target": {"compiler": "mingw"},
      "binary_format": "pe",
      "requires": [
        {"section_string": {"section": ".rdata", "contains": "Mingw-w64 runtime failure"}},
        {"section_string": {"section": ".rdata", "contains": "GCC: ("}}
      ],
      "excludes": [
        {"section_string": {"section": ".data", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".rdata", "contains": "/rustc/",
                            "followed_by": {"hex_digits": 40}}}
      ]
    },
    {
      "id": "msvc-pe",
      "target": {"compiler": "msvc"},
      "binary_format": "pe",
      "requires": ["rich_header"],
      "excludes": [
        {"section_string": {"section": ".data", "contains": "Go buildinf:"}},
        {"section_string": {"section": ".rdata", "contains": "/rustc/",
                            "followed_by": {"hex_digits": 40}}},
        {"section_string": {"section": ".rdata", "contains": "Mingw-w64 runtime failure"}}
      ],
      "version": "linker"
    },
    {
      "id": "glibc-elf",
      "target": {"library": "glibc"},
      "binary_format": "elf",
      "requires": [{"required_version": {"starts_with": "GLIBC_"}}],
      "version": {"newest_required_after": "GLIBC_"}
    }
  ]
}"#;

const UBUNTU_GCC: &[u8] = b"GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\0";
const COMMIT: &str = "4d91de4e48198da2e33413efdcd9cd2cc0c46688";
const GO_BUILDINFO: &[u8] =
    b"\xff Go buildinf:\x08\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x08go1.22.3\0";

fn rules() -> RuleSet {
    RuleSet::from_json(RULES.as_bytes()).expect("the example rules are valid")
}

fn facts<'a>(
    format: BinaryFormat,
    sections: &[(&'a str, &'a [u8])],
    versions: &[&'a str],
) -> BinaryFacts<'a> {
    let mut facts = BinaryFacts::new(format, "x86_64");
    facts.sections = sections
        .iter()
        .map(|&(name, bytes)| Section { name, bytes })
        .collect();
    facts.required_versions = versions.to_vec();
    facts
}

fn elf<'a>(sections: &[(&'a str, &'a [u8])]) -> BinaryFacts<'a> {
    facts(BinaryFormat::Elf, sections, &[])
}

fn pe<'a>(sections: &[(&'a str, &'a [u8])]) -> BinaryFacts<'a> {
    facts(BinaryFormat::Pe, sections, &[])
}

fn matches(facts: &BinaryFacts<'_>) -> Vec<RuleMatch> {
    rules().matches(facts).expect("the facts are within limits")
}

/// `(rule id, version)` of every rule that holds.
fn found(facts: &BinaryFacts<'_>) -> Vec<(String, Option<String>)> {
    matches(facts)
        .into_iter()
        .map(|found| (found.rule_id, found.version))
        .collect()
}

fn one(id: &str, version: Option<&str>) -> Vec<(String, Option<String>)> {
    vec![(id.to_owned(), version.map(str::to_owned))]
}

fn string_evidence(section: &str, text: &str) -> Evidence {
    Evidence::SectionString {
        section: section.to_owned(),
        text: text.to_owned(),
    }
}

#[test]
fn a_rule_set_keeps_its_rules_targets_and_sections() {
    let rules = rules();
    let ids: Vec<&str> = rules.rules().iter().map(|rule| rule.id()).collect();
    assert_eq!(
        ids,
        [
            "go-elf",
            "go-pe",
            "rust-elf",
            "rust-pe",
            "clang-elf",
            "gcc-elf",
            "mingw-pe",
            "msvc-pe",
            "glibc-elf"
        ]
    );
    assert_eq!(
        *rules.rules()[0].target(),
        RuleTarget::Compiler("go".to_owned())
    );
    assert_eq!(
        *rules.rules()[8].target(),
        RuleTarget::Library("glibc".to_owned())
    );
    assert_eq!(rules.rules()[3].binary_format(), BinaryFormat::Pe);
    let sections: Vec<&str> = rules.section_names().into_iter().collect();
    assert_eq!(sections, [".comment", ".data", ".go.buildinfo", ".rdata"]);
}

#[test]
fn gcc_is_reported_with_its_version_and_the_string_it_came_from() {
    let found = matches(&elf(&[(".comment", UBUNTU_GCC)]));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule_id, "gcc-elf");
    assert_eq!(found[0].target, RuleTarget::Compiler("gcc".to_owned()));
    assert_eq!(found[0].version.as_deref(), Some("13.3.0"));
    assert_eq!(
        found[0].evidence,
        [string_evidence(
            ".comment",
            "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0"
        )]
    );
}

#[test]
fn clang_rust_and_go_hide_the_gcc_string_of_the_startup_objects() {
    let clang =
        b"GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\0Ubuntu clang version 18.1.3 (1ubuntu1)\0";
    assert_eq!(
        found(&elf(&[(".comment", clang)])),
        one("clang-elf", Some("18.1.3"))
    );
    // Rust links with the system linker and may carry both other strings.
    let rust =
        b"GCC: (GNU) 13.3.0\0clang version 19.1.0\0rustc version 1.85.0 (4d91de4e4 2025-02-17)\0";
    assert_eq!(
        found(&elf(&[(".comment", rust)])),
        one("rust-elf", Some("1.85.0"))
    );
    let go = elf(&[(".comment", rust), (".go.buildinfo", GO_BUILDINFO)]);
    assert_eq!(found(&go), one("go-elf", Some("1.22.3")));
}

#[test]
fn a_mingw_binary_is_not_given_the_gcc_version() {
    let rdata = b"Mingw-w64 runtime failure:\n\0GCC: (GNU) 13.2.0\0";
    let mut binary = pe(&[(".rdata", rdata)]);
    binary.rich_header = Some(false);
    let found = matches(&binary);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule_id, "mingw-pe");
    assert_eq!(found[0].version, None);
    assert_eq!(
        found[0].evidence,
        [
            string_evidence(".rdata", "Mingw-w64 runtime failure:"),
            string_evidence(".rdata", "GCC: (GNU) 13.2.0"),
        ]
    );
    // Either string alone is not enough.
    for alone in [&b"Mingw-w64 runtime failure:\0"[..], b"GCC: (GNU) 13.2.0\0"] {
        assert!(matches(&pe(&[(".rdata", alone)])).is_empty());
    }
}

#[test]
fn a_rich_header_means_msvc_unless_go_rust_or_mingw_built_the_program() {
    let msvc_facts = |sections: &[(&'static str, &'static [u8])]| {
        let mut facts = pe(sections);
        facts.rich_header = Some(true);
        facts.linker_version = Some(LinkerVersion {
            major: 14,
            minor: 44,
        });
        facts
    };
    let found_msvc = matches(&msvc_facts(&[(".rdata", b"Hello\0")]));
    assert_eq!(found_msvc.len(), 1);
    assert_eq!(found_msvc[0].rule_id, "msvc-pe");
    assert_eq!(found_msvc[0].version.as_deref(), Some("14.44"));
    assert_eq!(
        found_msvc[0].evidence,
        [
            Evidence::RichHeader,
            Evidence::LinkerVersion {
                major: 14,
                minor: 44
            }
        ]
    );

    assert_eq!(
        found(&msvc_facts(&[(".data", GO_BUILDINFO)])),
        one("go-pe", Some("1.22.3"))
    );
    let rust = b"called `Option::unwrap()` on a `None` value/rustc/4d91de4e48198da2e33413efdcd9cd2cc0c46688\\library\\core\\src\\slice\\index.rs";
    assert_eq!(
        found(&msvc_facts(&[(".rdata", rust)])),
        one("rust-pe", None)
    );
    assert!(found(&msvc_facts(&[(".rdata", b"Mingw-w64 runtime failure:\0")])).is_empty());

    // Without the linker version the toolchain is still known.
    let mut no_version = pe(&[]);
    no_version.rich_header = Some(true);
    assert_eq!(found(&no_version), one("msvc-pe", None));
}

#[test]
fn rust_source_paths_need_a_full_commit() {
    let matches_rdata = |text: &str| !matches(&pe(&[(".rdata", text.as_bytes())])).is_empty();
    assert!(matches_rdata(&format!("/rustc/{COMMIT}/library/core")));
    assert!(matches_rdata(&format!("/rustc/{COMMIT}")));
    // The first occurrence need not be the one that fits.
    assert!(matches_rdata(&format!("/rustc/x /rustc/{COMMIT}/a")));
    for other in [
        "/usr/lib/rustc/1.85.0/bin",
        "/rustc/4d91de4e4/library",
        &format!("/rustc/{}/library", &COMMIT[..39]),
        &format!("/rustc/{COMMIT}0/library"),
        &format!("/rustc/{}/library", COMMIT.to_uppercase()),
    ] {
        assert!(!matches_rdata(other), "{other}");
    }
}

#[test]
fn a_hex_run_can_require_the_text_after_it() {
    let rules = RuleSet::from_json(
        br#"{"schema": "fission-kb/detection-rules/1", "rules": [{
          "id": "path", "target": {"compiler": "rust"}, "binary_format": "pe",
          "requires": [{"section_string": {"section": ".rdata", "contains": "/rustc/",
                        "followed_by": {"hex_digits": 4, "then": "/"}}}]}]}"#,
    )
    .unwrap();
    let holds = |text: &[u8]| !rules.matches(&pe(&[(".rdata", text)])).unwrap().is_empty();
    assert!(holds(b"/rustc/0a1b/src"));
    assert!(!holds(b"/rustc/0a1b\\src"));
    assert!(!holds(b"/rustc/0a1b"));
}

#[test]
fn equals_needs_the_whole_string() {
    let rules = RuleSet::from_json(
        br#"{"schema": "fission-kb/detection-rules/1", "rules": [{
          "id": "exact", "target": {"compiler": "gcc"}, "binary_format": "elf",
          "requires": [{"section_string": {"section": ".comment", "equals": "GCC: (GNU) 13.3.0"}}]}]}"#,
    )
    .unwrap();
    let holds = |text: &[u8]| {
        !rules
            .matches(&elf(&[(".comment", text)]))
            .unwrap()
            .is_empty()
    };
    assert!(holds(b"other\0GCC: (GNU) 13.3.0\0"));
    assert!(!holds(b"GCC: (GNU) 13.3.0 20240521\0"));
    assert!(!holds(b"xGCC: (GNU) 13.3.0\0"));
}

#[test]
fn the_newest_required_version_is_compared_as_numbers() {
    let versions = [
        "GLIBC_2.2.5",
        "GLIBC_2.34",
        "GLIBC_2.4",
        "GLIBC_PRIVATE",
        "GLIBC_ABI_DT_RELR",
        "GCC_3.0",
    ];
    let binary = facts(BinaryFormat::Elf, &[(".comment", UBUNTU_GCC)], &versions);
    let found = matches(&binary);
    let pairs: Vec<(&str, Option<&str>)> = found
        .iter()
        .map(|one| (one.rule_id.as_str(), one.version.as_deref()))
        .collect();
    // A library is independent of the toolchain.
    assert_eq!(
        pairs,
        [("gcc-elf", Some("13.3.0")), ("glibc-elf", Some("2.34"))]
    );
    assert_eq!(
        found[1].evidence[0],
        Evidence::RequiredVersion {
            name: "GLIBC_2.34".to_owned()
        }
    );
    assert!(found[1].evidence.len() <= 4);

    // A required version without a number names the library and no version.
    let private = facts(BinaryFormat::Elf, &[], &["GLIBC_PRIVATE"]);
    assert_eq!(self::found(&private), one("glibc-elf", None));
    // musl and other C libraries require no such version.
    assert!(matches(&facts(BinaryFormat::Elf, &[], &["GCC_3.0"])).is_empty());
}

#[test]
fn strings_that_state_different_versions_give_no_version() {
    let mixed = b"GCC: (Debian 12.2.0-14) 12.2.0\0GCC: (GNU) 13.3.0\0";
    let found = matches(&elf(&[(".comment", mixed)]));
    assert_eq!(found[0].rule_id, "gcc-elf");
    assert_eq!(found[0].version, None);
    assert_eq!(found[0].evidence.len(), 2);

    // The same version twice, and strings without one, do not disagree.
    let same = b"GCC: (GNU) 13\0GCC: (A) 13.3.0\0GCC: (B) 13.3.0 20240521\0";
    assert_eq!(
        self::found(&elf(&[(".comment", same)])),
        one("gcc-elf", Some("13.3.0"))
    );
}

#[test]
fn a_version_is_the_dotted_number_after_the_given_text() {
    let version = |comment: &str| found(&elf(&[(".comment", comment.as_bytes())])).remove(0).1;
    assert_eq!(
        version("clang version 19.0.0git (https://x)").as_deref(),
        Some("19.0.0")
    );
    assert_eq!(
        version("rustc version 1.87.0-nightly (a 2025-01-01)").as_deref(),
        Some("1.87.0")
    );
    assert_eq!(version("clang version 18.1.").as_deref(), Some("18.1"));
    assert_eq!(version("clang version trunk"), None);
    assert_eq!(version("clang version 18"), None);
    // Too long to be a version; a part of it would be a wrong one.
    assert_eq!(
        version(&format!("clang version 1.{}", "2".repeat(40))),
        None
    );
}

#[test]
fn a_missing_fact_or_an_unsupported_target_gives_nothing() {
    // Stripped of .comment.
    assert!(matches(&elf(&[(".text", UBUNTU_GCC)])).is_empty());
    // Facts of one format never satisfy a rule of the other.
    assert!(matches(&pe(&[(".comment", UBUNTU_GCC)])).is_empty());
    assert!(matches(&elf(&[(".data", GO_BUILDINFO)])).is_empty());
    // No Rich header, or nobody looked.
    assert!(matches(&pe(&[])).is_empty());
    let mut no_header = pe(&[]);
    no_header.rich_header = Some(false);
    assert!(matches(&no_header).is_empty());

    let mut other = elf(&[(".comment", UBUNTU_GCC)]);
    other.architecture = "aarch64";
    assert!(matches(&other).is_empty());
    let mach_o = facts(
        BinaryFormat::MachO,
        &[(".comment", UBUNTU_GCC)],
        &["GLIBC_2.34"],
    );
    assert!(matches(&mach_o).is_empty());
}

#[test]
fn an_exclusion_that_cannot_be_decided_stops_its_rule() {
    let rules = RuleSet::from_json(
        br#"{"schema": "fission-kb/detection-rules/1", "rules": [{
          "id": "no-rich", "target": {"compiler": "mingw"}, "binary_format": "pe",
          "requires": [{"section_string": {"section": ".rdata", "contains": "x"}}],
          "excludes": ["rich_header"]}]}"#,
    )
    .unwrap();
    let mut binary = pe(&[(".rdata", b"x\0")]);
    assert!(rules.matches(&binary).unwrap().is_empty());
    binary.rich_header = Some(true);
    assert!(rules.matches(&binary).unwrap().is_empty());
    binary.rich_header = Some(false);
    assert_eq!(rules.matches(&binary).unwrap().len(), 1);
}

#[test]
fn evidence_is_bounded_and_holds_the_matched_text() {
    let mut long = vec![b'a'; 100_000];
    long.extend_from_slice(b"clang version 18.1.3");
    long.extend(vec![b'b'; 100_000]);
    let found = matches(&elf(&[(".comment", &long)]));
    assert_eq!(found[0].version.as_deref(), Some("18.1.3"));
    let [Evidence::SectionString { text, .. }] = &found[0].evidence[..] else {
        panic!("one string of evidence: {:?}", found[0].evidence);
    };
    assert_eq!(text.len(), MAX_EVIDENCE_TEXT);
    assert!(text.contains("clang version 18.1.3"));

    let many: String = (0..100)
        .map(|index| format!("clang version 18.1.3 ({index})\0"))
        .collect();
    let found = matches(&elf(&[(".comment", many.as_bytes())]));
    assert_eq!(found[0].evidence.len(), 4);
}

#[test]
fn overlapping_occurrences_are_all_tried() {
    let rules = RuleSet::from_json(&rule_file(&rule(
        "elf",
        r#"{"section_string": {"section": ".comment", "contains": "xx",
                              "followed_by": {"hex_digits": 1}}},
           {"section_string": {"section": ".comment", "contains": "abab"}}"#,
        r#", "version": {"in_string_after": "abab"}"#,
    )))
    .unwrap();
    // Only the second occurrence of each text is followed by what it needs.
    let found = rules
        .matches(&elf(&[(".comment", b"xxx0\0ababab1.2\0")]))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].version.as_deref(), Some("1.2"));
}

#[test]
fn a_repetitive_text_does_not_multiply_the_cost_of_a_scan() {
    // Every position of the section starts an occurrence, and none is followed
    // by what is wanted. Searching again from each position would cost the
    // length of the text each time: many seconds here, not milliseconds.
    let text = "a".repeat(MAX_TEXT);
    let run = vec![b'a'; 16 << 20];
    let hex = string_condition(&format!(
        r#""section": ".comment", "contains": "{text}",
           "followed_by": {{"hex_digits": 1, "then": "!"}}"#
    ));
    let version = rule(
        "elf",
        STRING,
        &format!(r#", "version": {{"in_string_after": "{text}"}}"#),
    )
    .replace(r#""contains": "x""#, r#""contains": "a""#);
    for (rule, held) in [(hex, false), (version, true)] {
        let rules = RuleSet::from_json(&rule_file(&rule)).unwrap();
        let start = Instant::now();
        let found = rules.matches(&elf(&[(".comment", &run)])).unwrap();
        let took = start.elapsed();
        assert_eq!(!found.is_empty(), held, "{found:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }
}

fn rejected(facts: &BinaryFacts<'_>, wanted: &str) {
    match rules().matches(facts) {
        Err(Error::Detection(message)) => {
            assert!(message.contains(wanted), "{message}");
        }
        other => panic!("expected {wanted:?}, got {other:?}"),
    }
}

#[test]
fn oversized_facts_are_rejected() {
    // Zeroed pages: nothing of these buffers is read before the check.
    let big = vec![0_u8; MAX_SECTION_BYTES + 1];
    rejected(&elf(&[(".comment", &big)]), "section \".comment\"");
    // A section no rule looks at costs nothing and is allowed.
    assert!(matches(&elf(&[(".text", &big)])).is_empty());

    let limit = &big[..MAX_SECTION_BYTES];
    rejected(
        &elf(&[
            (".comment", limit),
            (".comment", limit),
            (".go.buildinfo", limit),
        ]),
        "in all",
    );

    let name = "s".to_owned();
    let mut crowded = elf(&[]);
    crowded.sections = vec![
        Section {
            name: &name,
            bytes: b"",
        };
        MAX_SECTIONS + 1
    ];
    rejected(&crowded, "sections");

    let versions = vec!["GLIBC_2.34"; MAX_REQUIRED_VERSIONS + 1];
    rejected(
        &facts(BinaryFormat::Elf, &[], &versions),
        "required versions",
    );
    let long = format!("GLIBC_{}", "1".repeat(MAX_VERSION_NAME));
    rejected(
        &facts(BinaryFormat::Elf, &[], &[&long]),
        "required version name",
    );
}

fn rule_file(rules: &str) -> Vec<u8> {
    format!(r#"{{"schema": "fission-kb/detection-rules/1", "rules": [{rules}]}}"#).into_bytes()
}

/// A rule of `format` with the given `requires` and whatever `extra` adds.
fn rule(format: &str, requires: &str, extra: &str) -> String {
    format!(
        r#"{{"id": "a", "target": {{"compiler": "gcc"}}, "binary_format": "{format}",
            "requires": [{requires}]{extra}}}"#
    )
}

const STRING: &str = r#"{"section_string": {"section": ".comment", "contains": "x"}}"#;
const VERSION: &str = r#"{"required_version": {"starts_with": "GLIBC_"}}"#;

fn string_condition(body: &str) -> String {
    rule("elf", &format!(r#"{{"section_string": {{{body}}}}}"#), "")
}

fn invalid(input: &[u8], wanted: &str) {
    match RuleSet::from_json(input) {
        Err(Error::Detection(message)) => {
            assert!(
                message.contains(wanted),
                "{message:?} does not say {wanted:?}"
            );
        }
        other => panic!(
            "expected {wanted:?} for {}, got {other:?}",
            String::from_utf8_lossy(&input[..input.len().min(300)])
        ),
    }
}

#[test]
fn a_minimal_rule_is_accepted() {
    for text in [
        rule("elf", STRING, ""),
        rule("elf", VERSION, ""),
        rule("pe", r#""rich_header""#, r#", "version": "linker""#),
    ] {
        RuleSet::from_json(&rule_file(&text)).unwrap_or_else(|error| panic!("{text}: {error}"));
    }
}

#[test]
fn malformed_rule_files_are_rejected() {
    invalid(b"", "EOF");
    invalid(b"rules", "expected");
    invalid(b"[]", "invalid");
    invalid(br#"{"rules": []}"#, "schema");
    invalid(
        br#"{"schema": "fission-kb/detection-rules/2", "rules": []}"#,
        "schema",
    );
    invalid(&rule_file(""), "no rules");
    invalid(
        &[rule_file(&rule("elf", STRING, "")), b"x".to_vec()].concat(),
        "trailing",
    );
    invalid(
        br#"{"schema": "fission-kb/detection-rules/1", "rules": [], "more": 1}"#,
        "unknown field",
    );
    invalid("[".repeat(100_000).as_bytes(), "invalid type");
    let nested = format!(
        r#"{{"schema": "fission-kb/detection-rules/1", "rules": {}"#,
        "[".repeat(100_000)
    );
    invalid(nested.as_bytes(), "");

    for (text, wanted) in [
        (rule("elf", STRING, r#", "exclude": []"#), "unknown field"),
        (rule("elf", STRING, r#", "id": "b""#), "duplicate field"),
        (rule("elf", "", ""), "requires nothing"),
        (rule("elf", r#"{"entropy": {}}"#, ""), "unknown variant"),
        (
            rule(
                "elf",
                r#"{"section_string": {"section": "a", "contains": "x"}, "rich_header": null}"#,
                "",
            ),
            "expected",
        ),
        (rule("macho", STRING, ""), "macho"),
        (rule("com", STRING, ""), "unknown variant"),
        (rule("elf", r#""rich_header""#, ""), "rich_header"),
        (rule("pe", VERSION, ""), "required_version"),
        (rule("elf", STRING, r#", "version": "linker""#), "linker"),
        (
            rule(
                "elf",
                STRING,
                r#", "version": {"newest_required_after": "GLIBC_"}"#,
            ),
            "newest_required_after",
        ),
        (
            rule("elf", VERSION, r#", "version": {"in_string_after": "x"}"#),
            "in_string_after",
        ),
        (
            rule("elf", STRING, r#", "version": {"in_string_after": ""}"#),
            "empty",
        ),
        (string_condition(r#""section": ".comment""#), "exactly one"),
        (
            string_condition(r#""section": ".comment", "contains": "x", "equals": "y""#),
            "exactly one",
        ),
        (string_condition(r#""contains": "x""#), "missing field"),
        (
            string_condition(r#""section": "", "contains": "x""#),
            "empty",
        ),
        (
            string_condition(r#""section": "a b", "contains": "x""#),
            "section name",
        ),
        (
            string_condition(r#""section": ".comment", "contains": """#),
            "empty",
        ),
        (
            string_condition(r#""section": ".comment", "contains": "a\u0000b""#),
            "printable",
        ),
        (
            string_condition(r#""section": ".comment", "contains": "é""#),
            "printable",
        ),
        (
            string_condition(&format!(
                r#""section": ".comment", "contains": "{}""#,
                "x".repeat(257)
            )),
            "longer than",
        ),
        (
            string_condition(&format!(
                r#""section": "{}", "contains": "x""#,
                "s".repeat(65)
            )),
            "longer than",
        ),
        (
            string_condition(
                r#""section": ".comment", "equals": "x", "followed_by": {"hex_digits": 4}"#,
            ),
            "followed_by",
        ),
        (
            string_condition(
                r#""section": ".comment", "contains": "x", "followed_by": {"hex_digits": 0}"#,
            ),
            "hex_digits",
        ),
        (
            string_condition(
                r#""section": ".comment", "contains": "x", "followed_by": {"hex_digits": 129}"#,
            ),
            "hex_digits",
        ),
        (
            string_condition(
                r#""section": ".comment", "contains": "x", "followed_by": {"hex_digits": 4, "then": ""}"#,
            ),
            "empty",
        ),
        (
            rule("elf", r#"{"required_version": {"starts_with": ""}}"#, ""),
            "empty",
        ),
        (
            format!("{0}, {0}", rule("elf", STRING, "")),
            "duplicate rule id",
        ),
        (
            rule("elf", STRING, "").replace(r#""id": "a""#, r#""id": "A b""#),
            "rule id",
        ),
        (
            rule("elf", STRING, "").replace(r#""gcc""#, r#""GCC""#),
            "target name",
        ),
        (
            rule("elf", STRING, "").replace(
                r#"{"compiler": "gcc"}"#,
                r#"{"compiler": "gcc", "library": "glibc"}"#,
            ),
            "expected",
        ),
        (rule("elf", &[STRING; 17].join(","), ""), "conditions"),
    ] {
        invalid(&rule_file(&text), wanted);
    }

    let many: Vec<String> = (0..=MAX_RULES)
        .map(|index| {
            rule("elf", STRING, "").replace(r#""id": "a""#, &format!(r#""id": "a{index}""#))
        })
        .collect();
    invalid(&rule_file(&many.join(",")), "rules");

    let mut padded = rule_file(&rule("elf", STRING, ""));
    padded.resize(MAX_RULE_FILE_BYTES + 1, b' ');
    invalid(&padded, "bytes");
}
