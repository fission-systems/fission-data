//! The list of the binaries that detection fixtures are captured from.

mod common;

use common::Repo;
use fission_data::detection::cases;

const CASES: &str = "fixtures/detection/cases.toml";

fn repo(cases: &str) -> Repo {
    let repo = Repo::empty();
    repo.write(
        CASES,
        format!("schema = \"fission-data/detection-cases/1\"\n{cases}"),
    );
    repo.write(
        "fixtures/detection/sources/a.c",
        "int main(void) { return 0; }\n",
    );
    repo
}

const GOOD: &str = r#"
[[case]]
name = "gcc-14.4.0-c"
toolchain = "gcc-14.4.0"
sources = ["a.c"]
build = [["gcc", "-o", "unstripped", "a.c"]]
binaries = ["unstripped"]
compilers = ["gcc"]
"#;

#[test]
fn a_case_is_read_with_its_expectation() {
    let cases = cases::load(repo(GOOD).root()).unwrap();
    let case = &cases[0];
    assert_eq!(case.name, "gcc-14.4.0-c");
    assert_eq!(case.toolchain, "gcc-14.4.0");
    assert_eq!(case.binaries, ["unstripped"]);
    assert_eq!(case.build, [["gcc", "-o", "unstripped", "a.c"]]);
    assert!(case.compilers.contains("gcc"));
    assert!(case.versions);
    assert!(case.limit.is_none());
}

#[test]
fn what_no_fixture_measures_is_read_from_the_case_list() {
    let listed = format!("{GOOD}\n[[not_covered]]\nwhat = \"A.\"\nwhy = \"B.\"\n");
    let entries = cases::not_covered(repo(&listed).root()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].what.as_str(), entries[0].why.as_str()),
        ("A.", "B.")
    );

    for broken in [
        format!("{GOOD}\n[[not_covered]]\nwhat = \"A.\"\n"),
        format!("{GOOD}\n[[not_covered]]\nwhat = \"A.\"\nwhy = \" \"\n"),
        format!("{GOOD}\n[[not_covered]]\nwhat = \"A.\"\nwhy = \"B.\"\nnote = \"C\"\n"),
    ] {
        assert!(
            cases::not_covered(repo(&broken).root()).is_err(),
            "{broken}"
        );
    }
}

#[test]
fn a_broken_case_list_is_refused() {
    let broken = [
        (GOOD.repeat(2), "twice"),
        (GOOD.replace("\"gcc-14.4.0-c\"", "\"../x\""), "name"),
        (
            GOOD.replace("binaries = [\"unstripped\"]", "binaries = []"),
            "binaries",
        ),
        (
            GOOD.replace("binaries = [\"unstripped\"]", "binaries = [\"a/b\"]"),
            "name",
        ),
        (
            GOOD.replace("sources = [\"a.c\"]", "sources = [\"b.c\"]"),
            "b.c",
        ),
        (
            GOOD.replace("compilers = [\"gcc\"]", "compilers = []"),
            "compilers",
        ),
        (
            GOOD.replace("compilers = [\"gcc\"]", "compiler = [\"gcc\"]"),
            "compiler",
        ),
        (
            format!("{GOOD}limit = {{ reports = [], reason = \"\" }}\n"),
            "reason",
        ),
        (String::new(), "no case"),
    ];
    for (text, message) in broken {
        let error = cases::load(repo(&text).root()).expect_err(&text);
        assert!(
            error.message.contains(message),
            "{message}: {}",
            error.message
        );
    }
}
