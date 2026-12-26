//! Writing `catalog/{functions,types,semantics}.toml` from the committed
//! outputs.

mod common;

use common::Repo;
use fission_data::catalog::generate;
use fission_data::error::Result;
use fission_data::text::load_toml;
use fission_data::value::Value;

const SOURCES: &str = "catalog/sources.toml";
const CATALOGS: [&str; 3] = [
    "catalog/functions.toml",
    "catalog/types.toml",
    "catalog/semantics.toml",
];
const FUNCTIONS: &str = "databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0";
const TYPES: &str = "databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0";
const SEMANTICS: &str = "databases/semantics/zlib/1.3.1";

fn run(repo: &Repo) -> (Result<()>, Vec<String>) {
    let mut lines = Vec::new();
    let outcome = generate(repo.root(), &mut |line| lines.push(line));
    (outcome, lines)
}

/// The line that reports the catalog at `path` as written.
fn written(repo: &Repo, path: &str, label: &str) -> String {
    let catalog = load_toml(&repo.path(path)).unwrap();
    let datasets = catalog.items_of("dataset").unwrap();
    let records = datasets.iter().fold(Value::Int(0), |sum, dataset| {
        sum.add(dataset.at("jsonl_records").unwrap()).unwrap()
    });
    format!(
        "wrote {path}: {} {label} datasets, {records} JSONL records",
        datasets.len()
    )
}

#[test]
fn the_committed_catalogs_are_reproduced_byte_for_byte() {
    let repo = Repo::copy();
    let committed = CATALOGS.map(|path| repo.read(path));
    let expected = [
        written(&repo, CATALOGS[0], "FunctionDB"),
        written(&repo, CATALOGS[1], "TypeDB"),
        written(&repo, CATALOGS[2], "SemanticDB"),
    ];
    for path in CATALOGS {
        repo.write(path, "stale\n");
    }

    let (outcome, lines) = run(&repo);

    outcome.unwrap();
    assert_eq!(CATALOGS.map(|path| repo.read(path)), committed);
    assert_eq!(lines, expected);
}

#[test]
fn without_a_semantic_build_there_is_no_semantic_catalog() {
    let repo = Repo::copy();
    repo.replace(SOURCES, "[[semantic_build]]", "[[other_build]]");
    repo.remove(CATALOGS[2]);

    let (outcome, lines) = run(&repo);

    outcome.unwrap();
    assert_eq!(lines.len(), 2);
    assert!(!repo.path(CATALOGS[2]).exists());
}

#[test]
fn outputs_that_cannot_be_catalogued_are_rejected() {
    type Case = (fn(&Repo), String);
    let cases: [Case; 6] = [
        (
            |repo| repo.remove(&format!("{FUNCTIONS}/functions.jsonl")),
            format!("missing FunctionDB JSONL {FUNCTIONS}/functions.jsonl"),
        ),
        (
            |repo| repo.remove(&format!("{FUNCTIONS}/functions.fpk")),
            format!("missing FunctionDB FPK {FUNCTIONS}/functions.fpk"),
        ),
        (
            |repo| repo.remove(&format!("{FUNCTIONS}/functions.stats.json")),
            format!("missing FunctionDB stats {FUNCTIONS}/functions.stats.json"),
        ),
        (
            |repo| repo.remove(&format!("{TYPES}/types.jsonl")),
            format!("missing TypeDB JSONL {TYPES}/types.jsonl"),
        ),
        (
            |repo| repo.remove(&format!("{SEMANTICS}/semantics.fpk")),
            format!("missing SemanticDB output {SEMANTICS}/semantics.fpk"),
        ),
        (
            |repo| {
                repo.replace_after(
                    SOURCES,
                    "[[function_build]]",
                    "source = \"zlib-1.3.1\"",
                    "source = \"nope\"",
                );
            },
            "catalog/sources.toml: functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0: \
             unknown source provenance 'nope'"
                .to_owned(),
        ),
    ];
    for (damage, message) in cases {
        let repo = Repo::copy();
        damage(&repo);
        assert_eq!(run(&repo).0.unwrap_err().message, message);
    }

    let repo = Repo::copy();
    repo.append(&format!("{TYPES}/types.jsonl"), "{}");
    let message = run(&repo).0.unwrap_err().message;
    assert!(
        message.ends_with(&format!(
            "{TYPES}/types.jsonl: JSONL must end with a newline"
        )),
        "{message}"
    );
}

#[test]
fn strings_are_written_as_json_literals_that_keep_unicode() {
    let repo = Repo::copy();
    repo.replace_after(
        SOURCES,
        "[[function_build]]",
        "library = \"zlib\"",
        r#"library = "a\"b\\c\td\u0001e\u007f é\u2028""#,
    );

    run(&repo).0.unwrap();

    let line = format!(
        "library = {}{}",
        r#""a\"b\\c\td\u0001e"#, "\u{7f} é\u{2028}\""
    );
    let catalog = repo.read(CATALOGS[0]);
    assert!(catalog.lines().any(|found| found == line), "{catalog}");
}
