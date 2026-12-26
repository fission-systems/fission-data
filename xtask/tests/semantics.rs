//! `cargo xtask semantics` on a copy of the repository data.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const JSONL: &str = "databases/semantics/zlib/1.3.1/semantics.jsonl";
const REQUEST: &str = "docs/reviews/semanticdb-zlib-1.3.1-r1.md";

fn repository() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A copy of what the SemanticDB commands read and write.
fn copy() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    for name in [
        "catalog",
        "databases",
        "source",
        "schemas",
        "toolchains",
        "licenses",
    ] {
        copy_tree(&repository().join(name), &directory.path().join(name));
    }
    directory
}

fn semantics(arguments: &[&str], root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("semantics")
        .args(arguments)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn build_rewrites_the_committed_dataset() {
    let directory = copy();
    let root = directory.path();
    fs::remove_file(root.join(JSONL)).unwrap();

    let output = semantics(&["build"], root);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "wrote databases/semantics/zlib/1.3.1: 94 records, 1406 facts\n"
    );
    assert_eq!(
        fs::read(root.join(JSONL)).unwrap(),
        fs::read(repository().join(JSONL)).unwrap()
    );
}

#[test]
fn a_review_request_is_written() {
    let directory = copy();
    let root = directory.path();

    let output = semantics(
        &[
            "review-request",
            "--functions",
            "zlibVersion,crc32,compress,deflateInit_,deflateEnd",
            "--round",
            "r1",
        ],
        root,
    );

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("wrote {REQUEST}\n"));
    assert_eq!(
        fs::read(root.join(REQUEST)).unwrap(),
        fs::read(repository().join(REQUEST)).unwrap()
    );
}

#[test]
fn an_unknown_function_fails_the_command() {
    let directory = copy();

    let output = semantics(
        &["review-request", "--functions", "nope", "--round", "r1"],
        directory.path(),
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        text(&output.stderr),
        "error: semantics/zlib/1.3.1: unknown functions ['nope']\n"
    );
    assert_eq!(text(&output.stdout), "");
}

#[test]
fn cite_reports_why_it_cannot_quote() {
    let directory = copy();
    let root = directory.path();
    let cite = |source: &str, start: &str| {
        let output = semantics(
            &[
                "cite", "--inputs", "nowhere", "--source", source, "zutil.c", start, "4",
            ],
            root,
        );
        assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), "");
        text(&output.stderr)
    };
    assert_eq!(cite("nope", "-1"), "error: unknown source 'nope'\n");
    let missing = cite("zlib-1.3.1", "2");
    assert!(missing.starts_with("error: missing "), "{missing}");
}
