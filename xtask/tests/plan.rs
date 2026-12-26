//! `cargo xtask plan` prints the builds of `catalog/matrix.toml`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn plan(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["plan", "--root"])
        .arg(root)
        .output()
        .unwrap()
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

/// A copy of what the matrix is checked against, with `old` in
/// `catalog/matrix.toml` replaced by `new`.
fn case(old: &str, new: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for directory in ["catalog", "toolchains", "licenses", "schemas"] {
        copy_tree(&repository().join(directory), &root.path().join(directory));
    }
    let path = root.path().join("catalog/matrix.toml");
    let matrix = fs::read_to_string(&path).unwrap();
    assert!(matrix.contains(old), "no {old:?}");
    fs::write(path, matrix.replacen(old, new, 1)).unwrap();
    root
}

#[test]
fn the_plan_of_the_committed_matrix_lists_the_zlib_builds() {
    let output = plan(&repository());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    let build = "zlib/1.3.1/linux-x86_64-gcc-13.3.0";
    let line = |level| format!("{build}/{level} toolchain=gcc-13.3.0 datasets=functions,types\n");
    assert_eq!(
        stdout,
        format!(
            "{}{}{}3 builds, 0 excluded\n",
            line("O0"),
            line("O2"),
            line("Os")
        )
    );
}

#[test]
fn exclusions_are_listed_with_their_reason() {
    let root = case(
        "archive = \"libz.a\"\n",
        "archive = \"libz.a\"\n\n[[exclude]]\nlibrary = \"zlib\"\noptimization = \"O0\"\n\
         reason = \"not measured\"\n",
    );

    let output = plan(root.path());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert!(
        stdout.contains("excluded zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0: not measured\n"),
        "{stdout}"
    );
    assert!(stdout.ends_with("2 builds, 1 excluded\n"), "{stdout}");
}

#[test]
fn a_broken_matrix_fails_the_command_with_every_error() {
    let root = case(
        "toolchains = [\"gcc-13.3.0\"]",
        "toolchains = [\"gcc-9.9.9\", \"gcc-8.8.8\"]",
    );

    let output = plan(root.path());

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    for toolchain in ["gcc-9.9.9", "gcc-8.8.8"] {
        assert!(
            stderr.contains(&format!("{toolchain} is not a pinned toolchain")),
            "{stderr}"
        );
    }
}
