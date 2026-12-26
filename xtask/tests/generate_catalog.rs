//! `cargo xtask generate-catalog` on a copy of the repository data.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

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

fn generate(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["generate-catalog", "--root"])
        .arg(root)
        .output()
        .unwrap()
}

#[test]
fn the_catalogs_of_a_copy_are_rewritten_unchanged() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    for name in ["catalog", "databases", "schemas", "toolchains", "licenses"] {
        copy_tree(&source.join(name), &root.join(name));
    }

    let output = generate(root);

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout.lines().count(), 3, "{stdout}");
    for name in ["functions", "types", "semantics"] {
        let relative = format!("catalog/{name}.toml");
        assert_eq!(
            fs::read(root.join(&relative)).unwrap(),
            fs::read(source.join(&relative)).unwrap(),
            "{relative}"
        );
        assert!(stdout.contains(&format!("wrote {relative}: ")), "{stdout}");
    }
}

#[test]
fn a_repository_without_a_catalog_fails_the_command() {
    let directory = tempfile::tempdir().unwrap();

    let output = generate(directory.path());

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: "), "{stderr}");
    assert!(stderr.contains("provenance.toml"), "{stderr}");
}
