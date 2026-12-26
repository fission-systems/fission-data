//! `cargo xtask measure` on directories without functions.

use std::process::{Command, Output};

fn measure(args: &[&str], directory: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("measure")
        .args(args)
        .arg(directory)
        .output()
        .unwrap()
}

#[test]
fn a_directory_without_archives_gives_an_empty_mask_report() {
    let directory = tempfile::tempdir().unwrap();

    let output = measure(
        &["relocation-masks", "--steps", "--seed", "-3", "--directory"],
        directory.path(),
    );

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "{\n  \"archives\": 0,\n  \"corpora\": []\n}\n"
    );
}

#[test]
fn collisions_without_archives_fail() {
    let generation = tempfile::tempdir().unwrap();
    std::fs::write(generation.path().join("generation-entities.jsonl"), "").unwrap();
    let archives = tempfile::tempdir().unwrap();

    let output = measure(
        &[
            "identification-collisions",
            "--exclude",
            "libz.a",
            "--generation",
            generation.path().to_str().unwrap(),
            "--archives",
        ],
        archives.path(),
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "error: no *.a files\n"
    );
}
