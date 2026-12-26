//! `cargo xtask pins`, which the evaluation workflow reads.

use std::fs;
use std::process::{Command, Output};

const PINS: &str = "rust_version = \"1.2.3\"\n\
                    fission_repository = \"https://example.invalid/Fission\"\n\
                    function_consumer_fission_commit = \"abc\"\n\
                    function_toolchain_platform = \"linux/amd64\"\n";

fn pins(toolchain: &str) -> Output {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    fs::write(
        root.path().join("catalog/sources.toml"),
        format!("[toolchain]\n{toolchain}"),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["pins", "--root"])
        .arg(root.path())
        .output()
        .unwrap()
}

/// The exit code, standard output and standard error.
fn outcome(output: Output) -> (Option<i32>, String, String) {
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn the_pins_are_printed_as_workflow_outputs() {
    assert_eq!(
        outcome(pins(PINS)),
        (
            Some(0),
            "fission_repository=https://example.invalid/Fission\n\
             function_consumer_fission_commit=abc\n\
             rust_version=1.2.3\n"
                .to_owned(),
            String::new()
        )
    );
}

#[test]
fn a_missing_pin_prints_nothing_and_fails() {
    assert_eq!(
        outcome(pins("rust_version = \"1.2.3\"\n")),
        (
            Some(1),
            String::new(),
            "error: 'fission_repository'\n".to_owned()
        )
    );
}

/// A line break would let a value add outputs of its own to the workflow.
#[test]
fn a_pin_with_a_line_break_is_refused() {
    assert_eq!(
        outcome(pins(&PINS.replace("\"abc\"", "\"abc\\nrust_version=0\""))),
        (
            Some(1),
            String::new(),
            "error: [toolchain] function_consumer_fission_commit holds a line break\n".to_owned()
        )
    );
}
