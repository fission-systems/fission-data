//! `cargo xtask capture-phase1` where it stops before a container runs.

use std::fs;
use std::process::Command;

#[test]
fn a_missing_archive_fails_the_command_before_a_container_runs() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    fs::write(
        root.path().join("catalog/sources.toml"),
        "[toolchain]\nfunction_toolchain_image = \"gcc@sha256:00\"\n\
         function_toolchain_platform = \"linux/amd64\"\n\
         [[source]]\nid = \"zlib-1.3.1\"\n\
         archive_url = \"https://example.invalid/zlib-1.3.1.tar.gz\"\n",
    )
    .unwrap();
    let inputs = root.path().canonicalize().unwrap().join("inputs");

    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["capture-phase1", "--inputs"])
        .arg(&inputs)
        .arg("--root")
        .arg(root.path())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "error: missing {}; run cargo xtask fetch-sources first\n",
            inputs.join("zlib-1.3.1.tar.gz").display()
        )
    );
}

#[test]
fn both_names_of_the_command_take_an_output_root_and_a_check() {
    for name in ["capture-fixtures", "capture-phase1"] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args([name, "--help"])
            .output()
            .unwrap();
        let help = String::from_utf8(output.stdout).unwrap();

        assert!(output.status.success(), "{name}: {help}");
        assert!(help.contains("--out-root"), "{name}: {help}");
        assert!(help.contains("--check"), "{name}: {help}");
    }
}
