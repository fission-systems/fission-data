//! `cargo xtask build-typedb` on repositories that need no container.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn repository(sources: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    fs::write(root.path().join("catalog/sources.toml"), sources).unwrap();
    fs::write(
        root.path().join("catalog/provenance.toml"),
        "[[provenance]]\nid = \"pkg-1.0\"\nlicense = \"Zlib\"\n",
    )
    .unwrap();
    root
}

fn build_typedb(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["build-typedb", "--inputs"])
        .arg(root.join("inputs"))
        .arg("--root")
        .arg(root)
        .output()
        .unwrap()
}

const TOOLCHAIN: &str = "[toolchain]\nfunction_toolchain_image = \"gcc@sha256:00\"\n\
                         function_toolchain_platform = \"linux/amd64\"\n";

#[test]
fn a_catalog_without_type_builds_builds_nothing() {
    let root = repository(&format!("source = []\n{TOOLCHAIN}"));

    let output = build_typedb(root.path());

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "no [[type_build]] entries in catalog/sources.toml\n"
    );
}

#[test]
fn a_missing_archive_fails_the_command_before_a_container_runs() {
    let root = repository(&format!(
        "{TOOLCHAIN}[[source]]\nid = \"pkg-1.0\"\n\
         archive_url = \"https://example.invalid/pkg-1.0.tar.gz\"\n\
         [[type_build]]\nid = \"types/pkg/1.0/linux-x86_64-gcc-13.3.0/O2\"\n\
         source = \"pkg-1.0\"\n"
    ));

    let output = build_typedb(root.path());

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: missing "), "{stderr}");
    assert!(stderr.contains("pkg-1.0.tar.gz"), "{stderr}");
}
