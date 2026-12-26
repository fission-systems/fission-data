//! `cargo xtask build-typedb` on repositories that need no container.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn source_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn repository(sources: &str, matrix: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for directory in ["catalog", "schemas", "toolchains", "licenses"] {
        fs::create_dir_all(root.path().join(directory)).unwrap();
    }
    for path in ["schemas/matrix.schema.json", "toolchains/toolchains.toml"] {
        fs::copy(source_repository().join(path), root.path().join(path)).unwrap();
    }
    fs::write(root.path().join("catalog/sources.toml"), sources).unwrap();
    fs::write(root.path().join("catalog/matrix.toml"), matrix).unwrap();
    fs::write(
        root.path().join("catalog/provenance.toml"),
        "[[provenance]]\nid = \"pkg-1.0\"\nstatus = \"verified\"\nlicense = \"Zlib\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("catalog/licenses.toml"),
        "[[license]]\nid = \"Zlib\"\nspdx = \"Zlib\"\nstatus = \"verified\"\n\
         text = \"licenses/pkg.LICENSE\"\n",
    )
    .unwrap();
    fs::write(root.path().join("licenses/pkg.LICENSE"), "test license\n").unwrap();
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

const TARGET: &str = r#"schema_version = 1

[[target]]
id = "x86_64-linux"
platform = "linux-x86_64"
container_platform = "linux/amd64"
triples = ["x86_64-linux-gnu", "x86_64-unknown-linux-gnu"]
architecture = "x86_64"
os = "linux"
abi = "sysv"
endianness = "little"
pointer_bits = 64
"#;

const LIBRARY: &str = r#"
[[library]]
name = "pkg"
version = "1.0"
language = "c"
source = "pkg-1.0"
datasets = ["functions", "types"]
toolchains = ["gcc-13.3.0"]
targets = ["x86_64-linux"]
optimizations = ["O2"]
flags = ["-g", "-O2", "-fno-ident"]
make = ["make", "-j1", "libz.a", "CFLAGS={flags}"]
archive = "libz.a"
"#;

const TOOLCHAIN: &str = "[toolchain]\nfunction_toolchain_image = \"gcc@sha256:00\"\n\
                         function_toolchain_platform = \"linux/amd64\"\n";

#[test]
fn a_catalog_without_type_builds_builds_nothing() {
    let root = repository(&format!("source = []\n{TOOLCHAIN}"), TARGET);

    let output = build_typedb(root.path());

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "no [[type_build]] entries in catalog/matrix.toml\n"
    );
}

#[test]
fn a_missing_archive_fails_the_command_before_a_container_runs() {
    let root = repository(
        &format!(
            "{TOOLCHAIN}[[source]]\nid = \"pkg-1.0\"\n\
             kind = \"source-archive\"\nrepository = \"https://example.invalid/pkg\"\n\
             revision = \"v1.0\"\ncommit = \"{}\"\n\
             archive_url = \"https://example.invalid/pkg-1.0.tar.gz\"\n\
             archive_sha256 = \"{}\"\narchive_bytes = 1\narchive_root = \"pkg-1.0\"\n",
            "0".repeat(40),
            "0".repeat(64)
        ),
        &format!("{TARGET}{LIBRARY}"),
    );

    let output = build_typedb(root.path());

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: missing "), "{stderr}");
    assert!(stderr.contains("pkg-1.0.tar.gz"), "{stderr}");
}
