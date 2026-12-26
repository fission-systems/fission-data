//! The capture of the Phase 1 fixtures, with the toolchain faked. The fake
//! answers with what the programs of the pinned image printed, so the captured
//! files must be the committed ones, which the shell script with inline Python
//! wrote.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use fission_data::container::{Invocation, Toolchain};
use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::kb::capture::capture_phase1;

use crate::support::{self, Entry};

const FILES: [&str; 5] = [
    "observations/zlib_compress_roundtrip.O0.raw.json",
    "observations/zlib_compress_roundtrip.O2.raw.json",
    "observations/zlib_compress_roundtrip.Os.raw.json",
    "pattern/pattern_fixture.raw.json",
    "pattern/toolchain_comment.raw.json",
];

/// `objdump -d` of the pattern fixture, as the pinned image prints it.
const OBJDUMP: &str = "
/tmp/phase1/pattern_fixture.o:     file format elf64-x86-64


Disassembly of section .text:

0000000000000000 <phase1_pattern_target>:
   0:\t8d 44 7f 07          \tlea    0x7(%rdi,%rdi,2),%eax
   4:\tc3                   \tret
   5:\t66 66 2e 0f 1f 84 00 \tdata16 cs nopw 0x0(%rax,%rax,1)
   c:\t00 00 00 00

0000000000000010 <phase1_pattern_negative>:
  10:\t31 c0                \txor    %eax,%eax
  12:\tc3                   \tret
";

const COMMENT: &[u8] = b"GCC: (GNU) 13.3.0\0";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A toolchain whose programs print and write what the case says.
struct Fake {
    /// The inputs of `objcopy` that have a `.comment` section.
    with_comment: Vec<&'static str>,
    calls: RefCell<Vec<Vec<String>>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            with_comment: vec!["zlib_fixture-O0", "zlib_fixture-O2", "zlib_fixture-Os"],
            calls: RefCell::default(),
        }
    }
}

impl Toolchain for Fake {
    fn image(&self) -> &str {
        "example.invalid/gcc@sha256:0000"
    }

    fn platform(&self) -> &str {
        "linux/amd64"
    }

    fn run(&self, invocation: &Invocation<'_>) -> Result<String> {
        let command: Vec<&str> = invocation.command.to_vec();
        self.calls.borrow_mut().push(
            command
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        );
        assert_eq!(invocation.mounts[0].container, "/tmp/phase1");
        let host = |path: &str| {
            let below = path.strip_prefix("/tmp/phase1/").unwrap();
            invocation.mounts[0].host.join(below)
        };
        let last = command[command.len() - 1];
        Ok(match command[0] {
            "tar" => {
                fs::create_dir_all(host("/tmp/phase1/src/zlib-1.3.1")).unwrap();
                String::new()
            }
            "gcc" if command[1] == "--version" => {
                "gcc (GCC) 13.3.0\nCopyright (C) 2023\n".to_owned()
            }
            "gcc" | "cp" | "./configure" | "make" => String::new(),
            // The program's standard output goes to the file named last.
            "sh" => {
                fs::write(host(last), "crc32=a4ec469b compressed=35 output=27\n").unwrap();
                String::new()
            }
            "objdump" => OBJDUMP.to_owned(),
            "objcopy" => {
                let input = command[command.len() - 2];
                let name = input.rsplit('/').next().unwrap();
                let comment: &[u8] = if self.with_comment.contains(&name) {
                    COMMENT
                } else {
                    b""
                };
                fs::write(host(last), comment).unwrap();
                String::new()
            }
            other => panic!("unexpected program {other}"),
        })
    }
}

/// A repository with the fixture sources and a pinned archive, and its inputs.
fn case() -> (tempfile::TempDir, tempfile::TempDir) {
    let data = support::archive(&[Entry::Directory("zlib-1.3.1/")]);
    let inputs = tempfile::tempdir().unwrap();
    fs::write(inputs.path().join("zlib-1.3.1.tar.gz"), &data).unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    fs::write(
        root.path().join("catalog/sources.toml"),
        format!(
            "[[source]]\nid = \"zlib-1.3.1\"\n\
             archive_url = \"https://example.invalid/zlib-1.3.1.tar.gz\"\n\
             archive_sha256 = \"{}\"\narchive_bytes = {}\narchive_root = \"zlib-1.3.1\"\n",
            sha256_hex(&data),
            data.len()
        ),
    )
    .unwrap();
    let fixtures = root.path().join("fixtures/phase1");
    fs::create_dir_all(&fixtures).unwrap();
    for name in ["zlib_fixture.c", "pattern_fixture.c"] {
        fs::copy(
            repository().join("fixtures/phase1").join(name),
            fixtures.join(name),
        )
        .unwrap();
    }
    (root, inputs)
}

fn capture(root: &Path, inputs: &Path, tools: &Fake) -> Result<Vec<String>> {
    let mut report = Vec::new();
    capture_phase1(root, inputs, root, tools, &mut |line| {
        report.push(line.to_owned());
    })?;
    Ok(report)
}

#[test]
fn the_captured_files_are_the_committed_ones() {
    let (root, inputs) = case();
    let tools = Fake::new();

    let report = capture(root.path(), inputs.path(), &tools).unwrap();

    for name in FILES {
        let path = format!("fixtures/phase1/{name}");
        assert_eq!(
            fs::read_to_string(root.path().join(&path)).unwrap(),
            fs::read_to_string(repository().join(&path)).unwrap(),
            "{name}"
        );
    }
    assert_eq!(report.len(), FILES.len(), "{report:#?}");
}

#[test]
fn the_fixtures_are_built_as_the_script_built_them() {
    let (root, inputs) = case();
    let tools = Fake::new();

    capture(root.path(), inputs.path(), &tools).unwrap();

    let calls = tools.calls.borrow();
    let ran = |command: &[&str]| calls.iter().any(|call| call == command);
    assert!(ran(&[
        "gcc",
        "-O2",
        "-fno-ident",
        "-c",
        "/work/fixtures/phase1/pattern_fixture.c",
        "-o",
        "/tmp/phase1/pattern_fixture.o",
    ]));
    assert!(ran(&[
        "make",
        "-s",
        "-j1",
        "libz.a",
        "CFLAGS=-Os -fno-ident"
    ]));
    assert!(ran(&[
        "gcc",
        "-Os",
        "-fno-ident",
        "-I.",
        "/work/fixtures/phase1/zlib_fixture.c",
        "libz.a",
        "-o",
        "/tmp/phase1/zlib_fixture-Os",
    ]));
}

#[test]
fn a_program_without_a_comment_section_is_refused() {
    let (root, inputs) = case();
    let mut tools = Fake::new();
    tools.with_comment.retain(|name| *name != "zlib_fixture-O2");

    let error = capture(root.path(), inputs.path(), &tools).unwrap_err();

    assert_eq!(error.to_string(), "zlib_fixture-O2 has no .comment section");
    assert!(!root.path().join("fixtures/phase1/pattern").exists());
}

#[test]
fn an_object_built_without_ident_must_have_no_comment_section() {
    let (root, inputs) = case();
    let mut tools = Fake::new();
    tools.with_comment.push("pattern_fixture.o");

    let error = capture(root.path(), inputs.path(), &tools).unwrap_err();

    assert_eq!(
        error.to_string(),
        "pattern_fixture.o unexpectedly carries a .comment section"
    );
}

#[test]
fn an_archive_that_is_not_the_pinned_one_runs_nothing() {
    let (root, inputs) = case();
    fs::write(inputs.path().join("zlib-1.3.1.tar.gz"), b"other").unwrap();
    let tools = Fake::new();

    let error = capture(root.path(), inputs.path(), &tools).unwrap_err();

    assert!(
        error
            .to_string()
            .ends_with("zlib-1.3.1.tar.gz: does not match pinned archive digest"),
        "{error}"
    );
    assert!(tools.calls.borrow().is_empty());
}
