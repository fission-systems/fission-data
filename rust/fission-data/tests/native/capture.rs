//! The capture of the Phase 1 fixtures, with the toolchain faked. The fake
//! answers with what the committed captures say the pinned image showed, so
//! the captured files must be the committed ones.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use fission_data::container::{Invocation, Toolchain};
use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::json::parse;
use fission_data::kb::capture::{capture, keep};
use fission_data::value::Value;

use crate::support::{self, Elf, Entry};

const FILES: [&str; 5] = [
    "fixtures/phase1/observations/zlib_compress_roundtrip.O0.raw.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.O2.raw.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.Os.raw.json",
    "fixtures/phase1/pattern/pattern_fixture.raw.json",
    "fixtures/phase1/pattern/toolchain_comment.raw.json",
];

const COMMENT: &[u8] = b"GCC: (GNU) 13.3.0\0";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A committed capture.
fn committed(path: &str) -> Value {
    parse(&fs::read_to_string(repository().join(path)).unwrap()).unwrap()
}

fn text(value: &Value, keys: &[&str]) -> String {
    let mut value = value;
    for key in keys {
        value = value.at(key).unwrap();
    }
    value.as_str().unwrap().to_owned()
}

fn observation(variant: &str) -> Value {
    committed(FILES.iter().find(|path| path.contains(variant)).unwrap())
}

/// A program as the fake links it.
fn program(comment: &[u8]) -> Vec<u8> {
    Elf {
        comment,
        ..Elf::default()
    }
    .build()
}

/// An object with the pattern functions that the committed capture holds.
fn pattern_object(comment: &[u8]) -> Vec<u8> {
    let capture = committed(FILES[3]);
    let Value::Dict(functions) = capture.at("functions").unwrap() else {
        panic!("functions");
    };
    let mut code = Vec::new();
    let mut placed = Vec::new();
    for (name, function) in functions {
        let digits = text(function, &["bytes_hex"]);
        let bytes: Vec<u8> = (0..digits.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
            .collect();
        placed.push((name.as_str(), code.len() as u64, bytes.len() as u64));
        code.extend(bytes);
    }
    let symbols: Vec<support::Sym<'_>> = placed
        .into_iter()
        .map(|(name, value, size)| (name, 2, 1, 1, value, size))
        .collect();
    Elf {
        text: &code,
        symbols: &symbols,
        comment,
        ..Elf::default()
    }
    .build()
}

/// A toolchain whose programs print and write what the case says.
struct Fake {
    /// The linked programs and objects that have a `.comment` section.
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

    fn comment(&self, path: &str) -> &'static [u8] {
        let name = path.rsplit('/').next().unwrap();
        if self.with_comment.contains(&name) {
            COMMENT
        } else {
            b""
        }
    }

    fn ran(&self, command: &[&str]) -> bool {
        self.calls.borrow().iter().any(|call| call == command)
    }
}

impl Toolchain for Fake {
    fn image(&self) -> &str {
        "docker.io/library/gcc:13.3.0@sha256:1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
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
        let build = &invocation.mounts[0];
        assert_eq!(build.container, "/tmp/functiondb-build");
        let host = |path: &str| {
            let below = path.strip_prefix("/tmp/functiondb-build/").unwrap();
            build.host.join(below)
        };
        let version = text(&observation(".O2."), &["toolchain", "version"]);
        Ok(match command.as_slice() {
            ["tar", ..] => {
                fs::create_dir_all(build.host.join("zlib-1.3.1")).unwrap();
                String::new()
            }
            ["gcc", "--version"] => format!("{version}\nCopyright (C) 2023\n"),
            ["gcc", "-dumpmachine"] => "x86_64-linux-gnu\n".to_owned(),
            ["gcc", .., "-c", _, "-o", object] => {
                fs::write(host(object), pattern_object(self.comment(object))).unwrap();
                String::new()
            }
            ["gcc", .., "libz.a", "-o", linked] => {
                fs::write(host(linked), program(self.comment(linked))).unwrap();
                String::new()
            }
            ["./configure", ..] | ["make", ..] | ["ar", ..] => String::new(),
            ["uname", "-s"] => "Linux\n".to_owned(),
            ["uname", "-m"] => "x86_64\n".to_owned(),
            ["getconf", "LONG_BIT"] => "64\n".to_owned(),
            ["getconf", "GNU_LIBC_VERSION"] => {
                text(&observation(".O2."), &["environment", "libc"]) + "\n"
            }
            // The fixture, whose two streams and exit status go to files.
            ["sh", .., linked] => {
                let variant = format!(".{}.", linked.rsplit('-').next().unwrap());
                let observed = observation(&variant);
                let exit_code = observed.at("exit_code").unwrap().to_string();
                for (name, content) in [
                    ("stdout", text(&observed, &["stdout"])),
                    ("stderr", text(&observed, &["stderr"])),
                    ("status", exit_code),
                ] {
                    fs::write(build.host.join(name), content).unwrap();
                }
                String::new()
            }
            other => panic!("unexpected command {other:?}"),
        })
    }
}

/// A repository with the pinned catalog of this one, its fixture sources and
/// an archive in place of zlib, and its inputs.
fn case() -> (tempfile::TempDir, tempfile::TempDir) {
    let data = support::archive(&[Entry::Directory("zlib-1.3.1/")]);
    let inputs = tempfile::tempdir().unwrap();
    fs::write(inputs.path().join("zlib-1.3.1.tar.gz"), &data).unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    let catalog: String = fs::read_to_string(repository().join("catalog/sources.toml"))
        .unwrap()
        .lines()
        .map(|line| {
            if line.starts_with("archive_sha256 = ") {
                format!("archive_sha256 = \"{}\"\n", sha256_hex(&data))
            } else if line.starts_with("archive_bytes = ") {
                format!("archive_bytes = {}\n", data.len())
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    fs::write(root.path().join("catalog/sources.toml"), catalog).unwrap();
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

#[test]
fn the_captured_files_are_the_committed_ones() {
    let (root, inputs) = case();

    let files = capture(root.path(), inputs.path(), &Fake::new()).unwrap();

    assert_eq!(files.keys().collect::<Vec<_>>(), FILES);
    let linked = sha256_hex(&program(COMMENT));
    for (path, content) in &files {
        let expected = fs::read_to_string(repository().join(path)).unwrap();
        // The measured executable cannot be reproduced here, so the digest of
        // the linked one stands in for its digest.
        let content = if path.contains("/observations/") {
            assert!(content.contains(&linked), "{path}");
            content.replace(&linked, &text(&committed(path), &["executable_sha256"]))
        } else {
            content.clone()
        };
        assert_eq!(content, expected, "{path}");
    }
}

#[test]
fn the_fixtures_are_built_as_the_function_builds_build_them() {
    let (root, inputs) = case();
    let tools = Fake::new();

    capture(root.path(), inputs.path(), &tools).unwrap();

    assert!(tools.ran(&[
        "gcc",
        "-O2",
        "-fno-ident",
        "-c",
        "/fixtures/pattern_fixture.c",
        "-o",
        "/tmp/functiondb-build/pattern_fixture.o",
    ]));
    assert!(tools.ran(&["make", "-j1", "libz.a", "CFLAGS=-g -Os -fno-ident"]));
    assert!(tools.ran(&[
        "gcc",
        "-Os",
        "-fno-ident",
        "-I.",
        "/fixtures/zlib_fixture.c",
        "libz.a",
        "-o",
        "/tmp/functiondb-build/zlib_fixture-Os",
    ]));
}

#[test]
fn a_program_without_a_comment_section_is_refused() {
    let (root, inputs) = case();
    let mut tools = Fake::new();
    tools.with_comment.retain(|name| *name != "zlib_fixture-O2");

    let error = capture(root.path(), inputs.path(), &tools).unwrap_err();

    assert_eq!(error.to_string(), "zlib_fixture-O2 has no .comment section");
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

#[test]
fn captures_are_written_below_the_output_root_and_checked_there() {
    let base = tempfile::tempdir().unwrap();
    let file = base.path().join("fixtures/a.json");
    let mut report = Vec::new();
    let mut run = |content: &str, check: bool| {
        keep(
            base.path(),
            "fixtures/a.json",
            content,
            check,
            &mut |line| report.push(line.to_owned()),
        )
        .unwrap()
    };

    assert!(!run("one\n", true));
    assert!(!base.path().join("fixtures").exists());
    assert!(run("one\n", false));
    assert!(run("one\n", true));
    assert!(!run("two\n", true));

    assert_eq!(fs::read_to_string(file).unwrap(), "one\n");
    assert_eq!(
        report,
        [
            "differs: fixtures/a.json",
            "wrote fixtures/a.json",
            "differs: fixtures/a.json",
        ]
    );
}
