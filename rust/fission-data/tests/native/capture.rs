//! The capture of the Phase 1 fixtures, with the toolchains faked. The fakes
//! answer with what the committed captures say the pinned images showed, so
//! the captured files must be the committed ones.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use fission_data::container::{Invocation, Toolchain};
use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::json::parse;
use fission_data::kb::capture::{capture, keep, Capture};
use fission_data::toolchains::PINS;
use fission_data::value::Value;

use crate::support::{self, Elf, Entry};

/// Every file of a capture, sorted.
const FILES: [&str; 8] = [
    "fixtures/phase1/observations/zlib_compress_roundtrip.O0.raw.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.O0.replay.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.O2.raw.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.O2.replay.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.Os.raw.json",
    "fixtures/phase1/observations/zlib_compress_roundtrip.Os.replay.json",
    PATTERN,
    COMMENTS,
];
const PATTERN: &str = "fixtures/phase1/pattern/pattern_fixture.raw.json";
const COMMENTS: &str = "fixtures/phase1/pattern/toolchain_comment.raw.json";

const COMMENT: &[u8] = b"GCC: (GNU) 13.3.0\0";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A committed capture.
fn committed(path: &str) -> Value {
    parse(&fs::read_to_string(repository().join(path)).unwrap()).unwrap()
}

fn at(value: &Value, keys: &[&str]) -> Value {
    keys.iter()
        .fold(value.clone(), |value, key| value.at(key).unwrap().clone())
}

fn text(value: &Value, keys: &[&str]) -> String {
    at(value, keys).as_str().unwrap().to_owned()
}

fn unhex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// The committed observation of the run of `variant`.
fn observation(variant: &str) -> Value {
    committed(&format!(
        "fixtures/phase1/observations/zlib_compress_roundtrip.{variant}.raw.json"
    ))
}

/// An object or program with these functions, one after the other in `.text`.
fn elf(comment: &[u8], functions: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut symbols: Vec<support::Sym<'_>> = Vec::new();
    for (name, bytes) in functions {
        symbols.push((name, 2, 1, 1, code.len() as u64, bytes.len() as u64));
        code.extend(bytes);
    }
    Elf {
        text: &code,
        symbols: &symbols,
        comment,
        ..Elf::default()
    }
    .build()
}

/// An object with the pattern functions that the committed capture holds.
fn pattern_object(comment: &[u8]) -> Vec<u8> {
    let Value::Dict(functions) = at(&committed(PATTERN), &["functions"]) else {
        panic!("functions");
    };
    let functions: Vec<_> = functions
        .iter()
        .map(|(name, function)| (name.clone(), unhex(&text(function, &["bytes_hex"]))))
        .collect();
    elf(comment, &functions)
}

/// A linked program whose functions start as the committed capture of `key`
/// says.
fn linked_program(comment: &[u8], key: &str) -> Vec<u8> {
    let Value::List(starts) = at(&committed(PATTERN), &[key, "function_starts"]) else {
        panic!("function starts");
    };
    let functions: Vec<_> = starts
        .iter()
        .map(|start| (text(start, &["name"]), unhex(&text(start, &["bytes_hex"]))))
        .collect();
    elf(comment, &functions)
}

/// A toolchain whose programs print and write what the case says.
struct Fake {
    image: String,
    version: String,
    /// Whether this is the toolchain that no rule may match.
    other: bool,
    /// The linked programs and objects that have a `.comment` section.
    with_comment: Vec<&'static str>,
    calls: RefCell<Vec<Vec<String>>>,
}

impl Fake {
    /// The toolchain of the datasets.
    fn pinned() -> Self {
        let observed = observation("O2");
        Self {
            image: text(&observed, &["image"]),
            version: text(&observed, &["toolchain", "version"]),
            other: false,
            with_comment: vec!["zlib_fixture-O0", "zlib_fixture-O2", "zlib_fixture-Os"],
            calls: RefCell::default(),
        }
    }

    fn other() -> Self {
        let negative = at(&committed(COMMENTS), &["negative"]);
        Self {
            image: text(&negative, &["image"]),
            version: text(&negative, &["compiler"]),
            other: true,
            with_comment: Vec::new(),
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
        &self.image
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
        Ok(match command.as_slice() {
            ["tar", ..] => {
                fs::create_dir_all(build.host.join("zlib-1.3.1")).unwrap();
                String::new()
            }
            ["gcc", "--version"] => format!("{}\nCopyright (C) 2023\n", self.version),
            ["gcc", "-dumpmachine"] => "x86_64-linux-gnu\n".to_owned(),
            ["gcc", .., "-c", _, "-o", object] => {
                fs::write(host(object), pattern_object(self.comment(object))).unwrap();
                String::new()
            }
            ["gcc", .., "libz.a", "-o", linked] => {
                let program = if self.other {
                    let negative = at(&committed(COMMENTS), &["negative"]);
                    let comment = unhex(&text(&negative, &["comment_hex"]));
                    linked_program(&comment, "other_toolchain")
                } else {
                    elf(self.comment(linked), &[])
                };
                fs::write(host(linked), program).unwrap();
                String::new()
            }
            ["gcc", .., "-o", linked] => {
                fs::write(host(linked), linked_program(b"", "linked")).unwrap();
                String::new()
            }
            ["sh", "-c", script] if script.contains("layout_probes") => {
                let probes = build.host.join("zlib-1.3.1/layout_probes");
                let mut names: Vec<String> = fs::read_dir(&probes)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect();
                names.sort();
                names
                    .into_iter()
                    .map(|name| {
                        let name = name.strip_suffix(".c").unwrap();
                        format!("PASS {name}\n")
                    })
                    .collect()
            }
            ["./configure", ..] | ["ar", ..] => String::new(),
            ["make", ..] => {
                let root = build.host.join("zlib-1.3.1");
                fs::create_dir_all(&root).unwrap();
                fs::write(root.join("libz.a"), b"!<arch>\n").unwrap();
                String::new()
            }
            ["uname", "-s"] => "Linux\n".to_owned(),
            ["uname", "-m"] => "x86_64\n".to_owned(),
            ["getconf", "LONG_BIT"] => "64\n".to_owned(),
            ["getconf", "GNU_LIBC_VERSION"] => {
                text(&observation("O2"), &["environment", "libc"]) + "\n"
            }
            // The fixture, whose two streams and exit status go to files.
            ["sh", .., linked] => {
                let observed = observation(linked.rsplit('-').next().unwrap());
                for (name, content) in [
                    ("stdout", text(&observed, &["stdout"])),
                    ("stderr", text(&observed, &["stderr"])),
                    ("status", at(&observed, &["exit_code"]).to_string()),
                ] {
                    fs::write(build.host.join(name), content).unwrap();
                }
                String::new()
            }
            other => panic!("unexpected command {other:?}"),
        })
    }
}

/// A repository with the pinned catalog of this one, its fixture sources, a
/// FunctionDB without functions and an archive in place of zlib, and its
/// inputs.
fn case() -> (tempfile::TempDir, tempfile::TempDir) {
    let data = support::archive(&[Entry::Directory("zlib-1.3.1/")]);
    let inputs = tempfile::tempdir().unwrap();
    fs::write(inputs.path().join("zlib-1.3.1.tar.gz"), &data).unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    let sources = fs::read_to_string(repository().join("catalog/sources.toml")).unwrap();
    let pinned: String = sources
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
    fs::write(root.path().join("catalog/sources.toml"), pinned).unwrap();
    for path in [
        "catalog/matrix.toml",
        "catalog/provenance.toml",
        "catalog/licenses.toml",
        "licenses/zlib.LICENSE",
        PINS,
    ] {
        let target = root.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(repository().join(path), target).unwrap();
    }
    fs::create_dir_all(root.path().join("schemas")).unwrap();
    fs::copy(
        repository().join("schemas/matrix.schema.json"),
        root.path().join("schemas/matrix.schema.json"),
    )
    .unwrap();
    for variant in ["O0", "O2", "Os"] {
        let directory = root.path().join(format!(
            "databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}"
        ));
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("functions.jsonl"), b"").unwrap();
        let types = root.path().join(format!(
            "databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}"
        ));
        fs::create_dir_all(&types).unwrap();
        fs::copy(
            repository().join(format!(
                "databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}/types.jsonl"
            )),
            types.join("types.jsonl"),
        )
        .unwrap();
    }
    let fixtures = root.path().join("fixtures/phase1");
    fs::create_dir_all(&fixtures).unwrap();
    for name in ["zlib_fixture.c", "pattern_fixture.c", "pattern_main.c"] {
        fs::copy(
            repository().join("fixtures/phase1").join(name),
            fixtures.join(name),
        )
        .unwrap();
    }
    (root, inputs)
}

fn captured(root: &Path, inputs: &Path, tools: &Fake) -> Result<Capture> {
    capture(root, inputs, tools, &Fake::other())
}

#[test]
fn the_captured_files_are_the_committed_ones() {
    let (root, inputs) = case();

    let files = captured(root.path(), inputs.path(), &Fake::pinned())
        .unwrap()
        .files;

    assert_eq!(files.keys().collect::<Vec<_>>(), FILES);
    let linked = sha256_hex(&elf(COMMENT, &[]));
    for (path, content) in &files {
        let expected = fs::read_to_string(repository().join(path)).unwrap();
        // The measured executable cannot be reproduced here, so the digest of
        // the linked one stands in for its digest, and a replay names the
        // digest of the observation that holds it.
        let content = if path.contains("/observations/") {
            assert!(content.contains(&linked), "{path}");
            let measured = text(&committed(path), &["executable_sha256"]);
            let content = content.replace(&linked, &measured);
            match path.strip_suffix(".replay.json") {
                Some(run) => {
                    let run = format!("{run}.raw.json");
                    content.replace(
                        &sha256_hex(files[&run].as_bytes()),
                        &sha256_hex(&fs::read(repository().join(&run)).unwrap()),
                    )
                }
                None => content,
            }
        } else {
            content.clone()
        };
        assert_eq!(content, expected, "{path}");
    }
}

#[test]
fn the_fixtures_are_built_as_the_function_builds_build_them() {
    let (root, inputs) = case();
    let tools = Fake::pinned();
    let other = Fake::other();

    capture(root.path(), inputs.path(), &tools, &other).unwrap();

    assert!(tools.ran(&[
        "gcc",
        "-O2",
        "-fno-ident",
        "-c",
        "/fixtures/pattern_fixture.c",
        "-o",
        "/tmp/functiondb-build/pattern_fixture.o",
    ]));
    assert!(tools.ran(&[
        "gcc",
        "-O2",
        "-fno-ident",
        "/fixtures/pattern_main.c",
        "/fixtures/pattern_fixture.c",
        "-o",
        "/tmp/functiondb-build/pattern_program",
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
    assert!(other.ran(&["make", "-j1", "libz.a", "CFLAGS=-g -O2 -fno-ident"]));
    assert!(other.ran(&[
        "gcc",
        "-O2",
        "-fno-ident",
        "-I.",
        "/fixtures/zlib_fixture.c",
        "libz.a",
        "-o",
        "/tmp/functiondb-build/zlib_fixture-O2-gcc-14.4.0",
    ]));
}

#[test]
fn a_program_without_a_comment_section_is_refused() {
    let (root, inputs) = case();
    let mut tools = Fake::pinned();
    tools.with_comment.retain(|name| *name != "zlib_fixture-O2");

    let error = captured(root.path(), inputs.path(), &tools).unwrap_err();

    assert_eq!(error.to_string(), "zlib_fixture-O2 has no .comment section");
}

#[test]
fn an_object_built_without_ident_must_have_no_comment_section() {
    let (root, inputs) = case();
    let mut tools = Fake::pinned();
    tools.with_comment.push("pattern_fixture.o");

    let error = captured(root.path(), inputs.path(), &tools).unwrap_err();

    assert_eq!(
        error.to_string(),
        "pattern_fixture.o unexpectedly carries a .comment section"
    );
}

#[test]
fn an_archive_that_is_not_the_pinned_one_runs_nothing() {
    let (root, inputs) = case();
    fs::write(inputs.path().join("zlib-1.3.1.tar.gz"), b"other").unwrap();
    let tools = Fake::pinned();
    let other = Fake::other();

    let error = capture(root.path(), inputs.path(), &tools, &other).unwrap_err();

    assert!(
        error
            .to_string()
            .ends_with("zlib-1.3.1.tar.gz: does not match pinned archive digest"),
        "{error}"
    );
    assert!(tools.calls.borrow().is_empty());
    assert!(other.calls.borrow().is_empty());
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
