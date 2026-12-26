//! The Phase 1 fixtures of the knowledge base (`fixtures/phase1/`), captured
//! from pinned zlib in the toolchain container: what a program linked against
//! it printed at each optimization level, the bytes of the two pattern
//! functions and the `.comment` section of the linked programs. The FKB zlib
//! builder ([`zlib`](super::zlib)) reads these files.

use std::path::Path;

use crate::compile;
use crate::container::{Invocation, Mount, Toolchain};
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::json::indented;
use crate::kb::zlib::VARIANTS;
use crate::text::{decode, join, load_toml, read_bytes, split_lines};
use crate::value::Value;

/// Where the capture builds in the container. The observations record the
/// paths of the programs it runs.
const WORK: &str = "/tmp/phase1";
const ARCHIVE: &str = "/inputs/source.tar.gz";
/// The directory of the fixtures below the repository root.
const FIXTURES: &str = "fixtures/phase1";
const MOUNTED_FIXTURES: &str = "/work/fixtures/phase1";
const SOURCE: &str = "zlib-1.3.1";
const VERSION: &str = "1.3.1";
const SCENARIO: &str = "zlib-compress-roundtrip";
const PATTERN_FUNCTIONS: [&str; 2] = ["phase1_pattern_target", "phase1_pattern_negative"];

fn strings<'a>(items: impl IntoIterator<Item = &'a str>) -> Value {
    Value::List(items.into_iter().map(Value::str).collect())
}

fn write(out_root: &Path, name: &str, value: &Value, report: &mut dyn FnMut(&str)) -> Result<()> {
    let relative = format!("{FIXTURES}/{name}");
    let path = join(out_root, &relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    std::fs::write(&path, indented(value)? + "\n").map_err(|error| Error::os(&error, &path))?;
    report(&format!("wrote {relative}"));
    Ok(())
}

/// The bytes of each pattern function in an `objdump -d` listing.
fn pattern_bytes(listing: &str) -> Vec<(&'static str, Vec<u8>)> {
    let mut found: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let mut current = None;
    for line in split_lines(listing) {
        if line.ends_with(">:") {
            if let Some((_, rest)) = line.split_once('<') {
                let name = rest.split('>').next().unwrap_or(rest);
                current = PATTERN_FUNCTIONS
                    .iter()
                    .find(|wanted| **wanted == name)
                    .map(|wanted| {
                        found.push((wanted, Vec::new()));
                        found.len() - 1
                    });
                continue;
            }
        }
        // The second column of an instruction line holds its bytes.
        let column = line.split('\t').nth(1);
        if let (Some(index), Some(column)) = (current, column) {
            let digits: String = column.split_whitespace().collect();
            if let Some(bytes) = hex_bytes(&digits) {
                found[index].1.extend(bytes);
            }
        }
    }
    found
}

fn hex_bytes(digits: &str) -> Option<Vec<u8>> {
    if digits.len() % 2 != 0 || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Builds pinned zlib and the two fixtures in the toolchain and writes the
/// five fixture files below `out_root`, reporting one line for each.
pub fn capture_phase1(
    root: &Path,
    inputs: &Path,
    out_root: &Path,
    tools: &dyn Toolchain,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let source = sources
        .at("source")?
        .items()?
        .into_iter()
        .find(|source| {
            source
                .at("id")
                .is_ok_and(|id| id.as_str().ok() == Some(SOURCE))
        })
        .ok_or_else(|| Error::value(format!("no source {SOURCE} in catalog/sources.toml")))?;
    let (archive, data) = compile::pinned_archive(inputs, &source)?;
    let archive = std::path::absolute(&archive).map_err(|error| Error::os(&error, &archive))?;
    let tree = source.at("archive_root")?.as_str()?;
    compile::check_members(&data, tree)?;

    let fixtures = join(root, FIXTURES);
    let fixtures = std::path::absolute(&fixtures).map_err(|error| Error::os(&error, &fixtures))?;
    let fixture_digest =
        |name: &str| Ok::<_, Error>(sha256_hex(&read_bytes(&join(&fixtures, name))?));

    let work = tempfile::tempdir().map_err(|error| Error::os(&error, &std::env::temp_dir()))?;
    let work = work.path();
    let unpacked = work.join("src");
    std::fs::create_dir(&unpacked).map_err(|error| Error::os(&error, &unpacked))?;
    let mounts = [
        Mount {
            host: work,
            container: WORK,
            read_only: false,
        },
        Mount {
            host: &archive,
            container: ARCHIVE,
            read_only: true,
        },
        Mount {
            host: &fixtures,
            container: MOUNTED_FIXTURES,
            read_only: true,
        },
    ];
    let run = |cwd: &str, env: &[(&str, &str)], command: &[&str]| {
        tools.run(&Invocation {
            mounts: &mounts,
            cwd,
            env,
            command,
        })
    };

    let source_directory = format!("{WORK}/src/{tree}");
    let into = format!("{WORK}/src");
    run(
        WORK,
        &[],
        &["tar", "-xzf", ARCHIVE, "--no-same-owner", "-C", &into],
    )?;
    let gcc = run(&source_directory, &[], &["gcc", "--version"])?;
    let gcc = split_lines(&gcc).first().copied().unwrap_or("").to_owned();

    let pattern_source = format!("{MOUNTED_FIXTURES}/pattern_fixture.c");
    let pattern_object = format!("{WORK}/pattern_fixture.o");
    run(
        &source_directory,
        &[],
        &[
            "gcc",
            "-O2",
            "-fno-ident",
            "-c",
            &pattern_source,
            "-o",
            &pattern_object,
        ],
    )?;

    let mut observations = Vec::new();
    for variant in VARIANTS {
        let directory = format!("{WORK}/build-{variant}");
        run(WORK, &[], &["cp", "-R", &source_directory, &directory])?;
        let env = [("CC", "gcc"), ("AR", "ar"), ("RANLIB", "ranlib")];
        run(&directory, &env, &["./configure", "--static"])?;
        // As the script did: a tree that cannot be cleaned is still built.
        let _ = run(&directory, &env, &["make", "-s", "-j1", "clean"]);
        let level = format!("-{variant}");
        let cflags = format!("CFLAGS={level} -fno-ident");
        run(&directory, &env, &["make", "-s", "-j1", "libz.a", &cflags])?;
        let program = format!("{WORK}/zlib_fixture-{variant}");
        let fixture = format!("{MOUNTED_FIXTURES}/zlib_fixture.c");
        run(
            &directory,
            &[],
            &[
                "gcc",
                &level,
                "-fno-ident",
                "-I.",
                &fixture,
                "libz.a",
                "-o",
                &program,
            ],
        )?;
        // Standard output goes to a file, so what the command returns is
        // standard error.
        let output = format!("stdout-{variant}.txt");
        let target = format!("{WORK}/{output}");
        let stderr = run(
            &directory,
            &[],
            &["sh", "-c", "\"$1\" > \"$2\"", "sh", &program, &target],
        )?;
        let stdout = read_bytes(&work.join(&output))?;
        observations.push((variant, program, decode(&stdout)?.to_owned(), stderr));
    }

    let listing = run(WORK, &[], &["objdump", "-d", &pattern_object])?;
    let comment = |file: &str| -> Result<Vec<u8>> {
        let extracted = work.join("comment.bin");
        if extracted.exists() {
            std::fs::remove_file(&extracted).map_err(|error| Error::os(&error, &extracted))?;
        }
        let input = format!("{WORK}/{file}");
        let output = format!("{WORK}/comment.bin");
        run(
            WORK,
            &[],
            &[
                "objcopy",
                "-O",
                "binary",
                "--only-section=.comment",
                "--set-section-flags",
                ".comment=alloc",
                &input,
                &output,
            ],
        )?;
        if extracted.exists() {
            read_bytes(&extracted)
        } else {
            Ok(Vec::new())
        }
    };
    let mut linked = Vec::new();
    for variant in VARIANTS {
        let artifact = format!("zlib_fixture-{variant}");
        let section = comment(&artifact)?;
        if section.is_empty() {
            return Err(Error::value(format!("{artifact} has no .comment section")));
        }
        let texts = section
            .split(|&byte| byte == 0)
            .filter(|text| !text.is_empty())
            .map(|text| decode(text).map(Value::str))
            .collect::<Result<Vec<_>>>()?;
        linked.push((
            variant.to_owned(),
            Value::table([
                ("artifact", Value::Str(artifact)),
                ("comment_hex", Value::Str(hex(&section))),
                ("comment_sha256", Value::Str(sha256_hex(&section))),
                ("comment_strings", Value::List(texts)),
            ]),
        ));
    }
    if !comment("pattern_fixture.o")?.is_empty() {
        return Err(Error::value(
            "pattern_fixture.o unexpectedly carries a .comment section",
        ));
    }

    let zlib_digest = fixture_digest("zlib_fixture.c")?;
    for (variant, program, stdout, stderr) in observations {
        let flags = [format!("-{variant}"), "-fno-ident".to_owned()];
        let flags = || strings(flags.iter().map(String::as_str));
        let observation = Value::table([
            ("scenario", Value::str(SCENARIO)),
            ("fixture", Value::str(format!("{FIXTURES}/zlib_fixture.c"))),
            ("fixture_sha256", Value::str(&zlib_digest)),
            ("command", Value::List(vec![Value::Str(program)])),
            ("argv", Value::List(Vec::new())),
            // A program that fails stops the capture.
            ("exit_code", Value::Int(0)),
            ("stdout", Value::Str(stdout)),
            ("stderr", Value::Str(stderr)),
            (
                "toolchain",
                Value::table([
                    ("family", Value::str("gcc")),
                    ("version", Value::str(&gcc)),
                    ("target", Value::str("x86_64-linux-gnu")),
                ]),
            ),
            (
                "environment",
                Value::table([
                    ("os", Value::str("linux")),
                    ("architecture", Value::str("x86_64")),
                    ("abi", Value::str("sysv")),
                    ("pointer_bits", Value::Int(64)),
                ]),
            ),
            (
                "zlib",
                Value::table([
                    ("version", Value::str(VERSION)),
                    ("optimization", Value::str(variant)),
                    ("flags", flags()),
                ]),
            ),
            (
                "fixture_compile",
                Value::table([("compiler", Value::str("gcc")), ("flags", flags())]),
            ),
        ]);
        let name = format!("observations/zlib_compress_roundtrip.{variant}.raw.json");
        write(out_root, &name, &observation, report)?;
    }

    let functions = pattern_bytes(&listing)
        .into_iter()
        .map(|(name, bytes)| {
            let entry = Value::table([
                ("bytes_hex", Value::Str(hex(&bytes))),
                ("sha256", Value::Str(sha256_hex(&bytes))),
            ]);
            (name.to_owned(), entry)
        })
        .collect();
    let pattern = Value::table([
        (
            "fixture",
            Value::str(format!("{FIXTURES}/pattern_fixture.c")),
        ),
        (
            "fixture_sha256",
            Value::Str(fixture_digest("pattern_fixture.c")?),
        ),
        (
            "compiler",
            Value::table([
                ("family", Value::str("gcc")),
                ("version", Value::str(&gcc)),
                ("flags", strings(["-O2", "-fno-ident"])),
            ]),
        ),
        ("architecture", Value::str("x86_64")),
        ("functions", Value::Dict(functions)),
    ]);
    write(
        out_root,
        "pattern/pattern_fixture.raw.json",
        &pattern,
        report,
    )?;

    let toolchain = Value::table([
        (
            "compiler",
            Value::table([("family", Value::str("gcc")), ("version", Value::str(&gcc))]),
        ),
        ("image", Value::str("pinned function_toolchain_image")),
        ("section", Value::str(".comment")),
        ("positive", Value::Dict(linked.into_iter().collect())),
        (
            "negative",
            Value::table([
                ("artifact", Value::str("pattern_fixture.o")),
                ("flags", strings(["-O2", "-fno-ident"])),
                ("comment_present", Value::Bool(false)),
            ]),
        ),
    ]);
    write(
        out_root,
        "pattern/toolchain_comment.raw.json",
        &toolchain,
        report,
    )
}
