//! Captures the fixtures of the zlib slice in the pinned toolchain: what the
//! fixture linked with each build of the library printed, how it exited and in
//! which environment, the bytes of the pattern functions and the `.comment`
//! sections of the linked fixtures. The zlib builder reads these files.

use std::collections::BTreeMap;
use std::path::Path;

use crate::compile::{self, BUILD_DIRECTORY};
use crate::container::{Invocation, Mount, Toolchain};
use crate::elf::Object;
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::json::indented;
use crate::kb::zlib::{self, VARIANTS};
use crate::text::{decode, join, load_toml, read_bytes, split_lines};
use crate::value::Value;

/// The program that is linked with each build of the library.
pub const FIXTURE_SOURCE: &str = "fixtures/phase1/zlib_fixture.c";
/// The functions whose bytes the function-start pattern is checked against.
pub const PATTERN_SOURCE: &str = "fixtures/phase1/pattern_fixture.c";
pub const PATTERN_PATH: &str = "fixtures/phase1/pattern/pattern_fixture.raw.json";
pub const COMMENT_PATH: &str = "fixtures/phase1/pattern/toolchain_comment.raw.json";
/// The source of `catalog/sources.toml` that the captures are made from.
const SOURCE: &str = "zlib-1.3.1";
const SOURCES: &str = "/fixtures";
/// The symbol type of a function.
const STT_FUNC: u8 = 2;
/// Runs `$1` and keeps what it wrote and how it exited apart.
const RUN: &str = "\"$1\" >stdout 2>stderr; printf %s \"$?\" >status";

/// Where the observed run of the fixture of `variant` is committed.
pub fn observation_path(variant: &str) -> String {
    format!("fixtures/phase1/observations/zlib_compress_roundtrip.{variant}.raw.json")
}

/// Checks that the pinned source archive is in `inputs`. A command calls this
/// first, so that without the archive it stops before it reads anything else
/// or runs a container.
pub fn require_archive(root: &Path, inputs: &Path) -> Result<()> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let source = sources
        .items_of("source")?
        .into_iter()
        .find(|source| {
            source
                .at("id")
                .is_ok_and(|id| id.as_str().ok() == Some(SOURCE))
        })
        .ok_or_else(|| Error::value(format!("no source {SOURCE} in catalog/sources.toml")))?;
    compile::pinned_archive(inputs, &source).map(drop)
}

/// Writes a captured file below `base`, or with `check` only compares it with
/// the one there. Returns whether `base` holds `content` afterwards.
pub fn keep(
    base: &Path,
    relative: &str,
    content: &str,
    check: bool,
    report: &mut dyn FnMut(&str),
) -> Result<bool> {
    let path = join(base, relative);
    if check {
        let same = std::fs::read_to_string(&path).ok().as_deref() == Some(content);
        if !same {
            report(&format!("differs: {relative}"));
        }
        return Ok(same);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    std::fs::write(&path, content).map_err(|error| Error::os(&error, &path))?;
    report(&format!("wrote {relative}"));
    Ok(true)
}

/// What one run of a program showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub exit_code: i64,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `program` in the container directory `directory`, which is `host` on
/// this machine.
pub fn run_program(
    tools: &dyn Toolchain,
    host: &Path,
    directory: &str,
    program: &str,
) -> Result<Run> {
    let mounts = [Mount {
        host,
        container: directory,
        read_only: false,
    }];
    tools.run(&Invocation {
        mounts: &mounts,
        cwd: directory,
        env: &[],
        command: &["sh", "-c", RUN, "sh", program],
    })?;
    let written =
        |name: &str| -> Result<String> { Ok(decode(&read_bytes(&host.join(name))?)?.to_owned()) };
    let status = written("status")?;
    Ok(Run {
        exit_code: status
            .parse()
            .map_err(|_| Error::value(format!("{program}: no exit status: {status:?}")))?,
        stdout: written("stdout")?,
        stderr: written("stderr")?,
    })
}

/// The first line that a command of the toolchain prints.
fn first_line(
    tools: &dyn Toolchain,
    mounts: &[Mount<'_>],
    cwd: &str,
    command: &[&str],
) -> Result<String> {
    let output = tools.run(&Invocation {
        mounts,
        cwd,
        env: &[],
        command,
    })?;
    match split_lines(&output).first() {
        Some(line) if !line.is_empty() => Ok((*line).to_owned()),
        _ => Err(Error::value(format!(
            "{}: printed nothing",
            command.join(" ")
        ))),
    }
}

/// The environment that programs of the toolchain run in, as the container
/// reports it.
pub fn environment(tools: &dyn Toolchain, mounts: &[Mount<'_>], cwd: &str) -> Result<Value> {
    let ask = |command: &[&str]| first_line(tools, mounts, cwd, command);
    let os = ask(&["uname", "-s"])?.to_lowercase();
    let architecture = ask(&["uname", "-m"])?;
    let bits = ask(&["getconf", "LONG_BIT"])?;
    let libc = ask(&["getconf", "GNU_LIBC_VERSION"])?;
    let target = ask(&["gcc", "-dumpmachine"])?;
    // The records of the slice apply to the System V ABI of this target only.
    if (os.as_str(), architecture.as_str(), bits.as_str()) != ("linux", "x86_64", "64")
        || target != "x86_64-linux-gnu"
    {
        return Err(Error::value(format!(
            "the captures need x86_64-linux-gnu; the toolchain targets {target} and runs on \
             {os} {architecture} with {bits}-bit long"
        )));
    }
    Ok(Value::table([
        ("abi", Value::str("sysv")),
        ("architecture", Value::Str(architecture)),
        ("libc", Value::Str(libc)),
        ("os", Value::Str(os)),
        ("pointer_bits", Value::Int(64)),
    ]))
}

fn sort_keys(value: &mut Value) {
    match value {
        Value::Dict(fields) => {
            fields.sort_keys();
            fields.values_mut().for_each(sort_keys);
        }
        Value::List(items) => items.iter_mut().for_each(sort_keys),
        _ => {}
    }
}

/// A capture file: indented JSON with sorted keys and a final newline.
fn document(mut value: Value) -> Result<String> {
    sort_keys(&mut value);
    Ok(indented(&value)? + "\n")
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn flags(flags: &[&str]) -> Value {
    Value::List(flags.iter().map(|flag| Value::str(*flag)).collect())
}

/// The bytes of each function of `.text`, from its symbol up to the next one,
/// with the padding between them.
fn functions_with_padding(data: &[u8], name: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let object = Object::parse(data, name)?;
    let (index, text) = object
        .section(".text")
        .ok_or_else(|| Error::value(format!("{name}: no .text section")))?;
    let text = object.contents(text);
    let mut symbols: Vec<_> = object
        .symbols()?
        .into_iter()
        .filter(|symbol| symbol.kind == STT_FUNC && usize::from(symbol.section) == index)
        .collect();
    symbols.sort_by_key(|symbol| symbol.value);
    let ends: Vec<u64> = symbols
        .iter()
        .skip(1)
        .map(|symbol| symbol.value)
        .chain([text.len() as u64])
        .collect();
    symbols
        .into_iter()
        .zip(ends)
        .map(|(symbol, end)| {
            let bytes = usize::try_from(symbol.value)
                .ok()
                .zip(usize::try_from(end).ok())
                .and_then(|(start, end)| text.get(start..end))
                .ok_or_else(|| Error::value(format!("{name}:{} is outside .text", symbol.name)))?;
            Ok((symbol.name, bytes.to_vec()))
        })
        .collect()
}

/// The `.comment` section of a linked program.
fn comment_section(data: &[u8], name: &str) -> Result<Option<Vec<u8>>> {
    let object = Object::parse(data, name)?;
    Ok(object
        .section(".comment")
        .map(|(_, section)| object.contents(section).to_vec())
        .filter(|contents| !contents.is_empty()))
}

/// The toolchain as the captures name it.
struct Compiler {
    version: String,
    target: String,
}

fn pattern_capture(
    tools: &dyn Toolchain,
    mounts: &[Mount<'_>],
    host: &Path,
    compiler: &Compiler,
    source_sha256: &str,
) -> Result<(Value, Vec<u8>)> {
    let object = format!("{BUILD_DIRECTORY}/pattern_fixture.o");
    let source = format!("{SOURCES}/pattern_fixture.c");
    tools.run(&Invocation {
        mounts,
        cwd: BUILD_DIRECTORY,
        env: &[],
        command: &["gcc", "-O2", "-fno-ident", "-c", &source, "-o", &object],
    })?;
    let data = read_bytes(&host.join("pattern_fixture.o"))?;
    let functions = functions_with_padding(&data, "pattern_fixture.o")?
        .into_iter()
        .map(|(name, bytes)| {
            let entry = Value::table([
                ("bytes_hex", Value::Str(hex(&bytes))),
                ("sha256", Value::Str(sha256_hex(&bytes))),
            ]);
            (name, entry)
        })
        .collect();
    let capture = Value::table([
        ("architecture", Value::str("x86_64")),
        (
            "compiler",
            Value::table([
                ("family", Value::str("gcc")),
                ("flags", flags(&["-O2", "-fno-ident"])),
                ("version", Value::str(&compiler.version)),
            ]),
        ),
        ("fixture", Value::str(PATTERN_SOURCE)),
        ("fixture_sha256", Value::str(source_sha256)),
        ("functions", Value::Dict(functions)),
    ]);
    Ok((capture, data))
}

/// Builds each variant of the library, runs the fixture linked with it and
/// reads what the committed captures hold. Returns every captured file by its
/// path in the repository; nothing is written below `root`.
pub fn capture(
    root: &Path,
    inputs: &Path,
    tools: &dyn Toolchain,
) -> Result<BTreeMap<String, String>> {
    let work = tempfile::tempdir().map_err(|error| Error::os(&error, Path::new("tempdir")))?;
    let sources = std::path::absolute(root.join("fixtures/phase1"))
        .map_err(|error| Error::os(&error, root))?;
    let fixture_sha256 = sha256_hex(&read_bytes(&root.join(FIXTURE_SOURCE))?);
    let pattern_sha256 = sha256_hex(&read_bytes(&root.join(PATTERN_SOURCE))?);

    let mut files = BTreeMap::new();
    let mut comments = Vec::new();
    let mut version = None;
    for variant in VARIANTS {
        let (source, build) = zlib::pinned_build(root, variant)?;
        if build.at("toolchain_image")?.as_str()? != tools.image() {
            return Err(Error::value(format!(
                "{} is not built in {}",
                build.at("id")?.as_str()?,
                tools.image()
            )));
        }
        let directory = work.path().join(variant);
        let compiled = compile::compile(&build, &source, inputs, &directory, tools)?;
        let mounts = [
            Mount {
                host: &directory,
                container: BUILD_DIRECTORY,
                read_only: false,
            },
            Mount {
                host: &sources,
                container: SOURCES,
                read_only: true,
            },
        ];
        let name = format!("zlib_fixture-{variant}");
        let program = format!("{BUILD_DIRECTORY}/{name}");
        let fixture = format!("{SOURCES}/zlib_fixture.c");
        let level = format!("-{variant}");
        tools.run(&Invocation {
            mounts: &mounts,
            cwd: &compiled.source_directory,
            env: &[],
            command: &[
                "gcc",
                &level,
                "-fno-ident",
                "-I.",
                &fixture,
                "libz.a",
                "-o",
                &program,
            ],
        })?;

        let compiler = Compiler {
            version: first_line(tools, &mounts, BUILD_DIRECTORY, &["gcc", "--version"])?,
            target: first_line(tools, &mounts, BUILD_DIRECTORY, &["gcc", "-dumpmachine"])?,
        };
        let environment = environment(tools, &mounts, BUILD_DIRECTORY)?;
        let run = run_program(tools, &directory, BUILD_DIRECTORY, &program)?;
        let executable = read_bytes(&directory.join(&name))?;

        let observation = Value::table([
            ("argv", Value::List(Vec::new())),
            ("command", Value::List(vec![Value::str(&program)])),
            ("environment", environment),
            ("executable_sha256", Value::Str(sha256_hex(&executable))),
            ("exit_code", Value::Int(i128::from(run.exit_code))),
            ("fixture", Value::str(FIXTURE_SOURCE)),
            (
                "fixture_compile",
                Value::table([
                    ("compiler", Value::str("gcc")),
                    ("flags", flags(&[&level, "-fno-ident"])),
                ]),
            ),
            ("fixture_sha256", Value::str(&fixture_sha256)),
            ("image", Value::str(tools.image())),
            ("platform", Value::str(tools.platform())),
            ("scenario", Value::str("zlib-compress-roundtrip")),
            ("stderr", Value::Str(run.stderr)),
            ("stdout", Value::Str(run.stdout)),
            (
                "toolchain",
                Value::table([
                    ("family", Value::str("gcc")),
                    ("target", Value::str(&compiler.target)),
                    ("version", Value::str(&compiler.version)),
                ]),
            ),
            (
                "zlib",
                Value::table([
                    ("flags", Value::List(build.at("flags")?.items()?)),
                    ("optimization", Value::str(variant)),
                    ("version", build.at("library_version")?.clone()),
                ]),
            ),
        ]);
        files.insert(observation_path(variant), document(observation)?);

        let comment = comment_section(&executable, &name)?
            .ok_or_else(|| Error::value(format!("{name} has no .comment section")))?;
        let strings = comment
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .map(|part| Ok(Value::str(decode(part)?)))
            .collect::<Result<Vec<_>>>()?;
        comments.push((
            variant.to_owned(),
            Value::table([
                ("artifact", Value::Str(name)),
                ("comment_hex", Value::Str(hex(&comment))),
                ("comment_sha256", Value::Str(sha256_hex(&comment))),
                ("comment_strings", Value::List(strings)),
            ]),
        ));

        if version.is_none() {
            let (pattern, object) =
                pattern_capture(tools, &mounts, &directory, &compiler, &pattern_sha256)?;
            if comment_section(&object, "pattern_fixture.o")?.is_some() {
                return Err(Error::value(
                    "pattern_fixture.o unexpectedly carries a .comment section",
                ));
            }
            files.insert(PATTERN_PATH.to_owned(), document(pattern)?);
            version = Some(compiler.version);
        }
    }

    let toolchain = Value::table([
        (
            "compiler",
            Value::table([
                ("family", Value::str("gcc")),
                (
                    "version",
                    version.map_or_else(|| Value::str(""), Value::Str),
                ),
            ]),
        ),
        ("image", Value::str("pinned function_toolchain_image")),
        (
            "negative",
            Value::table([
                ("artifact", Value::str("pattern_fixture.o")),
                ("comment_present", Value::Bool(false)),
                ("flags", flags(&["-O2", "-fno-ident"])),
            ]),
        ),
        ("positive", Value::Dict(comments.into_iter().collect())),
        ("section", Value::str(".comment")),
    ]);
    files.insert(COMMENT_PATH.to_owned(), document(toolchain)?);
    Ok(files)
}
