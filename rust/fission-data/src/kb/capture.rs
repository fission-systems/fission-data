//! Captures the fixtures of the zlib slice in the pinned toolchain: what the
//! fixture linked with each build of the library printed, how it exited and in
//! which environment, the same again from a second run, the bytes of the
//! pattern functions, and the function starts and `.comment` sections of
//! programs that the pattern rules are checked against. The zlib builder reads
//! these files.

use std::collections::BTreeMap;
use std::path::Path;

use crate::compile::{self, Compiled, BUILD_DIRECTORY};
use crate::container::{Invocation, Mount, Toolchain};
use crate::elf::Object;
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::functiondb;
use crate::json::indented;
use crate::kb::layout_probe;
use crate::kb::self_identification::Code;
use crate::kb::zlib::{self, VARIANTS};
use crate::text::{decode, join, load_toml, read_bytes, split_lines};
use crate::toolchains::Pins;
use crate::value::Value;

/// The program that is linked with each build of the library.
pub const FIXTURE_SOURCE: &str = "fixtures/phase1/zlib_fixture.c";
/// The functions that the function-start pattern is taken from, and the
/// program that links them.
pub const PATTERN_SOURCE: &str = "fixtures/phase1/pattern_fixture.c";
pub const PATTERN_MAIN: &str = "fixtures/phase1/pattern_main.c";
/// The pinned toolchain whose programs no rule of this slice may match.
pub const OTHER_TOOLCHAIN: &str = "gcc-14.4.0";
/// How many bytes of each function start a capture holds.
const START_BYTES: u64 = 8;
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

/// Where the second run of the fixture of `variant` is committed.
pub fn replay_path(variant: &str) -> String {
    format!("fixtures/phase1/observations/zlib_compress_roundtrip.{variant}.replay.json")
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

/// The first bytes of each function of `.text` of a linked program, in address
/// order.
fn function_starts(data: &[u8], name: &str) -> Result<Value> {
    let object = Object::parse(data, name)?;
    let (index, text) = object
        .section(".text")
        .ok_or_else(|| Error::value(format!("{name}: no .text section")))?;
    let contents = object.contents(text);
    let mut symbols: Vec<_> = object
        .symbols()?
        .into_iter()
        .filter(|symbol| symbol.kind == STT_FUNC && usize::from(symbol.section) == index)
        .collect();
    symbols.sort_by(|a, b| (a.value, &a.name).cmp(&(b.value, &b.name)));
    let starts = symbols
        .into_iter()
        .map(|symbol| {
            let outside = || Error::value(format!("{name}:{} is outside .text", symbol.name));
            let start = symbol
                .value
                .checked_sub(text.address)
                .and_then(|offset| usize::try_from(offset).ok())
                .filter(|offset| *offset < contents.len())
                .ok_or_else(outside)?;
            let end = contents.len().min(start + START_BYTES as usize);
            Ok(Value::table([
                ("bytes_hex", Value::Str(hex(&contents[start..end]))),
                ("name", Value::Str(symbol.name)),
            ]))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Value::List(starts))
}

/// The `.comment` section of a linked program.
fn comment_section(data: &[u8], name: &str) -> Result<Option<Vec<u8>>> {
    let object = Object::parse(data, name)?;
    Ok(object
        .section(".comment")
        .map(|(_, section)| object.contents(section).to_vec())
        .filter(|contents| !contents.is_empty()))
}

/// What the captures hold of the `.comment` section of a program.
fn comment_entry(data: &[u8], artifact: &str) -> Result<Vec<(String, Value)>> {
    let comment = comment_section(data, artifact)?
        .ok_or_else(|| Error::value(format!("{artifact} has no .comment section")))?;
    let strings = comment
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| Ok(Value::str(decode(part)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(vec![
        ("artifact".to_owned(), Value::str(artifact)),
        ("comment_hex".to_owned(), Value::Str(hex(&comment))),
        (
            "comment_sha256".to_owned(),
            Value::Str(sha256_hex(&comment)),
        ),
        ("comment_strings".to_owned(), Value::List(strings)),
    ])
}

/// The code of every function of the objects of a build, by the v1 function id
/// that FunctionDB gives it. The bytes have to be the ones FunctionDB hashed.
fn code_of_build(root: &Path, build: &Value, compiled: &Compiled) -> Result<Code> {
    let jsonl = build.at("jsonl")?.as_str()?;
    let data = read_bytes(&root.join(jsonl))?;
    let mut digests = BTreeMap::new();
    for line in split_lines(decode(&data)?) {
        if line.is_empty() {
            continue;
        }
        let row = crate::json::parse(line)?;
        let text = |key: &str| Ok::<_, Error>(row.at(key)?.as_str()?.to_owned());
        let Value::Int(address) = *row.at("address")? else {
            return Err(Error::value(format!("{jsonl}: an address is not a number")));
        };
        let key = (text("object")?, text("symbol")?, address);
        digests.insert(key, (text("function_id")?, text("code_sha256")?));
    }

    let mut code = Code::new();
    let object_directory = compiled.object_directory();
    for object in &compiled.objects {
        let data = read_bytes(&object_directory.join(&object.name))?;
        let (functions, _) = functiondb::extract(&data, &object.name)?;
        let parsed = Object::parse(&data, &object.name)?;
        let text = parsed
            .section(".text")
            .map(|(_, section)| parsed.contents(section));
        for function in functions {
            let key = (
                object.name.clone(),
                function.name.clone(),
                i128::from(function.address),
            );
            let Some((id, digest)) = digests.remove(&key) else {
                return Err(Error::value(format!(
                    "{jsonl}: no record of {}:{}",
                    object.name, function.name
                )));
            };
            let bytes = text
                .and_then(|text| {
                    let start = usize::try_from(function.address).ok()?;
                    let size = usize::try_from(function.size).ok()?;
                    text.get(start..start.checked_add(size)?)
                })
                .ok_or_else(|| Error::value(format!("{id}: outside .text")))?;
            if sha256_hex(bytes) != digest {
                return Err(Error::value(format!(
                    "{id}: the built code is not the code that {jsonl} records"
                )));
            }
            code.insert(id, bytes.to_vec());
        }
    }
    if !digests.is_empty() {
        return Err(Error::value(format!(
            "{jsonl}: {} recorded functions are not in the build",
            digests.len()
        )));
    }
    Ok(code)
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

/// What [`capture`] read.
#[derive(Debug)]
pub struct Capture {
    /// Every captured file, by its path in the repository.
    pub files: BTreeMap<String, String>,
    /// The code of the functions of each variant, for the self-identification
    /// check.
    pub code: BTreeMap<&'static str, Code>,
    /// Which layout probes of each variant passed, by v1 `type_id`.
    pub layout_probes: BTreeMap<&'static str, BTreeMap<String, bool>>,
}

/// The rows of the v1 type dataset of a build.
fn type_rows(root: &Path, build: &Value) -> Result<Vec<Value>> {
    let data = read_bytes(&root.join(build.at("jsonl")?.as_str()?))?;
    split_lines(decode(&data)?)
        .into_iter()
        .filter(|line| !line.is_empty())
        .map(crate::json::parse)
        .collect()
}

/// Builds each variant of the library, runs the fixture linked with it twice
/// and reads what the captures hold. `tools` is the pinned toolchain of the
/// datasets and `other` [`OTHER_TOOLCHAIN`], which builds the programs that the
/// rules must not match. Nothing is written below `root`.
pub fn capture(
    root: &Path,
    inputs: &Path,
    tools: &dyn Toolchain,
    other: &dyn Toolchain,
) -> Result<Capture> {
    let work = tempfile::tempdir().map_err(|error| Error::os(&error, Path::new("tempdir")))?;
    let sources = std::path::absolute(root.join("fixtures/phase1"))
        .map_err(|error| Error::os(&error, root))?;
    let fixture_sha256 = sha256_hex(&read_bytes(&root.join(FIXTURE_SOURCE))?);
    let pattern_sha256 = sha256_hex(&read_bytes(&root.join(PATTERN_SOURCE))?);

    let mut files = BTreeMap::new();
    let mut code = BTreeMap::new();
    let mut layout_probes = BTreeMap::new();
    let mut comments = Vec::new();
    let mut pattern = None;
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
        code.insert(variant, code_of_build(root, &build, &compiled)?);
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
        let type_build = zlib::pinned_type_build(root, variant)?;
        let probes = layout_probe::probes(&type_rows(root, &type_build)?)?;
        let outcomes = layout_probe::execute(
            tools,
            &mounts,
            &compiled.source_directory,
            &compiled.host_directory,
            &probes,
        )?;
        layout_probes.insert(variant, outcomes);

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
        let measured = environment(tools, &mounts, BUILD_DIRECTORY)?;
        let run = run_program(tools, &directory, BUILD_DIRECTORY, &program)?;
        let executable = read_bytes(&directory.join(&name))?;

        let observation = Value::table([
            ("argv", Value::List(Vec::new())),
            ("command", Value::List(vec![Value::str(&program)])),
            ("environment", measured),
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
        let observation = document(observation)?;
        let observed_sha256 = sha256_hex(observation.as_bytes());
        files.insert(observation_path(variant), observation);

        // The same program, run again in a new container.
        let again = run_program(tools, &directory, BUILD_DIRECTORY, &program)?;
        let replay = Value::table([
            ("command", Value::List(vec![Value::str(&program)])),
            ("environment", environment(tools, &mounts, BUILD_DIRECTORY)?),
            (
                "executable_sha256",
                Value::Str(sha256_hex(&read_bytes(&directory.join(&name))?)),
            ),
            ("exit_code", Value::Int(i128::from(again.exit_code))),
            ("image", Value::str(tools.image())),
            ("observation", Value::Str(observation_path(variant))),
            ("platform", Value::str(tools.platform())),
            ("sha256", Value::Str(observed_sha256)),
            ("stderr", Value::Str(again.stderr)),
            ("stdout", Value::Str(again.stdout)),
            (
                "toolchain",
                Value::table([
                    ("family", Value::str("gcc")),
                    ("target", Value::str(&compiler.target)),
                    ("version", Value::str(&compiler.version)),
                ]),
            ),
        ]);
        files.insert(replay_path(variant), document(replay)?);

        comments.push((
            variant.to_owned(),
            Value::Dict(comment_entry(&executable, &name)?.into_iter().collect()),
        ));

        if pattern.is_none() {
            let (capture, object) =
                pattern_capture(tools, &mounts, &directory, &compiler, &pattern_sha256)?;
            if comment_section(&object, "pattern_fixture.o")?.is_some() {
                return Err(Error::value(
                    "pattern_fixture.o unexpectedly carries a .comment section",
                ));
            }
            pattern = Some((capture, linked_pattern(tools, &mounts, &directory, root)?));
            version = Some(compiler.version);
        }
    }

    let foreign = other_toolchain(root, inputs, other, work.path(), &sources)?;
    let (mut capture, linked) = pattern.ok_or_else(|| Error::value("no variant was built"))?;
    let fields = capture.as_map_mut()?;
    fields.insert("linked".to_owned(), linked);
    fields.insert("other_toolchain".to_owned(), foreign.program);
    files.insert(PATTERN_PATH.to_owned(), document(capture)?);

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
        ("image", Value::str(tools.image())),
        ("negative", foreign.comment),
        ("positive", Value::Dict(comments.into_iter().collect())),
        ("section", Value::str(".comment")),
    ]);
    files.insert(COMMENT_PATH.to_owned(), document(toolchain)?);
    Ok(Capture {
        files,
        code,
        layout_probes,
    })
}

/// The pattern functions linked into a program.
fn linked_pattern(
    tools: &dyn Toolchain,
    mounts: &[Mount<'_>],
    host: &Path,
    root: &Path,
) -> Result<Value> {
    let program = format!("{BUILD_DIRECTORY}/pattern_program");
    let main = format!("{SOURCES}/pattern_main.c");
    let source = format!("{SOURCES}/pattern_fixture.c");
    tools.run(&Invocation {
        mounts,
        cwd: BUILD_DIRECTORY,
        env: &[],
        command: &["gcc", "-O2", "-fno-ident", &main, &source, "-o", &program],
    })?;
    let data = read_bytes(&host.join("pattern_program"))?;
    Ok(Value::table([
        ("artifact", Value::str("pattern_program")),
        // The keys that the builder and `validate` check the digest of.
        ("fixture", Value::str(PATTERN_MAIN)),
        (
            "fixture_sha256",
            Value::Str(sha256_hex(&read_bytes(&root.join(PATTERN_MAIN))?)),
        ),
        (
            "function_starts",
            function_starts(&data, "pattern_program")?,
        ),
        ("image", Value::str(tools.image())),
    ]))
}

/// What the program of [`OTHER_TOOLCHAIN`] shows.
struct Foreign {
    program: Value,
    comment: Value,
}

/// Builds the library and the runtime fixture with the other toolchain, at
/// `-O2`.
fn other_toolchain(
    root: &Path,
    inputs: &Path,
    tools: &dyn Toolchain,
    work: &Path,
    sources: &Path,
) -> Result<Foreign> {
    let pins = Pins::load(root)?;
    let pin = pins.toolchain(OTHER_TOOLCHAIN)?;
    let (source, mut build) = zlib::pinned_build(root, "O2")?;
    let fields = build.as_map_mut()?;
    fields.insert("id".to_owned(), Value::str("capture/other-toolchain"));
    fields.insert("toolchain".to_owned(), Value::str(OTHER_TOOLCHAIN));
    fields.insert("toolchain_image".to_owned(), Value::str(tools.image()));
    fields.insert(
        "toolchain_platform".to_owned(),
        Value::str(tools.platform()),
    );
    fields.insert("compiler_version".to_owned(), Value::str(&pin.version));
    let directory = work.join("other-toolchain");
    let compiled = compile::compile(&build, &source, inputs, &directory, tools)?;
    let mounts = [
        Mount {
            host: &directory,
            container: BUILD_DIRECTORY,
            read_only: false,
        },
        Mount {
            host: sources,
            container: SOURCES,
            read_only: true,
        },
    ];
    let artifact = format!("zlib_fixture-O2-{OTHER_TOOLCHAIN}");
    let program = format!("{BUILD_DIRECTORY}/{artifact}");
    let fixture = format!("{SOURCES}/zlib_fixture.c");
    tools.run(&Invocation {
        mounts: &mounts,
        cwd: &compiled.source_directory,
        env: &[],
        command: &[
            "gcc",
            "-O2",
            "-fno-ident",
            "-I.",
            &fixture,
            "libz.a",
            "-o",
            &program,
        ],
    })?;
    let data = read_bytes(&directory.join(&artifact))?;
    let compiler = first_line(tools, &mounts, BUILD_DIRECTORY, &["gcc", "--version"])?;
    let toolchain = [
        ("compiler".to_owned(), Value::str(compiler)),
        ("image".to_owned(), Value::str(tools.image())),
        ("toolchain".to_owned(), Value::str(OTHER_TOOLCHAIN)),
    ];
    let mut comment = comment_entry(&data, &artifact)?;
    comment.extend(toolchain.clone());
    let mut program = vec![
        ("artifact".to_owned(), Value::str(&artifact)),
        ("fixture".to_owned(), Value::str(FIXTURE_SOURCE)),
        (
            "fixture_sha256".to_owned(),
            Value::Str(sha256_hex(&read_bytes(&root.join(FIXTURE_SOURCE))?)),
        ),
        (
            "function_starts".to_owned(),
            function_starts(&data, &artifact)?,
        ),
    ];
    program.extend(toolchain);
    Ok(Foreign {
        program: Value::Dict(program.into_iter().collect()),
        comment: Value::Dict(comment.into_iter().collect()),
    })
}
