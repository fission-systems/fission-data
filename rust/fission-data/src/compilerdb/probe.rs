//! Measures a pinned toolchain inside its container.
//!
//! Every fact comes from compiling and running the probe programs of
//! `fixtures/compilerdb/probes` or from reading what the binary tools show of
//! the result. A detector of a default is first checked against builds that
//! switch the feature on and off, and the identity the compiler reports has
//! to agree with the pin, so that a probe fails instead of recording a guess.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::compilerdb::archive::unpack_clang;
use crate::compilerdb::container::{Container, Mount, Output};
use crate::compilerdb::{
    dataset, image_reference, measure, observation_name, probe_digests, OBSERVATIONS,
    OBSERVATION_SCHEMA, PROBES,
};
use crate::error::{Error, Result};
use crate::json::indented;
use crate::kb::common::strings;
use crate::text::{load_json, read_text};
use crate::toolchains::{Pins, Toolchain};
use crate::value::{Map, Value};

/// Downloads and unpacked toolchains, outside version control.
const CACHE: &str = "upstream/toolchains";
/// Where probe programs are built.
const WORK: &str = "target/compilerdb";
const LEVELS: [&str; 2] = ["O0", "O2"];

struct Session<'a> {
    container: &'a Container,
    /// The compiler inside the container.
    compiler: &'static str,
    family: &'static str,
    architecture: &'static str,
    /// The commands of the measurements, unless `recording` is off.
    commands: Vec<Value>,
    recording: bool,
}

/// What the code of one build does, and what its executable looks like.
struct Built {
    codegen: Map,
    link: Value,
    comments: Value,
}

fn first_line(text: &str) -> Result<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| Error::value("a command printed nothing"))
}

fn after<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.strip_prefix(prefix))
}

impl Session<'_> {
    /// Runs a command in the work directory and records it.
    fn exec(&mut self, command: &[&str]) -> Result<Output> {
        if self.recording {
            self.commands.push(strings(command));
        }
        self.container.exec("/work", command)
    }

    /// Runs the compiler with `arguments`.
    fn compile(&mut self, arguments: &[&str]) -> Result<Output> {
        let mut command = vec![self.compiler];
        command.extend_from_slice(arguments);
        self.exec(&command)
    }

    fn line(&mut self, command: &[&str]) -> Result<String> {
        Ok(first_line(&self.exec(command)?.stdout)?.to_owned())
    }

    /// The SHA-256 of the file a command of the container resolves to.
    fn digest(&mut self, path: &str) -> Result<String> {
        let path = self.line(&["readlink", "-f", path])?;
        let line = self.line(&["sha256sum", &path])?;
        line.split_whitespace()
            .next()
            .filter(|digest| digest.len() == 64)
            .map(str::to_owned)
            .ok_or_else(|| Error::value(format!("{path}: no SHA-256")))
    }

    /// Who the compiler says it is, and the digests of its programs.
    fn identity(&mut self) -> Result<Value> {
        let compiler = self.compiler;
        let dump = if self.family == "gcc" {
            "-dumpfullversion"
        } else {
            "-dumpversion"
        };
        let version = self.line(&[compiler, dump])?;
        let machine = self.line(&[compiler, "-dumpmachine"])?;
        let version_line = self.line(&[compiler, "--version"])?;
        let verbose = self.compile(&["-v"])?.stderr;
        let mut fields = Map::new();
        for (name, prefix) in [
            ("configured_with", "Configured with: "),
            ("thread_model", "Thread model: "),
            ("gcc_installation", "Selected GCC installation: "),
        ] {
            if let Some(value) = after(&verbose, prefix) {
                fields.insert(name.to_owned(), Value::str(value));
            }
        }
        let mut executables = Map::new();
        if self.family == "gcc" {
            let driver = self.line(&["which", compiler])?;
            executables.insert("gcc".to_owned(), Value::Str(self.digest(&driver)?));
            let frontend = self.line(&[compiler, "-print-prog-name=cc1"])?;
            executables.insert("cc1".to_owned(), Value::Str(self.digest(&frontend)?));
        } else {
            executables.insert("clang".to_owned(), Value::Str(self.digest(compiler)?));
        }
        let assembler = if self.family == "gcc" {
            self.line(&["as", "--version"])?
        } else {
            "integrated".to_owned()
        };
        fields.insert("assembler".to_owned(), Value::Str(assembler));
        fields.insert(
            "linker".to_owned(),
            Value::Str(self.line(&["ld", "--version"])?),
        );
        fields.insert(
            "libc".to_owned(),
            Value::Str(self.line(&["ldd", "--version"])?),
        );
        fields.insert("executables".to_owned(), Value::Dict(executables));
        fields.insert("version".to_owned(), Value::Str(version));
        fields.insert("machine".to_owned(), Value::Str(machine));
        fields.insert("version_line".to_owned(), Value::Str(version_line));
        Ok(Value::Dict(fields))
    }

    fn target_options(&mut self) -> Result<Value> {
        let trace = self.compile(&["-###", "-S", "-x", "c", "/dev/null", "-o", "null.s"])?;
        measure::target_options(&trace.stderr)
    }

    /// Compiles a program of the probe sources and returns what it prints.
    fn run_program(&mut self, level: &str, name: &str, sources: &[&str]) -> Result<String> {
        let flag = format!("-{level}");
        let mut arguments = vec![flag.as_str(), "-o", name];
        arguments.extend_from_slice(sources);
        self.compile(&arguments)?;
        let program = format!("./{name}");
        Ok(self.exec(&[&program])?.stdout)
    }

    fn disassemble(&mut self, object: &str) -> Result<String> {
        Ok(self
            .exec(&["objdump", "-dr", "--no-show-raw-insn", object])?
            .stdout)
    }

    /// Type layouts, the calling convention and the use of registers.
    fn abi(&mut self) -> Result<Value> {
        let layout = self.run_program("O0", "layout", &["/src/layout.c"])?;
        let mut abi = measure::layout(&layout)?.as_map()?.clone();

        let assembly = format!("/src/callconv_{}.S", self.architecture);
        let mut conventions = Vec::new();
        for level in LEVELS {
            let report = self.run_program(level, "callconv", &["/src/callconv.c", &assembly])?;
            conventions.push(measure::calling_convention(&report)?);
        }
        if conventions[0] != conventions[1] {
            return Err(Error::value(
                "the calling convention measured at -O0 and at -O2 differ",
            ));
        }
        abi.insert("calling_convention".to_owned(), conventions.remove(0));

        let assembly = format!("/src/preserved_{}.S", self.architecture);
        let report = self.run_program(
            "O2",
            "preserved",
            &["/src/preserved.c", &assembly, "/src/pressure.c"],
        )?;
        abi.insert("registers".to_owned(), measure::registers(&report)?);

        let red_zone = self.red_zone(&[])?;
        abi.insert("red_zone".to_owned(), Value::Bool(red_zone));
        Ok(Value::Dict(abi))
    }

    /// Whether the leaf function of `pressure.c`, compiled with `flags`, uses
    /// a red zone.
    fn red_zone(&mut self, flags: &[&str]) -> Result<bool> {
        let mut arguments = vec!["-O2"];
        arguments.extend_from_slice(flags);
        arguments.extend(["-c", "-o", "pressure.o", "/src/pressure.c"]);
        self.compile(&arguments)?;
        let code = self.disassemble("pressure.o")?;
        measure::red_zone(self.architecture, &code)
    }

    /// Compiles `defaults.c` at `level` with `flags` and reads the object and
    /// the executable.
    fn build(&mut self, level: &str, flags: &[&str]) -> Result<Built> {
        let optimization = format!("-{level}");
        let mut arguments = vec![optimization.as_str()];
        arguments.extend_from_slice(flags);
        arguments.extend(["-c", "-o", "defaults.o", "/src/defaults.c"]);
        self.compile(&arguments)?;
        let code = self.disassemble("defaults.o")?;
        let mut codegen = measure::codegen(self.architecture, &code)?
            .as_map()?
            .clone();
        let symbols = self.exec(&["readelf", "-sW", "defaults.o"])?.stdout;
        codegen.insert(
            "common_symbols".to_owned(),
            Value::Bool(measure::common_symbol(&symbols, "fkb_tentative")?),
        );
        let sections = self.exec(&["readelf", "-SW", "defaults.o"])?.stdout;
        codegen.insert(
            "unwind_tables".to_owned(),
            Value::Bool(sections.split_whitespace().any(|word| word == ".eh_frame")),
        );

        let mut arguments = vec![optimization.as_str()];
        arguments.extend_from_slice(flags);
        arguments.extend(["-o", "defaults", "/src/defaults.c", "/src/defaults_main.c"]);
        self.compile(&arguments)?;
        self.exec(&["./defaults"])?;
        let header = self.exec(&["readelf", "-hW", "defaults"])?.stdout;
        let segments = self.exec(&["readelf", "-lW", "defaults"])?.stdout;
        let dynamic = self.exec(&["readelf", "-dW", "defaults"])?.stdout;
        let sections = self.exec(&["readelf", "-SW", "defaults"])?.stdout;
        let link = measure::link_facts(&header, &segments, &dynamic, &sections)?;
        let comments = self
            .exec(&["readelf", "-p", ".comment", "defaults"])?
            .stdout;
        Ok(Built {
            codegen,
            link,
            comments: measure::comments(&comments)?,
        })
    }

    /// What the compiler does at `level` without any other flag.
    fn defaults(&mut self, level: &str) -> Result<Value> {
        let flag = format!("-{level}");
        let macros = self.compile(&[&flag, "-dM", "-E", "-x", "c", "/dev/null"])?;
        let built = self.build(level, &[])?;
        Ok(Value::table([
            ("flags", strings([&flag])),
            ("macros", measure::macros(&macros.stdout)?),
            ("codegen", Value::Dict(built.codegen)),
            ("link", built.link),
            ("comments", built.comments),
        ]))
    }

    /// Checks that each detector sees a feature that is switched on and does
    /// not see one that is switched off. Returns the names checked.
    fn controls(&mut self) -> Result<Vec<&'static str>> {
        let (landing_on, landing_off) = if self.architecture == "x86_64" {
            ("-fcf-protection=full", "-fcf-protection=none")
        } else {
            ("-mbranch-protection=standard", "-mbranch-protection=none")
        };
        let listed = |built: &Built, key: &str| -> Result<bool> {
            match built.codegen.get(key) {
                Some(Value::List(items)) => Ok(!items.is_empty()),
                _ => Err(Error::value(format!("no {key} was measured"))),
            }
        };
        let flag = |value: Option<&Value>| -> Result<bool> {
            match value {
                Some(Value::Bool(flag)) => Ok(*flag),
                _ => Err(Error::value("a measured flag is missing")),
            }
        };
        let controls: [(&str, &[&str], &[&str]); 12] = [
            (
                "stack_protector",
                &["-fstack-protector-all"],
                &["-fno-stack-protector"],
            ),
            (
                "fortify",
                &["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2"],
                &["-U_FORTIFY_SOURCE"],
            ),
            (
                "stack_probing",
                &["-fstack-clash-protection"],
                &["-fno-stack-clash-protection"],
            ),
            (
                "entry_instruction",
                std::slice::from_ref(&landing_on),
                std::slice::from_ref(&landing_off),
            ),
            (
                "frame_pointer",
                &["-fno-omit-frame-pointer"],
                &["-fomit-frame-pointer"],
            ),
            ("common_symbols", &["-fcommon"], &["-fno-common"]),
            (
                "unwind_tables",
                &["-fasynchronous-unwind-tables"],
                &["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"],
            ),
            (
                "executable_stack",
                &["-Wl,-z,execstack"],
                &["-Wl,-z,noexecstack"],
            ),
            ("pie", &["-fPIE", "-pie"], &["-fno-pie", "-no-pie"]),
            ("relro", &["-Wl,-z,relro"], &["-Wl,-z,norelro"]),
            ("bind_now", &["-Wl,-z,now"], &["-Wl,-z,lazy"]),
            ("build_id", &["-Wl,--build-id"], &["-Wl,--build-id=none"]),
        ];
        let mut checked = Vec::new();
        for (name, on, off) in controls {
            for (flags, expected) in [(on, true), (off, false)] {
                let built = self.build("O2", flags)?;
                let seen = match name {
                    "stack_protector" => listed(&built, "stack_protected_functions")?,
                    "fortify" => listed(&built, "fortified_calls")?,
                    "entry_instruction" => built.codegen.get(name) != Some(&Value::str("none")),
                    "stack_probing" | "frame_pointer" | "common_symbols" | "unwind_tables" => {
                        flag(built.codegen.get(name))?
                    }
                    "executable_stack" => built.link.at("gnu_stack")?.as_str()?.contains('E'),
                    _ => flag(built.link.entry(name)?)?,
                };
                if seen != expected {
                    return Err(Error::value(format!(
                        "the detector of {name} does not work: with {flags:?} it reads {seen}"
                    )));
                }
            }
            checked.push(name);
        }
        // AArch64 has no option for a red zone, and no red zone.
        if self.architecture == "x86_64" {
            for (flag, expected) in [("-mred-zone", true), ("-mno-red-zone", false)] {
                let seen = self.red_zone(&[flag])?;
                if seen != expected {
                    return Err(Error::value(format!(
                        "the detector of red_zone does not work: with {flag} it reads {seen}"
                    )));
                }
            }
            checked.push("red_zone");
        }
        Ok(checked)
    }
}

/// The digests of the archives of a toolchain on a platform.
fn archive_digests(toolchain: &Toolchain, platform: &str) -> Vec<String> {
    toolchain
        .platform(platform)
        .map(|entry| {
            entry
                .archives
                .iter()
                .map(|archive| archive.sha256.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn absolute(root: &Path, relative: &str) -> Result<std::path::PathBuf> {
    let path = root.join(relative);
    fs::create_dir_all(&path).map_err(|error| Error::os(&error, &path))?;
    fs::canonicalize(&path).map_err(|error| Error::os(&error, &path))
}

/// Measures the toolchain `id` of the repository at `root` on `platform` and
/// returns the observation.
pub fn probe(root: &Path, id: &str, platform: &str) -> Result<Value> {
    let pins = Pins::load(root)?;
    let toolchain = pins.toolchain(id)?;
    let entry = toolchain
        .platform(platform)
        .ok_or_else(|| Error::value(format!("{id} is not pinned for {platform}")))?;
    let architecture = match platform {
        "linux/amd64" => "x86_64",
        "linux/arm64" => "aarch64",
        _ => return Err(Error::value(format!("no probe runs on {platform}"))),
    };
    let (family, compiler): (&'static str, &'static str) =
        match (toolchain.family.as_str(), toolchain.compiler.is_some()) {
            ("gcc", false) => ("gcc", "gcc"),
            ("clang", false) => ("clang", "/opt/llvm/bin/clang"),
            (family, _) => {
                return Err(Error::value(format!(
                    "no probe reads a {family} toolchain yet"
                )))
            }
        };
    let image = image_reference(&pins, toolchain, platform)?;

    let cache = absolute(root, CACHE)?;
    let mut unpacked = None;
    if family == "clang" {
        let [archive] = entry.archives.as_slice() else {
            return Err(Error::value(format!("{id}: expected one archive")));
        };
        unpacked = Some(unpack_clang(&cache, archive, &image, platform)?);
    }

    let work = format!("{WORK}/{id}.{architecture}");
    let previous = root.join(&work);
    if previous.exists() {
        fs::remove_dir_all(&previous).map_err(|error| Error::os(&error, &previous))?;
    }
    let work = absolute(root, &work)?;
    let sources = fs::canonicalize(root.join(PROBES))
        .map_err(|error| Error::os(&error, &root.join(PROBES)))?;
    let mut mounts = vec![
        Mount {
            host: &sources,
            inside: "/src",
            writable: false,
        },
        Mount {
            host: &work,
            inside: "/work",
            writable: true,
        },
    ];
    if let Some(llvm) = &unpacked {
        mounts.push(Mount {
            host: llvm,
            inside: "/opt/llvm",
            writable: false,
        });
    }
    let digests = probe_digests(root)?;
    let container = Container::start(&image, platform, &mounts)?;
    let mut session = Session {
        container: &container,
        compiler,
        family,
        architecture,
        commands: Vec::new(),
        recording: true,
    };

    let identity = session.identity()?;
    for (what, found, pinned) in [
        (
            "version",
            identity.at("version")?.as_str()?,
            toolchain.version.as_str(),
        ),
        (
            "target",
            identity.at("machine")?.as_str()?,
            entry.target.as_str(),
        ),
    ] {
        if found != pinned {
            return Err(Error::value(format!(
                "the probe disagrees with the pin of {id}: {what} {found}, pinned {pinned}"
            )));
        }
    }
    let target_options = session.target_options()?;
    let abi = session.abi()?;
    let mut builds = BTreeMap::new();
    for level in LEVELS {
        builds.insert(level.to_owned(), session.defaults(level)?);
    }
    session.recording = false;
    let controls = session.controls()?;

    let digests: Map = digests
        .into_iter()
        .map(|(name, digest)| (name, Value::Str(digest)))
        .collect();
    Ok(Value::table([
        ("schema", Value::str(OBSERVATION_SCHEMA)),
        ("toolchain_id", Value::str(id)),
        ("platform", Value::str(platform)),
        ("image", Value::str(image)),
        ("archives", strings(archive_digests(toolchain, platform))),
        ("probe_sources", Value::Dict(digests)),
        ("identity", identity),
        ("target_options", target_options),
        ("abi", abi),
        ("builds", Value::Dict(builds.into_iter().collect::<Map>())),
        ("controls", strings(&controls)),
        ("commands", Value::List(session.commands)),
    ]))
}

/// The toolchains and platforms of the committed observations.
fn committed(root: &Path) -> Result<Vec<(String, String)>> {
    let directory = root.join(OBSERVATIONS);
    let mut names = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|error| Error::os(&error, &directory))? {
        let path = entry.map_err(|error| Error::os(&error, &directory))?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            names.push(path);
        }
    }
    names.sort();
    names
        .iter()
        .map(|path| {
            let observation = load_json(path)?;
            Ok((
                observation.at("toolchain_id")?.as_str()?.to_owned(),
                observation.at("platform")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// The first line at which two texts differ.
fn first_difference(committed: &str, measured: &str) -> String {
    let mut committed = committed.lines();
    let mut measured = measured.lines();
    for number in 1.. {
        match (committed.next(), measured.next()) {
            (None, None) => break,
            (old, new) if old == new => {}
            (old, new) => {
                return format!(
                    "line {number}: committed {:?}, measured {:?}",
                    old.unwrap_or_default().trim(),
                    new.unwrap_or_default().trim()
                )
            }
        }
    }
    "line endings".to_owned()
}

/// Which toolchains to probe and what to do with the observations.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// Toolchain ids; empty means every committed observation, with `check`.
    pub toolchains: Vec<String>,
    pub platform: String,
    /// Compare with the committed observations instead of writing them.
    pub check: bool,
}

/// Probes what `request` names. Without `check` the observations are written
/// and the dataset is rebuilt; with it, nothing is written and a measurement
/// that differs from the committed one is an error.
pub fn run(root: &Path, request: &Request, log: &mut dyn FnMut(String)) -> Result<()> {
    let targets = if request.toolchains.is_empty() {
        if !request.check {
            return Err(Error::value("name the toolchains to probe"));
        }
        committed(root)?
    } else {
        request
            .toolchains
            .iter()
            .map(|id| (id.clone(), request.platform.clone()))
            .collect()
    };
    let mut differing = Vec::new();
    for (id, platform) in targets {
        log(format!("probing {id} on {platform}"));
        let measured = indented(&probe(root, &id, &platform)?)? + "\n";
        let path = root
            .join(OBSERVATIONS)
            .join(observation_name(&id, &platform));
        if request.check {
            let committed = read_text(&path)?;
            if committed != measured {
                differing.push(format!(
                    "{}: {}",
                    observation_name(&id, &platform),
                    first_difference(&committed, &measured)
                ));
            } else {
                log(format!("{id} on {platform}: same as committed"));
            }
        } else {
            let directory = root.join(OBSERVATIONS);
            fs::create_dir_all(&directory).map_err(|error| Error::os(&error, &directory))?;
            fs::write(&path, measured).map_err(|error| Error::os(&error, &path))?;
            log(format!("wrote {}", observation_name(&id, &platform)));
        }
    }
    if !differing.is_empty() {
        return Err(Error::value(format!(
            "measurements differ from the committed observations:\n{}",
            differing.join("\n")
        )));
    }
    if !request.check {
        let out_root = root.join(dataset::DATASET_ROOT);
        log(dataset::write(root, &out_root)?);
    }
    Ok(())
}
