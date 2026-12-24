//! `cargo xtask bench`: the knowledge base read path, measured.
//!
//! The measurements themselves are modes of the reader's `read_path` bench
//! binary (`rust/fission-kb/benches/read_path.rs`), built with the reader
//! features a consumer has. This module builds the inputs, runs one process
//! per sample, and writes and compares the report.

pub mod compare;
pub mod disk;
pub mod environment;
pub mod measure;
pub mod report;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fission_data::kb::{scale, zlib};
use fission_kb::fpk3::deep::{validate_deep, Limits};
use serde_json::{json, Map, Value};

use self::compare::{compare, Tolerance};
use self::measure::{
    cold_start, first_queries, number, parse_queries, query_run, stat, ProcessWorker, Queries,
    Worker, QUERY_NAMES,
};
use self::report::{
    location, Backend, ColdStart, Dataset, FirstQueries, Input, LoadAverage, Report, Settings,
    SCHEMA,
};

/// Fresh-process query sequences of an image that was just opened.
const SCENARIOS: [&str; 6] = [
    "functions",
    "misses",
    "types",
    "prototypes",
    "aggregates",
    "session",
];
/// Parts of opening a generation, measured with `--diagnostics`.
const DIAGNOSTIC_MODES: [&str; 6] = [
    "noop",
    "generation",
    "shards-jsonl-only",
    "shards",
    "verified",
    "open",
];
const SCALE_SEED: i64 = 1;

#[derive(clap::Args)]
pub struct BenchArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
    /// Measure this generation instead of the default ones (repeatable).
    #[arg(long = "generation", value_name = "LABEL=DIR")]
    generations: Vec<String>,
    /// Measure this FPK3 image with the probe file that the `scale_image`
    /// example wrote for it, instead of the default inputs (repeatable).
    #[arg(long = "image", value_name = "LABEL=IMAGE:PROBES")]
    images: Vec<String>,
    /// Function implementations of the default scale generation; 0 skips it.
    #[arg(long, value_name = "N", default_value_t = 2000)]
    scale_impls: u32,
    /// Fresh processes per cold-start and memory measurement.
    #[arg(long, value_name = "N", default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..))]
    samples: u32,
    /// How long each query kind is repeated for its latency.
    #[arg(long, value_name = "MS", default_value_t = 1000)]
    query_budget_ms: u64,
    /// Skip the samples that read files the operating system has not cached.
    #[arg(long)]
    no_uncached: bool,
    /// Also measure the parts of opening a generation: its time phases,
    /// component loads and, on macOS, live heap.
    #[arg(long)]
    diagnostics: bool,
    /// Where to write the report [default: target/fkb-bench/report.json].
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Compare the report with this one and fail on a regression.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Compare this existing report with the baseline without measuring.
    #[arg(
        long,
        value_name = "FILE",
        requires = "baseline",
        conflicts_with = "report"
    )]
    compare_only: Option<PathBuf>,
    /// How much larger than the baseline a file may be, as a fraction.
    #[arg(long, value_name = "R", default_value_t = Tolerance::default().size)]
    size_tolerance: f64,
    /// How much slower than the baseline a time may be, as a fraction.
    #[arg(long, value_name = "R", default_value_t = Tolerance::default().time)]
    time_tolerance: f64,
    /// How much more memory than the baseline is allowed, as a fraction.
    #[arg(long, value_name = "R", default_value_t = Tolerance::default().memory)]
    memory_tolerance: f64,
}

/// What to measure.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    Generation {
        label: String,
        directory: PathBuf,
    },
    Image {
        label: String,
        image: PathBuf,
        probes: PathBuf,
    },
}

impl Source {
    fn label(&self) -> &str {
        match self {
            Self::Generation { label, .. } | Self::Image { label, .. } => label,
        }
    }
}

/// `LABEL=rest`, with a label that can name a file.
fn labelled(argument: &str) -> Result<(String, &str), String> {
    let (label, rest) = argument
        .split_once('=')
        .ok_or_else(|| format!("{argument}: expected LABEL=PATH"))?;
    let names_a_file = label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && !label.is_empty()
        && !label.starts_with('.');
    if !names_a_file || rest.is_empty() {
        return Err(format!(
            "{argument}: expected LABEL=PATH, with a label of letters, digits, `.`, `_` and `-`"
        ));
    }
    Ok((label.to_owned(), rest))
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|error| format!("{path}: {error}"))
}

/// The inputs named on the command line.
fn explicit_sources(generations: &[String], images: &[String]) -> Result<Vec<Source>, String> {
    let mut sources = Vec::new();
    for argument in generations {
        let (label, directory) = labelled(argument)?;
        sources.push(Source::Generation {
            label,
            directory: absolute(directory)?,
        });
    }
    for argument in images {
        let (label, rest) = labelled(argument)?;
        let (image, probes) = rest
            .rsplit_once(':')
            .ok_or_else(|| format!("{argument}: expected LABEL=IMAGE:PROBES"))?;
        sources.push(Source::Image {
            label,
            image: absolute(image)?,
            probes: absolute(probes)?,
        });
    }
    let mut labels = std::collections::BTreeSet::new();
    if let Some(twice) = sources.iter().find(|source| !labels.insert(source.label())) {
        return Err(format!("two inputs are labelled {}", twice.label()));
    }
    Ok(sources)
}

/// The executable of the target `name` in the messages of
/// `cargo build --message-format=json`.
fn executable_of(messages: &str, name: &str) -> Option<PathBuf> {
    messages
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| {
            message["reason"] == "compiler-artifact" && message["target"]["name"] == name
        })
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
}

/// The built binaries the measurements use.
struct Tools {
    reader: ProcessWorker,
    fpk3: PathBuf,
}

fn build_binary(root: &Path, name: &str, arguments: &[&str]) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .arg("build")
        .args(["--locked", "-p", "fission-kb"])
        .args(arguments)
        .arg("--message-format=json-render-diagnostics")
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("cargo: {error}"))?;
    if !output.status.success() {
        return Err(format!("building {name} failed: {}", output.status));
    }
    executable_of(&String::from_utf8_lossy(&output.stdout), name)
        .ok_or_else(|| format!("cargo reported no executable for {name}"))
}

/// Both are release builds. The reader is built on its own, with the features
/// its consumers have.
fn build_tools(root: &Path) -> Result<Tools, String> {
    Ok(Tools {
        reader: ProcessWorker {
            reader: build_binary(
                root,
                "read_path",
                &["--profile", "bench", "--bench", "read_path"],
            )?,
        },
        fpk3: build_binary(
            root,
            "fpk3",
            &["--release", "--features", "writer", "--bin", "fpk3"],
        )?,
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    std::fs::write(path, bytes).map_err(|error| format!("{}: {error}", path.display()))
}

fn arguments(parts: &[&dyn AsRef<std::ffi::OsStr>]) -> Vec<OsString> {
    parts.iter().map(|part| part.as_ref().to_owned()).collect()
}

struct Run<'a> {
    args: &'a BenchArgs,
    root: PathBuf,
    /// Scratch and outputs below `target/`.
    work: PathBuf,
    tools: Tools,
}

impl Run<'_> {
    fn uncached(&self) -> bool {
        !self.args.no_uncached && disk::UNCACHED_SUPPORTED
    }

    /// Cold starts of `path` with `mode`, with the files cached and not.
    fn cold_starts(
        &self,
        mode: &str,
        path: &Path,
        copy: &mut dyn FnMut() -> Result<PathBuf, String>,
    ) -> Result<ColdStart, String> {
        let samples = self.args.samples;
        let mut same = || Ok(path.to_path_buf());
        // One unmeasured open so that the first sample is as cached as the last.
        cold_start(&self.tools.reader, mode, &mut same, 1)?;
        let cached = cold_start(&self.tools.reader, mode, &mut same, samples)?;
        let uncached = if self.uncached() {
            Some(cold_start(&self.tools.reader, mode, copy, samples)?)
        } else {
            None
        };
        Ok(ColdStart { cached, uncached })
    }

    /// A fresh uncached copy of the image for the next process.
    fn image_copy<'a>(
        &'a self,
        label: &'a str,
        image: &'a Path,
    ) -> impl FnMut() -> Result<PathBuf, String> + 'a {
        let target = self.work.join("uncached").join(format!("{label}.fpk3"));
        move || {
            disk::uncached_copy(image, &target)?;
            Ok(target.clone())
        }
    }

    /// What a query mode of the worker printed, and its checked queries.
    fn queries(&self, mut args: Vec<OsString>) -> Result<(Value, Queries), String> {
        let budget = self.args.query_budget_ms.to_string();
        args.extend(arguments(&[&"--budget-ms", &budget]));
        let answer = self.tools.reader.run(&args)?;
        let queries = parse_queries(&answer)?;
        Ok((answer, queries))
    }

    /// Every scenario of a process that opens the image and queries, with the
    /// image cached and not.
    fn first_queries(
        &self,
        label: &str,
        image: &Path,
        probes: &Path,
    ) -> Result<FirstQueries, String> {
        let measure = |target: &mut dyn FnMut() -> Result<PathBuf, String>| {
            first_queries(
                &self.tools.reader,
                &SCENARIOS,
                target,
                probes,
                self.args.samples,
            )
        };
        // Cached as it is: the image was read in full to measure its size.
        let cached = measure(&mut || Ok(image.to_path_buf()))?;
        let uncached = if self.uncached() {
            Some(measure(&mut self.image_copy(label, image))?)
        } else {
            None
        };
        Ok(FirstQueries { cached, uncached })
    }

    /// Time phases and component loads of opening a generation.
    fn diagnostics(&self, directory: &Path) -> Result<Value, String> {
        let mut modes = Map::new();
        for mode in DIAGNOSTIC_MODES {
            let mut same = || Ok(directory.to_path_buf());
            let opens = cold_start(&self.tools.reader, mode, &mut same, self.args.samples)?;
            let mut entry = serde_json::to_value(opens).map_err(|error| error.to_string())?;
            // Live malloc bytes are read with the macOS `heap` tool in a run of
            // its own: attaching it maps memory into the process.
            if cfg!(target_os = "macos") {
                let heap = self
                    .tools
                    .reader
                    .run(&arguments(&[&mode, &directory, &"--heap"]))?;
                for key in ["live_heap_bytes", "live_heap_allocations"] {
                    entry[key] = heap[key].clone();
                }
            }
            modes.insert(mode.to_owned(), entry);
        }
        let repeats = self.args.samples.to_string();
        let mut phases =
            self.tools
                .reader
                .run(&arguments(&[&"phases", &directory, &"--repeat", &repeats]))?;
        if let Some(phases) = phases.as_object_mut() {
            phases.remove("peak_rss_bytes");
        }
        Ok(json!({ "modes": modes, "phases": phases }))
    }

    fn generation(&self, label: &str, directory: &Path) -> Result<Dataset, String> {
        let manifest_bytes = read(&directory.join("generation.json"))?;
        let manifest: Value =
            serde_json::from_slice(&manifest_bytes).map_err(|error| error.to_string())?;
        let entities = number(&manifest["counts"], "entities_total")? as u64;
        let generation_size = disk::generation_size(directory)?;

        let images = self.work.join("images");
        std::fs::create_dir_all(&images)
            .map_err(|error| format!("{}: {error}", images.display()))?;
        let image = images.join(format!("{label}.fpk3"));
        let built = Command::new(&self.tools.fpk3)
            .arg("build")
            .args([directory, &image])
            .stdout(Stdio::null())
            .status()
            .map_err(|error| format!("fpk3: {error}"))?;
        if !built.success() {
            return Err(format!("fpk3 build of {label} failed: {built}"));
        }
        let bytes = read(&image)?;
        let deep = validate_deep(&bytes, &Limits::default()).map_err(|error| error.to_string())?;
        let mut image_size = disk::image_size(&bytes, &deep)?;
        image_size.ratios.insert(
            "raw_over_generation".to_owned(),
            image_size.raw_bytes as f64 / generation_size.raw_bytes as f64,
        );

        let probes = images.join(format!("{label}.probes.json"));
        let sampled = self
            .tools
            .reader
            .run(&arguments(&[&"cold-probes", &directory]))?;
        write(&probes, sampled.to_string().as_bytes())?;

        let copy_of = self.work.join("uncached").join(label);
        let files = disk::generation_files(directory)?;
        let mut copy_generation = || {
            for (_, file) in &files {
                disk::uncached_copy(&directory.join(file), &copy_of.join(file))?;
            }
            Ok(copy_of.clone())
        };
        let fpk2_opens = self.cold_starts("open", directory, &mut copy_generation)?;
        let (answer, (fpk2_queries, fpk2_missing)) =
            self.queries(arguments(&[&"queries", &directory]))?;
        let fpk3_opens =
            self.cold_starts("open-fpk3", &image, &mut self.image_copy(label, &image))?;
        let (fpk3_answer, (fpk3_queries, fpk3_missing)) =
            self.queries(arguments(&[&"queries", &directory, &"--fpk3", &image]))?;

        Ok(Dataset {
            input: Input {
                kind: "generation".to_owned(),
                location: location(&self.root, directory),
                sha256: sha256_hex(&manifest_bytes),
                entities,
                function_impls: answer["function_impls"].as_u64(),
            },
            disk: BTreeMap::from([
                ("fpk2".to_owned(), generation_size),
                ("fpk3".to_owned(), image_size),
            ]),
            backends: BTreeMap::from([
                (
                    "fpk2".to_owned(),
                    Backend {
                        cold_start: fpk2_opens,
                        queries: fpk2_queries,
                        not_measured: fpk2_missing,
                        query_run: query_run(&answer),
                        first_queries: None,
                    },
                ),
                (
                    "fpk3".to_owned(),
                    Backend {
                        cold_start: fpk3_opens,
                        queries: fpk3_queries,
                        not_measured: fpk3_missing,
                        query_run: query_run(&fpk3_answer),
                        first_queries: Some(self.first_queries(label, &image, &probes)?),
                    },
                ),
            ]),
            diagnostics: if self.args.diagnostics {
                Some(self.diagnostics(directory)?)
            } else {
                None
            },
        })
    }

    fn image(&self, label: &str, image: &Path, probes: &Path) -> Result<Dataset, String> {
        let bytes = read(image)?;
        let deep = validate_deep(&bytes, &Limits::default()).map_err(|error| error.to_string())?;
        let size = disk::image_size(&bytes, &deep)?;
        let opens = self.cold_starts("open-fpk3", image, &mut self.image_copy(label, image))?;
        let (answer, (queries, not_measured)) =
            self.queries(arguments(&[&"image-queries", &image, &probes]))?;
        Ok(Dataset {
            input: Input {
                kind: "image".to_owned(),
                location: location(&self.root, image),
                sha256: deep.root_sha256_hex(),
                entities: deep.entity_count,
                function_impls: None,
            },
            disk: BTreeMap::from([("fpk3".to_owned(), size)]),
            backends: BTreeMap::from([(
                "fpk3".to_owned(),
                Backend {
                    cold_start: opens,
                    queries,
                    not_measured,
                    query_run: query_run(&answer),
                    first_queries: Some(self.first_queries(label, image, probes)?),
                },
            )]),
            diagnostics: None,
        })
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The committed zlib generation and a generation scaled up from it.
fn default_sources(args: &BenchArgs, root: &Path, work: &Path) -> Result<Vec<Source>, String> {
    let mut sources = vec![Source::Generation {
        label: "zlib".to_owned(),
        directory: root.join(zlib::VERSION_ROOT),
    }];
    if args.scale_impls > 0 {
        let label = format!("scale-{}", args.scale_impls);
        let directory = work.join(&label);
        let mut options = scale::Options::new(root, i64::from(args.scale_impls));
        options.seed = SCALE_SEED;
        options.out = Some(directory.clone());
        // The directory is this tool's own; a stale one would be measured
        // as if the current generator had written it.
        options.force = true;
        scale::build_scale_generation(root, &options, &mut |line| println!("{line}"))
            .map_err(|error| error.to_string())?;
        sources.push(Source::Generation { label, directory });
    }
    Ok(sources)
}

/// Runs `measure` and removes `scratch`, which holds copies as large as the
/// images measured.
fn removing<T>(scratch: &Path, measure: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let measured = measure();
    let removed = if scratch.exists() {
        std::fs::remove_dir_all(scratch).map_err(|error| format!("{}: {error}", scratch.display()))
    } else {
        Ok(())
    };
    // The failure of the measurement says more than that of the cleanup.
    let measured = measured?;
    removed?;
    Ok(measured)
}

fn measure_all(args: &BenchArgs, root: &Path) -> Result<Report, String> {
    let at_start = environment::load_average()?;
    let environment = environment::environment(root)?;
    let work = root.join("target/fkb-bench");
    let tools = build_tools(root)?;
    let mut sources = explicit_sources(&args.generations, &args.images)?;
    if sources.is_empty() {
        sources = default_sources(args, root, &work)?;
    }
    let run = Run {
        args,
        root: root.to_path_buf(),
        work,
        tools,
    };

    let idle = (0..args.samples)
        .map(|_| {
            let answer = run.tools.reader.run(&arguments(&[&"noop"]))?;
            number(&answer, "peak_rss_bytes")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let datasets = removing(&run.work.join("uncached"), || {
        let mut datasets = BTreeMap::new();
        for source in &sources {
            println!("== {}", source.label());
            let dataset = match source {
                Source::Generation { label, directory } => run.generation(label, directory)?,
                Source::Image {
                    label,
                    image,
                    probes,
                } => run.image(label, image, probes)?,
            };
            datasets.insert(source.label().to_owned(), dataset);
        }
        Ok(datasets)
    })?;

    let load_average = LoadAverage {
        at_start,
        at_end: environment::load_average()?,
    };
    let indicative_only = environment::is_loaded(&load_average, environment.logical_cpus);
    let mut notes = vec![
        "Open times, latencies and memory depend on the machine and on what else it runs."
            .to_owned(),
    ];
    if indicative_only {
        notes.push(format!(
            "Taken on a loaded machine (1-minute load average {} at the start and {} at the end, \
             {} CPUs): times and memory are indicative only.",
            load_average.at_start[0], load_average.at_end[0], environment.logical_cpus
        ));
    }
    if environment.git_dirty {
        notes.push("The repository had uncommitted changes.".to_owned());
    }
    Ok(Report {
        schema: SCHEMA.to_owned(),
        indicative_only,
        notes,
        environment,
        load_average,
        settings: Settings {
            samples: args.samples,
            query_budget_ms: args.query_budget_ms,
            scale_impls: u64::from(args.scale_impls),
            scale_seed: SCALE_SEED,
            uncached: run.uncached(),
        },
        process_peak_rss_bytes: stat(&idle)?,
        datasets,
    })
}

/// The lines that summarise a report on the terminal.
fn summary(report: &Report) -> Vec<String> {
    let mib = |bytes: f64| bytes / f64::from(1 << 20);
    let mut lines = Vec::new();
    for (label, dataset) in &report.datasets {
        lines.push(format!(
            "== {label}: {} entities, {}",
            dataset.input.entities, dataset.input.location
        ));
        for (backend, size) in &dataset.disk {
            lines.push(format!(
                "  {backend:<5} disk {:>9.2} MiB, gzip {:>8.2} MiB",
                mib(size.raw_bytes as f64),
                mib(size.gzip_bytes as f64)
            ));
        }
        for (name, backend) in &dataset.backends {
            let cold = &backend.cold_start;
            let uncached = cold.uncached.as_ref().map_or_else(String::new, |opens| {
                format!(", uncached {:.2} ms", opens.open_ms.median)
            });
            lines.push(format!(
                "  {name:<5} open {:.2} ms{uncached}, RSS {:.1} MiB, peak {:.1} MiB",
                cold.cached.open_ms.median,
                mib(cold.cached.rss_bytes.median),
                mib(cold.cached.peak_rss_bytes.median)
            ));
            for query in QUERY_NAMES {
                if let Some(found) = backend.queries.get(query) {
                    lines.push(format!(
                        "        {query:<45} p50 {:>10.2} us  p95 {:>10.2} us  p99 {:>10.2} us",
                        found.p50_us, found.p95_us, found.p99_us
                    ));
                }
            }
        }
    }
    lines.extend(report.notes.iter().map(|note| format!("note: {note}")));
    lines
}

fn load_report(path: &Path) -> Result<Report, String> {
    serde_json::from_slice(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))
}

fn check(args: &BenchArgs, report: &Report, path: &Path, baseline: &Report) -> Result<(), String> {
    let comparison = compare(
        baseline,
        report,
        &Tolerance {
            size: args.size_tolerance,
            time: args.time_tolerance,
            memory: args.memory_tolerance,
        },
    );
    for line in comparison.lines() {
        println!("{line}");
    }
    if comparison.failed() {
        return Err(format!("the comparison with {} failed", path.display()));
    }
    Ok(())
}

/// The baseline named on the command line. It is read before anything is
/// measured, so that an unreadable one fails early and `--report` cannot
/// overwrite it before the comparison.
fn load_baseline(args: &BenchArgs) -> Result<Option<Report>, String> {
    args.baseline.as_deref().map(load_report).transpose()
}

/// Writes the report to `path`, shows it and compares it with the baseline.
fn finish(
    args: &BenchArgs,
    report: &Report,
    path: &Path,
    baseline: Option<&Report>,
) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(report).map_err(|error| error.to_string())?;
    text.push('\n');
    write(path, text.as_bytes())?;
    for line in summary(report) {
        println!("{line}");
    }
    println!("report written to {}", path.display());
    match (&args.baseline, baseline) {
        (Some(from), Some(baseline)) => check(args, report, from, baseline),
        _ => Ok(()),
    }
}

/// Runs `cargo xtask bench` in the repository at `root`, an absolute path.
pub fn run(root: &Path, args: &BenchArgs) -> Result<(), String> {
    let baseline = load_baseline(args)?;
    if let (Some(report), Some(from), Some(baseline)) =
        (&args.compare_only, &args.baseline, &baseline)
    {
        return check(args, &load_report(report)?, from, baseline);
    }
    let report = measure_all(args, root)?;
    let path = args
        .report
        .clone()
        .unwrap_or_else(|| root.join("target/fkb-bench/report.json"));
    finish(args, &report, &path, baseline.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        args: BenchArgs,
    }

    #[test]
    fn a_report_written_over_its_baseline_is_still_compared_with_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("baseline.json");
        let baseline = compare::tests::report();
        std::fs::write(&path, serde_json::to_string(&baseline).unwrap()).unwrap();
        let args = <Cli as clap::Parser>::parse_from([
            "bench".into(),
            "--report".into(),
            path.clone().into_os_string(),
            "--baseline".into(),
            path.clone().into_os_string(),
        ])
        .args;
        let mut worse = baseline.clone();
        worse
            .datasets
            .get_mut("zlib")
            .unwrap()
            .disk
            .get_mut("fpk3")
            .unwrap()
            .raw_bytes *= 2;
        let loaded = load_baseline(&args).unwrap();
        let error = finish(&args, &worse, &path, loaded.as_ref()).unwrap_err();
        assert!(error.contains("comparison"), "{error}");
    }

    #[test]
    fn copies_are_removed_after_a_failed_run_too() {
        let directory = tempfile::tempdir().unwrap();
        for result in [Ok(1), Err("a sample failed".to_owned())] {
            let scratch = directory.path().join("uncached");
            let expected = result.clone();
            let measured = removing(&scratch, || {
                std::fs::create_dir_all(&scratch).unwrap();
                std::fs::write(scratch.join("image.fpk3"), b"copy").unwrap();
                result
            });
            assert_eq!(measured, expected);
            assert!(!scratch.exists(), "left after {expected:?}");
        }
    }

    #[test]
    fn inputs_of_the_command_line_are_read() {
        let sources = explicit_sources(
            &["10k=target/scale".to_owned()],
            &["1m=images/1m.fpk3:images/1m.json".to_owned()],
        )
        .unwrap();
        assert_eq!(
            sources,
            [
                Source::Generation {
                    label: "10k".to_owned(),
                    directory: std::path::absolute("target/scale").unwrap(),
                },
                Source::Image {
                    label: "1m".to_owned(),
                    image: std::path::absolute("images/1m.fpk3").unwrap(),
                    probes: std::path::absolute("images/1m.json").unwrap(),
                },
            ]
        );
    }

    #[test]
    fn a_label_must_name_a_file_and_be_unique() {
        for bad in ["nodirectory", "=dir", "../x=dir", "a/b=dir", "..=dir"] {
            assert!(
                explicit_sources(&[bad.to_owned()], &[]).is_err(),
                "{bad} was accepted"
            );
        }
        assert!(explicit_sources(&[], &["a=image".to_owned()]).is_err());
        let twice = ["a=x".to_owned(), "a=y".to_owned()];
        assert!(explicit_sources(&twice, &[]).is_err());
    }

    #[test]
    fn the_executable_is_taken_from_the_messages_of_cargo() {
        let messages = concat!(
            r#"{"reason":"compiler-artifact","target":{"name":"fission-kb"},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"read_path"},"executable":"/t/read_path-1"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
            "\n",
        );
        assert_eq!(
            executable_of(messages, "read_path"),
            Some(PathBuf::from("/t/read_path-1"))
        );
        assert_eq!(executable_of(messages, "fpk3"), None);
    }
}
