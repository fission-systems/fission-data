//! Repository automation, run as `cargo xtask <command>`.

mod bench;
mod http;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::builder::PossibleValuesParser;
use clap::{Parser, Subcommand};
use fission_data::archive::Limits;
use fission_data::collect::{self, Manifest};
use fission_data::compilerdb::{dataset, image_reference, probe};
use fission_data::container::{Docker, Toolchain};
use fission_data::detection::{capture as detection_capture, dataset as detection_dataset};
use fission_data::error::{Error, Result};
use fission_data::kb::ledger::{
    build_ledger, check_committed_ledger, coverage_gate, load_release_descriptor, render_ledger,
    unsupported_cells, LEDGER_PATH,
};
use fission_data::kb::{
    capture, generation, layout_probe, pack_capture, scale, self_identification, zlib,
};
use fission_data::measure;
use fission_data::semantic_commands::{self, Citation, Line, ReviewRequest};
use fission_data::sources::{self, fetch_sources};
use fission_data::toolchains::Pins;
use fission_data::{catalog, compile, functiondb, matrix, typedb, validate, Options};

mod names_eval;
mod names_eval_pe;
mod names_eval_rust;

#[derive(Parser)]
#[command(name = "xtask", bin_name = "cargo xtask", about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate fission-data catalogs, native datasets and FPK tables.
    Validate(ValidateArgs),
    /// List the builds of catalog/matrix.toml and the exclusions with reasons.
    Plan(PlanArgs),
    /// Fetch and verify the pinned source archives of catalog/sources.toml.
    FetchSources(FetchSourcesArgs),
    /// Regenerate catalog/functions.toml, types.toml and semantics.toml.
    GenerateCatalog(GenerateCatalogArgs),
    /// Build the SemanticDB datasets, cite their sources, request reviews.
    Semantics(SemanticsArgs),
    /// Run the zlib fixtures in the toolchain container and capture what they
    /// show (needs Docker).
    #[command(visible_alias = "capture-phase1")]
    CaptureFixtures(CaptureFixturesArgs),
    /// Build the FKB dataset of one zlib optimization level.
    BuildZlib(BuildZlibArgs),
    /// Build and run the language pack fixtures in their pinned toolchains and
    /// record what the binaries state.
    CapturePacks(CapturePacksArgs),
    /// Build the C++, Rust and Go vertical-slice FKB packs from their captures.
    BuildPacks,
    /// Assemble the zlib datasets into one generation.
    BuildGeneration(BuildGenerationArgs),
    /// Build a synthetic generation for the read-path benchmarks.
    BuildScaleGeneration(BuildScaleGenerationArgs),
    /// Measure what a names-only image of the Microsoft runtime names in
    /// x86-64 Windows programs that have linker maps.
    NamesEvalPe(NamesEvalPeArgs),
    /// Measure the knowledge base read path and compare it with a baseline.
    Bench(bench::BenchArgs),
    /// Compile the pinned libraries in the toolchain container and print the
    /// digest of every object.
    CompileNative(CompileNativeArgs),
    /// Build the FunctionDB datasets: compile in the toolchain container and
    /// extract from the objects.
    BuildFunctiondb(BuildNativeArgs),
    /// Build the TypeDB datasets: compile in the toolchain container and read
    /// the DWARF of the objects. The FunctionDB datasets must be built first.
    BuildTypedb(BuildNativeArgs),
    /// Print the pins of catalog/sources.toml that a workflow reads, one
    /// `name=value` line each.
    Pins(PinsArgs),
    /// Measure identification by bytes over x86-64 static libraries.
    #[command(subcommand)]
    Measure(MeasureCommand),
    /// Probe the pinned toolchains and build the CompilerDB dataset.
    #[command(subcommand)]
    Compilerdb(CompilerdbCommand),
    /// Measure what a names-only image of musl names in stripped static
    /// programs (needs Docker).
    NamesEval(NamesEvalArgs),
    /// Measure what a names-only image of the Rust standard library names in
    /// stripped programs. Needs Docker (docs/FKB_NAMES_ELF.md).
    NamesEvalRust(NamesEvalArgs),
    /// Fetch pinned library packages and build names-only images from them
    /// (docs/FKB_COLLECT.md).
    #[command(subcommand)]
    Collect(CollectCommand),
    /// Build the binaries of fixtures/detection/cases.toml in the pinned
    /// containers and record their facts (needs Docker and downloads).
    CaptureDetection(CaptureDetectionArgs),
    /// Run the detection rules against the fixtures and build the records
    /// and the image that fission-kb embeds.
    BuildDetection(BuildDetectionArgs),
    /// Generate, check or gate the coverage/readiness ledger.
    #[command(visible_alias = "coverage", visible_alias = "release-ledger")]
    Ledger(LedgerArgs),
    /// Dry-run the release prepublish checks; stops at the coverage gate.
    Release(ReleaseArgs),
}

#[derive(Subcommand)]
enum CollectCommand {
    /// Download the files of a manifest and verify their length and SHA-256.
    Fetch(CollectArgs),
    /// Build one names-only image per platform from the listed libraries, and
    /// report on them.
    Build(CollectBuildArgs),
}

#[derive(clap::Args)]
struct CollectArgs {
    /// TOML manifest of packages.
    #[arg(long, value_name = "FILE")]
    manifest: PathBuf,
    /// Directory of the downloads: each file is kept in DIR/inputs/<sha256>/.
    #[arg(long, value_name = "DIR")]
    data: PathBuf,
}

#[derive(clap::Args)]
struct CollectBuildArgs {
    #[command(flatten)]
    input: CollectArgs,
    /// Directory of the images and report.json.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
}

#[derive(clap::Args)]
struct PlanArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct PinsArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
}

#[derive(Subcommand)]
enum MeasureCommand {
    /// Report the relocation masks and lookup hashes of growing subsets of
    /// the archives, as JSON.
    RelocationMasks(RelocationMasksArgs),
    /// Count functions of other libraries that the implementations of a
    /// knowledge base match by bytes, under limits on identifying code.
    IdentificationCollisions(IdentificationCollisionsArgs),
}

#[derive(clap::Args)]
struct RelocationMasksArgs {
    /// Searched for *.a files.
    #[arg(long, value_name = "DIR")]
    directory: PathBuf,
    /// Order in which the archives are added.
    #[arg(long, default_value_t = 1, allow_negative_numbers = true)]
    seed: i64,
    /// Corpus sizes to report, besides the whole corpus.
    #[arg(
        long,
        value_name = "N",
        num_args = 0..,
        default_values_t = [10_000, 20_000, 50_000, 100_000, 200_000],
        allow_negative_numbers = true,
    )]
    steps: Vec<i64>,
}

#[derive(clap::Args)]
struct IdentificationCollisionsArgs {
    /// Directory of a generation, with generation-entities.jsonl.
    #[arg(long, value_name = "DIR")]
    generation: PathBuf,
    /// Searched for *.a files; may be repeated. They must hold none of the
    /// knowledge base's own libraries.
    #[arg(long, value_name = "DIR", required = true)]
    archives: Vec<PathBuf>,
    /// File name of an archive to skip; may be repeated.
    #[arg(long, value_name = "NAME")]
    exclude: Vec<String>,
}

#[derive(clap::Args)]
struct BuildDetectionArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Directory the files are written below, at their repository paths
    /// [default: the repository root].
    #[arg(long, value_name = "DIR", conflicts_with = "check")]
    out_root: Option<PathBuf>,
    /// Compare with the committed files without writing anything.
    #[arg(long)]
    check: bool,
}

#[derive(clap::Args)]
struct CaptureDetectionArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Name of a case; may be repeated [default: every case].
    #[arg(long, value_name = "NAME")]
    case: Vec<String>,
    /// Compare with the committed fixtures without writing anything.
    #[arg(long)]
    check: bool,
}

#[derive(clap::Args)]
struct CapturePacksArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Language of a pack; may be repeated [default: every pack].
    #[arg(long = "language", value_name = "LANGUAGE")]
    languages: Vec<String>,
    /// Compare with the committed captures without writing anything.
    #[arg(long)]
    check: bool,
}

#[derive(Subcommand)]
enum CompilerdbCommand {
    /// Measure pinned toolchains in their containers (needs Docker and, for
    /// Clang, a download) and rebuild the dataset.
    Probe(ProbeArgs),
    /// Rebuild the dataset from the committed observations.
    Build(CompilerdbBuildArgs),
}

#[derive(clap::Args)]
struct ProbeArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Id of a pinned toolchain; may be repeated [default with --check: every
    /// committed observation].
    #[arg(long, value_name = "ID")]
    toolchain: Vec<String>,
    /// Container platform to probe.
    #[arg(
        long,
        default_value = "linux/amd64",
        value_parser = PossibleValuesParser::new(["linux/amd64", "linux/arm64"]),
    )]
    platform: String,
    /// Compare with the committed observations without writing anything.
    #[arg(long)]
    check: bool,
}

#[derive(clap::Args)]
struct CompilerdbBuildArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Output directory [default: the committed dataset].
    #[arg(long, value_name = "DIR")]
    out_root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct BuildNativeArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Pinned upstream inputs (cargo xtask fetch-sources --dest).
    #[arg(long, value_name = "DIR")]
    inputs: PathBuf,
    /// Base directory of the generated files [default: the repository root].
    #[arg(long, value_name = "DIR")]
    out_root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CaptureFixturesArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Pinned upstream inputs (cargo xtask fetch-sources --dest).
    #[arg(long, value_name = "DIR")]
    inputs: PathBuf,
    /// Base directory of the captures [default: the repository root].
    #[arg(long, value_name = "DIR")]
    out_root: Option<PathBuf>,
    /// Compare with the captures there without writing anything.
    #[arg(long)]
    check: bool,
}

#[derive(clap::Args)]
struct CompileNativeArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Pinned upstream inputs (cargo xtask fetch-sources --dest).
    #[arg(long, value_name = "DIR")]
    inputs: PathBuf,
    /// Output directory; each build gets a new directory below it, named
    /// after its id.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
}

#[derive(clap::Args)]
struct NamesEvalPeArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// The names-only image; `<image>.records.jsonl` is read beside it.
    #[arg(long, value_name = "FPK3")]
    image: PathBuf,
    /// Directory of `<name>.exe` programs, each with its `<name>.map`.
    #[arg(long, value_name = "DIR")]
    programs: PathBuf,
    /// Report file [default: target/names-eval-pe/report.json].
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ValidateArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Enforce the redistribution policy for release artifacts: verified
    /// provenance, resolved licenses and their full text in NOTICE, pinned
    /// sources only and nothing of FreshBench.
    #[arg(long)]
    release: bool,
    /// Pinned upstream inputs (cargo xtask fetch-sources --dest); enables the
    /// SemanticDB citation and public-API checks.
    #[arg(long, value_name = "DIR")]
    inputs: Option<PathBuf>,
}

#[derive(clap::Args)]
struct FetchSourcesArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Directory for the fetched source archives (created if needed).
    #[arg(long, value_name = "DIR")]
    dest: PathBuf,
    /// Directory for the downloaded archives [default: DEST/.cache].
    #[arg(long, value_name = "DIR")]
    archive_cache: Option<PathBuf>,
    /// Fetch only sources of this kind (repeatable), e.g. source-archive.
    #[arg(long, value_name = "KIND")]
    source_kind: Vec<String>,
}

#[derive(clap::Args)]
struct GenerateCatalogArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct SemanticsArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR", global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    command: SemanticsCommand,
}

#[derive(Subcommand)]
enum SemanticsCommand {
    /// Write the files of every [[semantic_build]] dataset.
    Build,
    /// Print an evidence entry for a line range of a pinned source.
    Cite(CiteArgs),
    /// Write docs/reviews/semanticdb-<library>-<version>-<round>.md.
    ReviewRequest(ReviewRequestArgs),
}

#[derive(clap::Args)]
struct CiteArgs {
    /// Pinned upstream inputs (cargo xtask fetch-sources --dest).
    #[arg(long, value_name = "DIR")]
    inputs: PathBuf,
    /// Id of the source in catalog/sources.toml.
    #[arg(long, value_name = "ID")]
    source: String,
    /// The lines are documentation rather than source code.
    #[arg(long)]
    documentation: bool,
    /// File in the source archive, relative to its root directory.
    file: String,
    /// First line, counted from 1.
    #[arg(allow_negative_numbers = true)]
    start: i64,
    /// Last line.
    #[arg(allow_negative_numbers = true)]
    end: i64,
}

#[derive(clap::Args)]
struct ReviewRequestArgs {
    /// Functions to review, separated by commas.
    #[arg(long, value_name = "NAMES")]
    functions: String,
    /// Name of the review round, part of the file name.
    #[arg(long, value_name = "NAME")]
    round: String,
    /// Pinned upstream inputs; also prints the cited lines.
    #[arg(long, value_name = "DIR")]
    inputs: Option<PathBuf>,
}

#[derive(clap::Args)]
struct LedgerArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Write the regenerated ledger to catalog/coverage.toml.
    #[arg(long, conflicts_with = "check")]
    write: bool,
    /// Check that the committed ledger matches regeneration [default].
    #[arg(long)]
    check: bool,
    /// Fail unless every domain/language cell is supported; names all
    /// unsupported cells.
    #[arg(long)]
    require_supported: bool,
}

#[derive(clap::Args)]
struct ReleaseArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Validate the descriptor and ledger and stop at the coverage gate
    /// without writing any release artifacts.
    #[arg(long)]
    dry_run: bool,
    /// Require every coverage cell to be supported.
    #[arg(long)]
    require_supported: bool,
}

#[derive(clap::Args)]
struct BuildZlibArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Optimization level to build.
    #[arg(
        long,
        default_value = zlib::DEFAULT_VARIANT,
        value_parser = PossibleValuesParser::new(zlib::VARIANTS),
    )]
    opt: String,
    /// Output directory [default: the committed directory of the level].
    #[arg(long, value_name = "DIR")]
    out_root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct BuildGenerationArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Directory of the datasets; the generation is written there [default:
    /// the committed zlib datasets].
    #[arg(long, value_name = "DIR")]
    version_root: Option<PathBuf>,
    /// Id of the generation.
    #[arg(long, default_value = zlib::GENERATION_ID)]
    generation_id: String,
}

#[derive(clap::Args)]
struct BuildScaleGenerationArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Minimum number of function implementations.
    #[arg(long, allow_negative_numbers = true)]
    impls: i64,
    /// Seed of the synthetic ids and code.
    #[arg(long, default_value_t = 1, allow_negative_numbers = true)]
    seed: i64,
    /// Directory of the datasets to copy [default: the committed zlib
    /// datasets].
    #[arg(long, value_name = "DIR")]
    source_root: Option<PathBuf>,
    /// Output directory of the generation [default: below target/fkb-scale].
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// Worker threads [default: the number of CPUs].
    #[arg(long)]
    jobs: Option<usize>,
    /// Target size of an FPK2 row block in bytes [default: 4096].
    #[arg(long, value_name = "BYTES", allow_negative_numbers = true)]
    block_target: Option<i64>,
    /// Replicas built by one task [default: min(8, replicas / jobs)].
    #[arg(long, value_name = "N")]
    replicas_per_chunk: Option<usize>,
    /// Check every output shard and assemble the generation a second time;
    /// for small sizes.
    #[arg(long)]
    validate: bool,
    /// Replace an existing output directory.
    #[arg(long)]
    force: bool,
}

#[derive(clap::Args)]
struct NamesEvalArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Directory of the builds and reports [default: target/names-eval].
    #[arg(long, value_name = "DIR")]
    work: Option<PathBuf>,
    /// Architecture to measure; repeat for more [default: all of them].
    #[arg(
        long = "arch",
        value_name = "ARCH",
        value_parser = PossibleValuesParser::new(names_eval::ARCHITECTURES),
    )]
    architectures: Vec<String>,
    /// Measure what a previous run built, without Docker.
    #[arg(long)]
    no_build: bool,
}

/// An absolute path with symbolic links resolved as far as they exist.
fn resolve(path: &Path) -> PathBuf {
    path.canonicalize()
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// The repository root to work on.
fn repository(root: Option<PathBuf>) -> PathBuf {
    let built_from = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    resolve(&root.unwrap_or(built_from))
}

fn run_fetch_sources(args: FetchSourcesArgs) -> Result<()> {
    let root = repository(args.root);
    let dest = resolve(&args.dest);
    let cache = args.archive_cache.as_deref().map(resolve);
    let request = sources::Request {
        root: &root,
        dest: &dest,
        cache: cache.as_deref(),
        kinds: &args.source_kind,
    };
    fetch_sources(&request, &mut http::Http::new(), &mut |line| {
        println!("{line}");
    })
}

fn run_generate_catalog(args: GenerateCatalogArgs) -> Result<()> {
    let root = repository(args.root);
    catalog::generate(&root, &mut |line| println!("{line}"))
}

/// Runs a SemanticDB command; `false` when it printed errors of its own.
fn run_semantics(args: SemanticsArgs) -> Result<bool> {
    let root = repository(args.root);
    let report = &mut |line| match line {
        Line::Out(text) => println!("{text}"),
        Line::Err(text) => eprintln!("{text}"),
    };
    match args.command {
        SemanticsCommand::Build => semantic_commands::build(&root, report),
        SemanticsCommand::Cite(cite) => {
            let inputs = resolve(&cite.inputs);
            let citation = Citation {
                inputs: &inputs,
                source: &cite.source,
                file: &cite.file,
                start: cite.start.into(),
                end: cite.end.into(),
                documentation: cite.documentation,
            };
            semantic_commands::cite(&root, &citation, report).map(|()| true)
        }
        SemanticsCommand::ReviewRequest(request) => {
            let inputs = request.inputs.as_deref().map(resolve);
            let request = ReviewRequest {
                functions: &request.functions,
                round: &request.round,
                inputs: inputs.as_deref(),
            };
            semantic_commands::review_request(&root, &request, report)
        }
    }
}

/// Whether the captures are written or, with `--check`, unchanged.
fn run_capture_fixtures(args: CaptureFixturesArgs) -> Result<bool> {
    let root = repository(args.root);
    let out_root = args
        .out_root
        .as_deref()
        .map_or_else(|| root.clone(), resolve);
    let inputs = resolve(&args.inputs);
    capture::require_archive(&root, &inputs)?;
    let plan = compile::plan(&root)?;
    let (spec, _) = plan
        .builds
        .first()
        .ok_or_else(|| fission_data::error::Error::value("no [[function_build]] entries"))?;
    let tools = tools_for(spec)?;
    let pins = Pins::load(&root)?;
    let other = pins.toolchain(capture::OTHER_TOOLCHAIN)?;
    let other = Docker {
        image: image_reference(&pins, other, &tools.platform)?,
        platform: tools.platform.clone(),
    };
    let captured = capture::capture(&root, &inputs, &tools, &other)?;
    let mut unchanged = true;
    let mut keep = |relative: &str, content: &str| -> Result<()> {
        unchanged &= capture::keep(&out_root, relative, content, args.check, &mut |line| {
            println!("{line}");
        })?;
        Ok(())
    };
    for (relative, content) in &captured.files {
        keep(relative, content)?;
    }
    // The lookups run against a build of the repository, which reads the
    // captures there, so they come after the files above are written.
    let results = self_identification::check(&root, &captured.code)?;
    keep(
        self_identification::PATH,
        &(fission_data::json::indented(&results)? + "\n"),
    )?;
    let layout_results = layout_probe::check(&root, &captured.layout_probes)?;
    keep(
        layout_probe::PATH,
        &(fission_data::json::indented(&layout_results)? + "\n"),
    )?;
    Ok(unchanged)
}

fn run_capture_packs(args: CapturePacksArgs) -> Result<()> {
    let request = pack_capture::Request {
        languages: args.languages,
        check: args.check,
    };
    pack_capture::run(&repository(args.root), &request, &mut |line| {
        println!("{line}");
    })
}

fn run_build_packs() -> Result<()> {
    let root = repository(None);
    let manifests = fission_data::kb::packs::build_all(&root)?;
    for (spec, manifest) in fission_data::kb::packs::PACKS.iter().zip(&manifests) {
        println!(
            "{}",
            zlib::summary(manifest, &root.join(spec.relative_dir()))?
        );
    }
    Ok(())
}

fn run_build_zlib(args: BuildZlibArgs) -> Result<()> {
    let root = repository(args.root);
    let out_root = args
        .out_root
        .unwrap_or_else(|| root.join(zlib::VERSION_ROOT).join(&args.opt));
    let manifest = zlib::build_zlib(&root, &out_root, &args.opt)?;
    println!("{}", zlib::summary(&manifest, &out_root)?);
    Ok(())
}

fn run_build_generation(args: BuildGenerationArgs) -> Result<()> {
    let root = repository(args.root);
    let version_root = args
        .version_root
        .unwrap_or_else(|| root.join(zlib::VERSION_ROOT));
    let manifest = generation::build_generation(&root, &version_root, &args.generation_id)?;
    println!("{}", generation::summary(&manifest)?);
    Ok(())
}

fn run_build_scale_generation(args: BuildScaleGenerationArgs) -> Result<()> {
    let root = repository(args.root);
    let mut options = scale::Options::new(&root, args.impls);
    options.seed = args.seed;
    options.out = args.out;
    options.replicas_per_chunk = args.replicas_per_chunk;
    options.validate = args.validate;
    options.force = args.force;
    if let Some(source_root) = args.source_root {
        options.source_root = source_root;
    }
    if let Some(jobs) = args.jobs {
        options.jobs = jobs;
    }
    if let Some(block_target) = args.block_target {
        options.block_target = block_target;
    }
    scale::build_scale_generation(&root, &options, &mut |line| println!("{line}"))
}

fn run_names_eval(args: NamesEvalArgs) -> Result<()> {
    let root = repository(args.root);
    let work = args
        .work
        .map_or_else(|| root.join("target/names-eval"), |work| resolve(&work));
    let architectures = if args.architectures.is_empty() {
        names_eval::ARCHITECTURES.map(str::to_owned).to_vec()
    } else {
        args.architectures
    };
    let options = names_eval::Options {
        work,
        architectures,
        build: !args.no_build,
    };
    names_eval::run(&root, &options)
}

fn run_names_eval_rust(args: NamesEvalArgs) -> Result<()> {
    let root = repository(args.root);
    let work = args.work.map_or_else(
        || root.join("target/names-eval-rust"),
        |work| resolve(&work),
    );
    let architectures = if args.architectures.is_empty() {
        names_eval::ARCHITECTURES.map(str::to_owned).to_vec()
    } else {
        args.architectures
    };
    let options = names_eval_rust::Options {
        work,
        architectures,
        build: !args.no_build,
    };
    names_eval_rust::run(&root, &options)
}

/// The container of the toolchain that a build spec names.
fn tools_for(spec: &fission_data::value::Value) -> Result<Docker> {
    Ok(Docker {
        image: spec.at("toolchain_image")?.as_str()?.to_owned(),
        platform: spec.at("toolchain_platform")?.as_str()?.to_owned(),
    })
}

fn run_compile_native(args: CompileNativeArgs) -> Result<()> {
    let root = repository(args.root);
    let inputs = resolve(&args.inputs);
    let plan = compile::plan(&root)?;
    if plan.builds.is_empty() {
        println!("no [[function_build]] entries in catalog/matrix.toml");
        return Ok(());
    }
    for (spec, source) in &plan.builds {
        let id = compile::build_id(spec)?;
        let tools = tools_for(spec)?;
        let compiled = compile::compile(spec, source, &inputs, &args.out.join(id), &tools)?;
        for object in &compiled.objects {
            println!("{}  {id}/{}", object.sha256, object.name);
        }
    }
    Ok(())
}

fn run_ledger(args: LedgerArgs) -> Result<()> {
    let _ = args.check;
    let root = repository(args.root);
    let ledger =
        if args.write {
            let ledger = build_ledger(&root)?;
            let text = render_ledger(&ledger);
            let path = root.join(LEDGER_PATH);
            std::fs::write(&path, text.as_bytes()).map_err(|error| Error::os(&error, &path))?;
            println!(
                "wrote {LEDGER_PATH}: {} supported, {} unsupported",
                fission_kb::release::DOMAINS
                    .iter()
                    .flat_map(|domain| fission_kb::release::LANGUAGES
                        .iter()
                        .map(move |language| (*domain, *language)))
                    .filter(|(domain, language)| ledger
                        .cell(domain, language)
                        .is_some_and(|cell| cell.support_claim
                            == fission_kb::release::SupportClaim::Supported))
                    .count(),
                unsupported_cells(&ledger).len(),
            );
            ledger
        } else {
            let ledger = check_committed_ledger(&root)?;
            println!(
                "ok: {LEDGER_PATH} matches regeneration ({} domains x {} languages)",
                fission_kb::release::DOMAINS.len(),
                fission_kb::release::LANGUAGES.len(),
            );
            ledger
        };
    if args.require_supported {
        coverage_gate(&ledger)?;
        println!("ok: every coverage cell is supported");
    } else {
        let unsupported = unsupported_cells(&ledger);
        if !unsupported.is_empty() {
            println!(
                "coverage: {} supported, {} unsupported (use --require-supported to fail and list them)",
                36 - unsupported.len(),
                unsupported.len(),
            );
        }
    }
    Ok(())
}

/// The stage of a native dataset, [`functiondb::build`] or [`typedb::build`].
type NativeBuild =
    fn(&Path, &compile::Plan, &Path, &Path, &dyn Toolchain, &mut dyn FnMut(&str)) -> Result<()>;

fn run_build_native(
    args: BuildNativeArgs,
    plan: fn(&Path) -> Result<compile::Plan>,
    build: NativeBuild,
) -> Result<()> {
    let root = repository(args.root);
    let out_root = args
        .out_root
        .as_deref()
        .map_or_else(|| root.clone(), resolve);
    let plan = plan(&root)?;
    let inputs = resolve(&args.inputs);
    if plan.builds.is_empty() {
        let tools = Docker {
            image: String::new(),
            platform: String::new(),
        };
        return build(&root, &plan, &inputs, &out_root, &tools, &mut |line| {
            println!("{line}")
        });
    }
    for (spec, source) in &plan.builds {
        let single = compile::Plan {
            builds: vec![(spec.clone(), source.clone())],
        };
        let tools = tools_for(spec)?;
        build(&root, &single, &inputs, &out_root, &tools, &mut |line| {
            println!("{line}")
        })?;
    }
    Ok(())
}

fn run_plan(args: PlanArgs) -> Result<()> {
    let matrix = matrix::load(&repository(args.root))?;
    for cell in &matrix.cells {
        println!(
            "{} toolchain={} datasets={}",
            cell.build_name(),
            cell.toolchain,
            cell.datasets.join(",")
        );
    }
    for excluded in &matrix.excluded {
        println!("excluded {}: {}", excluded.build, excluded.reason);
    }
    println!(
        "{} builds, {} excluded",
        matrix.cells.len(),
        matrix.excluded.len()
    );
    Ok(())
}

fn run_pins(args: PinsArgs) -> Result<()> {
    for line in sources::pins(&repository(args.root))? {
        println!("{line}");
    }
    Ok(())
}

fn run_bench(args: &bench::BenchArgs) -> ExitCode {
    match bench::run(&repository(args.root.clone()), args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_compilerdb(command: CompilerdbCommand) -> Result<()> {
    match command {
        CompilerdbCommand::Probe(args) => {
            let request = probe::Request {
                toolchains: args.toolchain,
                platform: args.platform,
                check: args.check,
            };
            probe::run(&repository(args.root), &request, &mut |line| {
                println!("{line}");
            })
        }
        CompilerdbCommand::Build(args) => {
            let root = repository(args.root);
            let out_root = args
                .out_root
                .unwrap_or_else(|| root.join(dataset::DATASET_ROOT));
            println!("{}", dataset::write(&root, &out_root)?);
            Ok(())
        }
    }
}

fn run_measure(command: MeasureCommand) -> Result<()> {
    match command {
        MeasureCommand::RelocationMasks(args) => {
            let report = measure::relocation_masks(&args.directory, args.seed, &args.steps)?;
            println!("{report}");
        }
        MeasureCommand::IdentificationCollisions(args) => {
            for line in measure::collisions(&args.generation, &args.archives, &args.exclude)? {
                println!("{line}");
            }
        }
    }
    Ok(())
}

fn run_names_eval_pe(args: NamesEvalPeArgs) -> Result<()> {
    let root = repository(args.root);
    let report = args.report.map_or_else(
        || root.join("target/names-eval-pe/report.json"),
        |report| resolve(&report),
    );
    names_eval_pe::run(&names_eval_pe::Options {
        image: resolve(&args.image),
        programs: resolve(&args.programs),
        report,
    })
}

fn run_collect(command: CollectCommand) -> Result<()> {
    let report = &mut |line: String| println!("{line}");
    match command {
        CollectCommand::Fetch(args) => {
            let manifest = Manifest::load(&args.manifest)?;
            let data = resolve(&args.data);
            collect::fetch(&manifest, &data, &mut http::Http::collect(), report)
        }
        CollectCommand::Build(args) => {
            let manifest = Manifest::load(&args.input.manifest)?;
            let data = resolve(&args.input.data);
            collect::build(
                &manifest,
                &data,
                &resolve(&args.out),
                Limits::default(),
                report,
            )
        }
    }
}

fn run_capture_detection(args: CaptureDetectionArgs) -> Result<()> {
    let request = detection_capture::Request {
        cases: args.case,
        check: args.check,
    };
    detection_capture::run(&repository(args.root), &request, &mut |line| {
        println!("{line}");
    })
}

fn run_build_detection(args: BuildDetectionArgs) -> Result<bool> {
    let root = repository(args.root);
    if !args.check {
        let out_root = args
            .out_root
            .map_or_else(|| root.clone(), |out| resolve(&out));
        println!("{}", detection_dataset::write(&root, &out_root)?);
        return Ok(true);
    }
    let differences = detection_dataset::check(&root)?;
    for difference in &differences {
        eprintln!("error: {difference}");
    }
    Ok(differences.is_empty())
}

fn run_release(args: ReleaseArgs) -> Result<()> {
    let root = repository(args.root);
    let descriptor = load_release_descriptor(&root)?;
    let ledger = check_committed_ledger(&root)?;
    println!(
        "release {} ({}) target={} generation={} consumer_baseline={} registry_version={}",
        descriptor.version,
        descriptor.tag,
        descriptor.target,
        descriptor.generation,
        descriptor.consumer_baseline,
        descriptor.registry_version,
    );
    if !args.dry_run {
        return Err(Error::value(
            "release archive build is not implemented in this milestone; use `cargo xtask release --dry-run`",
        ));
    }
    println!(
        "dry run: descriptor validated and {} matches regeneration; checking coverage gate",
        LEDGER_PATH
    );
    // A dry run or prepublish check stops at the coverage gate. The explicit
    // flag is accepted for symmetry with `ledger`.
    let gate = coverage_gate(&ledger);
    let _ = args.require_supported;
    gate?;
    println!("ok: dry run cleared the coverage gate");
    Ok(())
}

/// Reports the failure of a builder.
fn exit(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Reports the outcome of a command that prints its own errors.
fn exit_status(result: Result<bool>) -> ExitCode {
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => exit(Err(error)),
    }
}

fn run_validate(args: ValidateArgs) -> ExitCode {
    let root = repository(args.root);
    let options = Options {
        release: args.release,
        inputs: args.inputs.as_deref().map(resolve),
    };
    let report = validate(&root, &options);
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    for error in &report.errors {
        eprintln!("error: {error}");
    }
    if let Some(reason) = &report.aborted {
        eprintln!("error: validation could not be completed: {reason}");
        return ExitCode::FAILURE;
    }
    if !report.errors.is_empty() {
        eprintln!("\n{} validation error(s)", report.errors.len());
        return ExitCode::FAILURE;
    }
    for line in &report.summary {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Validate(args) => run_validate(args),
        Command::Plan(args) => exit(run_plan(args)),
        Command::FetchSources(args) => exit(run_fetch_sources(args)),
        Command::GenerateCatalog(args) => exit(run_generate_catalog(args)),
        Command::Semantics(args) => exit_status(run_semantics(args)),
        Command::CaptureFixtures(args) => exit_status(run_capture_fixtures(args)),
        Command::BuildZlib(args) => exit(run_build_zlib(args)),
        Command::CapturePacks(args) => exit(run_capture_packs(args)),
        Command::BuildPacks => exit(run_build_packs()),
        Command::BuildGeneration(args) => exit(run_build_generation(args)),
        Command::BuildScaleGeneration(args) => exit(run_build_scale_generation(args)),
        Command::NamesEval(args) => exit(run_names_eval(args)),
        Command::NamesEvalRust(args) => exit(run_names_eval_rust(args)),
        Command::NamesEvalPe(args) => exit(run_names_eval_pe(args)),
        Command::Bench(args) => run_bench(&args),
        Command::CompileNative(args) => exit(run_compile_native(args)),
        Command::BuildFunctiondb(args) => {
            exit(run_build_native(args, compile::plan, functiondb::build))
        }
        Command::BuildTypedb(args) => {
            exit(run_build_native(args, compile::type_plan, typedb::build))
        }
        Command::Pins(args) => exit(run_pins(args)),
        Command::Measure(command) => exit(run_measure(command)),
        Command::Compilerdb(command) => exit(run_compilerdb(command)),
        Command::Collect(command) => exit(run_collect(command)),
        Command::CaptureDetection(args) => exit(run_capture_detection(args)),
        Command::BuildDetection(args) => exit_status(run_build_detection(args)),
        Command::Ledger(args) => exit(run_ledger(args)),
        Command::Release(args) => exit(run_release(args)),
    }
}
