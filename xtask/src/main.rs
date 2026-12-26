//! Repository automation, run as `cargo xtask <command>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::builder::PossibleValuesParser;
use clap::{Parser, Subcommand};
use fission_data::error::{Error, Result};
use fission_data::kb::ledger::{
    build_ledger, check_committed_ledger, coverage_gate, load_release_descriptor, render_ledger,
    unsupported_cells, LEDGER_PATH,
};
use fission_data::kb::{generation, scale, zlib};
use fission_data::{validate, Options};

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
    /// Build the FKB dataset of one zlib optimization level.
    BuildZlib(BuildZlibArgs),
    /// Assemble the zlib datasets into one generation.
    BuildGeneration(BuildGenerationArgs),
    /// Build a synthetic generation for the read-path benchmarks.
    BuildScaleGeneration(BuildScaleGenerationArgs),
    /// Generate, check or gate the coverage/readiness ledger.
    #[command(visible_alias = "coverage", visible_alias = "release-ledger")]
    Ledger(LedgerArgs),
    /// Dry-run the release prepublish checks; stops at the coverage gate.
    Release(ReleaseArgs),
}

#[derive(clap::Args)]
struct ValidateArgs {
    /// Repository root [default: the repository this tool was built from].
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// Enforce the redistribution policy for release artifacts: verified
    /// provenance, resolved licenses and their full text in NOTICE.
    #[arg(long)]
    release: bool,
    /// Pinned upstream inputs (tools/fetch_sources.py --dest); enables the
    /// SemanticDB citation and public-API checks.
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
    #[arg(long, default_value = "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0")]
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
        Command::BuildZlib(args) => exit(run_build_zlib(args)),
        Command::BuildGeneration(args) => exit(run_build_generation(args)),
        Command::BuildScaleGeneration(args) => exit(run_build_scale_generation(args)),
        Command::Ledger(args) => exit(run_ledger(args)),
        Command::Release(args) => exit(run_release(args)),
    }
}
