//! Repository automation, run as `cargo xtask <command>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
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

/// An absolute path with symbolic links resolved as far as they exist.
fn resolve(path: &Path) -> PathBuf {
    path.canonicalize()
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn run_validate(args: ValidateArgs) -> ExitCode {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let root = resolve(&args.root.unwrap_or(repository));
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
    }
}
