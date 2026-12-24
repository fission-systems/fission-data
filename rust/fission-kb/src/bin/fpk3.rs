//! `fpk3`: compile a canonical FKB generation into an FPK3 image.
//!
//! ```text
//! fpk3 build <generation-dir> <output> [--page-size N] [--payload-block-target N]
//! fpk3 verify <image> [--generation <generation-dir>]
//! fpk3 names --output <image> <name>@<version>=<library>...
//! ```
//!
//! `verify` runs `Deep` validation; with `--generation` it also runs the
//! build-time equivalence check against that generation (spec section 15).
//!
//! `names` builds a names-only image from libraries that you have: x86-64 COFF
//! libraries, or x86-64 or AArch64 ELF objects and static archives. It takes
//! the target from the inputs, and writes `<image>.records.jsonl` and
//! `<image>.provenance.jsonl` beside it. See `fission_kb::names`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fission_kb::canonical::canonical_json;
use fission_kb::fpk3::deep::{check_equivalence, validate_deep, Limits};
use fission_kb::fpk3::writer::{write_generation, WriterOptions};
use fission_kb::names::{build, Input};
use serde_json::{json, Value};

const USAGE: &str =
    "usage: fpk3 build <generation-dir> <output> [--page-size N] [--payload-block-target N]
       fpk3 verify <image> [--generation <generation-dir>]
       fpk3 names --output <image> <name>@<version>=<library.lib | library.a | object.o>...";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn verify(args: &[String]) -> Result<(), String> {
    let (image, generation) = match args {
        [image] => (image, None),
        [image, flag, generation] if flag == "--generation" => (image, Some(generation)),
        _ => return Err(USAGE.into()),
    };
    let bytes = std::fs::read(image).map_err(|e| format!("{image}: {e}"))?;
    match generation {
        None => {
            let report = validate_deep(&bytes, &Limits::default()).map_err(|e| e.to_string())?;
            println!(
                "{{\"deep\":\"ok\",\"root_sha256\":\"{}\",\"entities\":{},\"pages\":{}}}",
                hex(&report.root_sha256),
                report.entity_count,
                report.page_count
            );
        }
        Some(generation) => {
            let report =
                check_equivalence(&bytes, &PathBuf::from(generation)).map_err(|e| e.to_string())?;
            println!(
                "{{\"deep\":\"ok\",\"equivalence\":\"ok\",\"root_sha256\":\"{}\",\"entities\":{},\"aliases\":{},\"shards\":{}}}",
                hex(&report.deep.root_sha256),
                report.entities_checked,
                report.aliases_checked,
                report.shards_verified
            );
        }
    }
    Ok(())
}

/// `<name>@<version>=<path>`.
fn input(argument: &str) -> Result<Input, String> {
    let (library, path) = argument
        .split_once('=')
        .ok_or_else(|| format!("{argument}: expected <name>@<version>=<library>"))?;
    let (library, version) = library
        .split_once('@')
        .ok_or_else(|| format!("{argument}: expected <name>@<version>=<library>"))?;
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let file = Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{path}: not a file"))?;
    Ok(Input {
        library: library.to_owned(),
        version: version.to_owned(),
        file,
        data,
    })
}

fn json_lines(path: &str, values: &[Value]) -> Result<(), String> {
    let mut text = String::new();
    for value in values {
        text.push_str(&canonical_json(value).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn names(args: &[String]) -> Result<(), String> {
    let [flag, output, libraries @ ..] = args else {
        return Err(USAGE.into());
    };
    if flag != "--output" || libraries.is_empty() {
        return Err(USAGE.into());
    }
    let inputs = libraries
        .iter()
        .map(|argument| input(argument))
        .collect::<Result<Vec<_>, _>>()?;
    let built = build(&inputs).map_err(|e| e.to_string())?;
    std::fs::write(output, &built.image).map_err(|e| format!("{output}: {e}"))?;
    json_lines(&format!("{output}.records.jsonl"), &built.records)?;
    json_lines(&format!("{output}.provenance.jsonl"), &built.provenance)?;
    let report = built.report;
    println!(
        "{}",
        json!({
            "functions": report.functions,
            "identifiable": report.identifiable,
            "usable": report.usable,
            "confusable": report.confusable,
            "skipped": report.skipped,
            "target": built.target,
            "bytes": built.image.len(),
            "root_sha256": hex(&built.root_sha256),
        })
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    if let [command, rest @ ..] = args {
        if command == "verify" {
            return verify(rest);
        }
        if command == "names" {
            return names(rest);
        }
    }
    let [command, generation, output, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    if command != "build" {
        return Err(USAGE.into());
    }
    let mut options = WriterOptions::default();
    let mut flags = rest.iter();
    while let Some(flag) = flags.next() {
        let value = flags
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| format!("{flag} needs an integer value"))?;
        match flag.as_str() {
            "--page-size" => options.page_size = value,
            "--payload-block-target" => options.payload_block_target = value,
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
    }
    let image =
        write_generation(&PathBuf::from(generation), &options).map_err(|e| e.to_string())?;
    std::fs::write(output, &image.bytes).map_err(|e| format!("{output}: {e}"))?;
    println!(
        "{{\"bytes\":{},\"root_sha256\":\"{}\"}}",
        image.bytes.len(),
        hex(&image.root_sha256)
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("fpk3: {message}");
            ExitCode::FAILURE
        }
    }
}
