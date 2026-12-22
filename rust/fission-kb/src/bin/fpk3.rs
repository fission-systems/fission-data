//! `fpk3`: compile a canonical FKB generation into an FPK3 image.
//!
//! ```text
//! fpk3 build <generation-dir> <output> [--page-size N] [--payload-block-target N] [--cold-block-target N]
//! fpk3 verify <image> [--generation <generation-dir>]
//! ```
//!
//! `verify` runs `Deep` validation; with `--generation` it also runs the
//! build-time equivalence check against that generation (spec section 15).

use std::path::PathBuf;
use std::process::ExitCode;

use fission_kb::fpk3::deep::{check_equivalence, validate_deep, Limits};
use fission_kb::fpk3::writer::{write_generation, WriterOptions};

const USAGE: &str =
    "usage: fpk3 build <generation-dir> <output> [--page-size N] [--payload-block-target N]
                  [--cold-block-target N]
       fpk3 verify <image> [--generation <generation-dir>]";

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

fn run(args: &[String]) -> Result<(), String> {
    if let [command, rest @ ..] = args {
        if command == "verify" {
            return verify(rest);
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
            "--cold-block-target" => options.cold_block_target = value,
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
