//! The machine a report was taken on.

use std::path::Path;
use std::process::Command;

use crate::bench::report::{Environment, LoadAverage};

/// The three load averages of `sysctl -n vm.loadavg` (`{ 1.0 2.0 3.0 }`) or
/// of `/proc/loadavg` (`1.0 2.0 3.0 2/300 4000`).
pub fn parse_load_average(text: &str) -> Result<[f64; 3], String> {
    let numbers: Vec<f64> = text
        .split_whitespace()
        .filter_map(|word| word.parse().ok())
        .take(3)
        .collect();
    numbers
        .try_into()
        .map_err(|_| format!("not a load average: {:?}", text.trim()))
}

/// Whether the machine was loaded: other work was already using more than half
/// of the CPUs at the start, or there was more work than CPUs at the end.
#[must_use]
pub fn is_loaded(load: &LoadAverage, logical_cpus: u64) -> bool {
    let cpus = logical_cpus as f64;
    load.at_start[0] > cpus / 2.0 || load.at_end[0] > cpus
}

fn output(program: &str, args: &[&str], directory: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(directory)
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn sysctl(key: &str) -> Result<String, String> {
    output("sysctl", &["-n", key], Path::new("."))
}

/// The value of the first `name : value` line of a `/proc` file.
fn proc_value(file: &str, name: &str) -> Result<String, String> {
    std::fs::read_to_string(file)
        .map_err(|error| format!("{file}: {error}"))?
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == name).then(|| value.trim().to_owned())
        })
        .ok_or_else(|| format!("{file} has no {name:?}"))
}

/// The load average of this machine now.
pub fn load_average() -> Result<[f64; 3], String> {
    let text = if cfg!(target_os = "macos") {
        sysctl("vm.loadavg")?
    } else {
        std::fs::read_to_string("/proc/loadavg")
            .map_err(|error| format!("/proc/loadavg: {error}"))?
    };
    parse_load_average(&text)
}

fn number(text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|error| format!("not a number: {text:?}: {error}"))
}

/// The name of the system, the CPU and the bytes of memory.
fn machine() -> Result<(String, String, u64), String> {
    if cfg!(target_os = "macos") {
        let here = Path::new(".");
        let os = format!(
            "{} {}",
            output("sw_vers", &["-productName"], here)?,
            output("sw_vers", &["-productVersion"], here)?
        );
        Ok((
            os,
            sysctl("machdep.cpu.brand_string")?,
            number(&sysctl("hw.memsize")?)?,
        ))
    } else {
        let os = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|text| {
                let name = text
                    .lines()
                    .find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
                Some(name.trim_matches('"').to_owned())
            })
            .unwrap_or_else(|| std::env::consts::OS.to_owned());
        // Not every architecture names its CPU here.
        let cpu = proc_value("/proc/cpuinfo", "model name")
            .unwrap_or_else(|_| std::env::consts::ARCH.to_owned());
        let memory = proc_value("/proc/meminfo", "MemTotal")?;
        let kib = number(memory.split_whitespace().next().unwrap_or_default())?;
        Ok((os, cpu, kib * 1024))
    }
}

/// The machine, the toolchain and the commit of the repository at `root`.
pub fn environment(root: &Path) -> Result<Environment, String> {
    let (os, cpu, memory_bytes) = machine()?;
    let logical_cpus = std::thread::available_parallelism()
        .map_err(|error| format!("number of CPUs: {error}"))?
        .get() as u64;
    Ok(Environment {
        os,
        arch: std::env::consts::ARCH.to_owned(),
        cpu,
        logical_cpus,
        memory_bytes,
        rustc: output("rustc", &["--version"], root)?,
        git_commit: output("git", &["rev-parse", "HEAD"], root)?,
        git_dirty: !output(
            "git",
            &["status", "--porcelain", "--untracked-files=no"],
            root,
        )?
        .is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_averages_of_both_systems_are_read() {
        assert_eq!(
            parse_load_average("{ 41.26 34.88 33.54 }\n").unwrap(),
            [41.26, 34.88, 33.54]
        );
        assert_eq!(
            parse_load_average("0.52 0.58 0.59 3/599 1234\n").unwrap(),
            [0.52, 0.58, 0.59]
        );
        assert!(parse_load_average("{ 1.0 }").is_err());
    }

    #[test]
    fn a_busy_machine_is_loaded() {
        let load = |start: f64, end: f64| LoadAverage {
            at_start: [start, 0.0, 0.0],
            at_end: [end, 0.0, 0.0],
        };
        assert!(!is_loaded(&load(2.0, 8.0), 8));
        assert!(is_loaded(&load(4.5, 4.0), 8));
        assert!(is_loaded(&load(1.0, 9.0), 8));
    }

    #[test]
    fn the_environment_of_this_machine_is_complete() {
        let environment = environment(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert!(!environment.os.is_empty());
        assert!(!environment.cpu.is_empty());
        assert!(environment.logical_cpus > 0);
        assert!(environment.memory_bytes > 0);
        assert!(environment.rustc.starts_with("rustc "));
        assert_eq!(environment.git_commit.len(), 40);
        let load = load_average().unwrap();
        assert!(load[0] >= 0.0);
    }
}
