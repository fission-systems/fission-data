//! The JSON report of `cargo xtask bench`.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Version of the report layout. A baseline of another version is rejected.
pub const SCHEMA: &str = "fission-data/kb-benchmark/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    /// The machine was loaded, so times and memory are indicative only.
    pub indicative_only: bool,
    pub notes: Vec<String>,
    pub environment: Environment,
    pub load_average: LoadAverage,
    pub settings: Settings,
    /// Peak RSS of a worker process that loads nothing.
    pub process_peak_rss_bytes: Stat,
    pub datasets: BTreeMap<String, Dataset>,
}

/// The machine and the code the numbers were taken with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    pub os: String,
    pub arch: String,
    pub cpu: String,
    pub logical_cpus: u64,
    pub memory_bytes: u64,
    pub rustc: String,
    pub git_commit: String,
    pub git_dirty: bool,
}

/// The 1, 5 and 15 minute load averages of the machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadAverage {
    /// Before the harness built or generated anything.
    pub at_start: [f64; 3],
    pub at_end: [f64; 3],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub samples: u32,
    pub query_budget_ms: u64,
    pub scale_impls: u64,
    pub scale_seed: i64,
    pub uncached: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dataset {
    pub input: Input,
    /// On-disk size by backend.
    pub disk: BTreeMap<String, Size>,
    pub backends: BTreeMap<String, Backend>,
    /// Parts of opening a generation, with `--diagnostics`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Value>,
}

/// What was measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// `generation` or `image`.
    pub kind: String,
    /// See [`location`].
    pub location: String,
    /// SHA-256 of `generation.json`, or the root digest of the image. Two
    /// reports are comparable only where this agrees.
    pub sha256: String,
    pub entities: u64,
    pub function_impls: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Size {
    pub raw_bytes: u64,
    /// The sum of the gzip sizes of the files.
    pub gzip_bytes: u64,
    pub parts: BTreeMap<String, Part>,
    pub ratios: BTreeMap<String, f64>,
    /// Records of every table of a generation, summed over its shards.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub records: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub raw_bytes: u64,
    /// `None` for a part of a file.
    pub gzip_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Backend {
    pub cold_start: ColdStart,
    /// Warm latency of every query kind that had inputs.
    pub queries: BTreeMap<String, Query>,
    /// Query kinds without inputs in this dataset.
    pub not_measured: Vec<String>,
    /// What the process that ran the queries reported about itself and the
    /// data: index build time, size buckets, hashes per miss, memory and
    /// reads. For a generation that process also holds the JSONL resolver the
    /// inputs are sampled from.
    pub query_run: BTreeMap<String, Value>,
    /// Queries of a process that just opened the image; FPK3 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_queries: Option<FirstQueries>,
}

/// Medians of every number a scenario reports, by scenario.
pub type Scenarios = BTreeMap<String, BTreeMap<String, f64>>;

/// Each scenario in fresh processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirstQueries {
    /// The image is in the operating system's cache.
    pub cached: Scenarios,
    /// Each process reads a fresh copy that is not in the cache.
    pub uncached: Option<Scenarios>,
}

/// `KnowledgeResolver` opened once in each of several fresh processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColdStart {
    /// The files are in the operating system's cache.
    pub cached: Opens,
    /// Each process reads a fresh copy that is not in the cache.
    pub uncached: Option<Opens>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Opens {
    pub open_ms: Stat,
    /// Resident set size right after the open.
    pub rss_bytes: Stat,
    pub peak_rss_bytes: Stat,
    /// Peak memory footprint, which only macOS reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_footprint_bytes: Option<Stat>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Stat {
    pub min: f64,
    pub median: f64,
    pub max: f64,
    pub samples: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Query {
    pub distinct_queries: u64,
    pub calls: u64,
    pub hit_calls: u64,
    /// Latency of the first call with each input.
    pub first_p50_us: f64,
    pub first_p95_us: f64,
    pub first_p99_us: f64,
    pub first_max_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub throughput_per_s: f64,
}

/// Where a dataset came from, without local paths: relative to the repository,
/// or only the file name for an input outside it. Both paths are absolute.
/// A path that goes up with `..` counts as outside.
#[must_use]
pub fn location(root: &Path, path: &Path) -> String {
    let shown = path
        .strip_prefix(root)
        .ok()
        // Below the root only if nothing climbs out of it again.
        .filter(|below| !below.components().any(|part| part == Component::ParentDir))
        .or_else(|| path.file_name().map(Path::new))
        .unwrap_or_else(|| Path::new(""));
    shown
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_location_is_repository_relative_or_a_bare_name() {
        let root = Path::new("/work/repository");
        assert_eq!(
            location(
                root,
                Path::new("/work/repository/datasets/fkb/zlib/1.3.1/linux")
            ),
            "datasets/fkb/zlib/1.3.1/linux"
        );
        assert_eq!(
            location(root, Path::new("/home/someone/images/big.fpk3")),
            "big.fpk3"
        );
    }

    #[test]
    fn a_location_that_climbs_out_of_the_repository_is_a_bare_name() {
        let root = Path::new("/work/repository");
        assert_eq!(
            location(
                root,
                Path::new("/work/repository/../../home/someone/images/big.fpk3")
            ),
            "big.fpk3"
        );
    }
}
