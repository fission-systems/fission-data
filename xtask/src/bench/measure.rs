//! Running the reader's `read_path` bench binary, one fresh process per sample,
//! and reading what it prints.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::bench::report::{Opens, Query, Scenarios, Stat};

/// Every query kind of `KnowledgeResolver`, each with a hit and a miss.
pub const QUERY_NAMES: [&str; 19] = [
    "identify_function_hit",
    "identify_function_miss",
    "identify_function_bytes_hit_raw",
    "identify_function_bytes_hit_linked",
    "identify_function_bytes_miss_occupied_bucket",
    "identify_function_bytes_miss_empty_bucket",
    "resolve_type_hit",
    "resolve_type_miss",
    "resolve_prototype_hit",
    "resolve_prototype_miss",
    "resolve_aggregates",
    "resolve_semantics_hit",
    "resolve_semantics_miss",
    "detect_toolchain_hit",
    "detect_toolchain_miss",
    "library_membership_hit",
    "library_membership_miss",
    "runtime_observations_hit",
    "runtime_observations_miss",
];

/// Measured queries by name, and the kinds that had no inputs.
pub type Queries = (BTreeMap<String, Query>, Vec<String>);

/// Runs one measurement of the bench binary in a fresh process.
pub trait Worker {
    /// The JSON object the process printed, with `peak_rss_bytes`.
    fn run(&self, args: &[OsString]) -> Result<Value, String>;
}

/// [`Worker`] over the built `read_path` binary.
pub struct ProcessWorker {
    pub reader: PathBuf,
}

impl Worker for ProcessWorker {
    fn run(&self, args: &[OsString]) -> Result<Value, String> {
        // Peak RSS of a child is read from outside on macOS; on Linux the
        // worker reports its own `VmHWM` as `peak_rss_kib`.
        let mut command = if cfg!(target_os = "macos") {
            let mut command = Command::new("/usr/bin/time");
            command.arg("-l").arg(&self.reader);
            command
        } else {
            Command::new(&self.reader)
        };
        let mode = args
            .first()
            .map(|mode| mode.to_string_lossy().into_owned())
            .unwrap_or_default();
        let output = command
            .args(args)
            .output()
            .map_err(|error| format!("read_path {mode}: {error}"))?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!(
                "read_path {mode} failed ({}): {}",
                output.status,
                stderr
                    .lines()
                    .find(|line| line.starts_with("read_path:"))
                    .unwrap_or_else(|| stderr.trim())
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout.lines().last().unwrap_or_default();
        let mut report: Value = serde_json::from_str(line)
            .map_err(|error| format!("read_path {mode} printed no JSON: {error}"))?;
        let peak = if cfg!(target_os = "macos") {
            report["peak_footprint_bytes"] = peak_footprint_of_time(&stderr).into();
            peak_rss_of_time(&stderr)
        } else {
            report["peak_rss_kib"].as_u64().map(|kib| kib * 1024)
        };
        report["peak_rss_bytes"] = peak.into();
        Ok(report)
    }
}

/// The number before `label` in the output of macOS `/usr/bin/time -l`.
fn of_time(stderr: &str, label: &str) -> Option<u64> {
    stderr
        .lines()
        .find_map(|line| line.trim().strip_suffix(label)?.trim().parse().ok())
}

/// Peak resident set size from the output of macOS `/usr/bin/time -l`.
#[must_use]
pub fn peak_rss_of_time(stderr: &str) -> Option<u64> {
    of_time(stderr, "maximum resident set size")
}

/// Peak memory footprint from the same output; it counts compressed pages at
/// their compressed size.
#[must_use]
pub fn peak_footprint_of_time(stderr: &str) -> Option<u64> {
    of_time(stderr, "peak memory footprint")
}

/// The minimum, median and maximum of the samples.
pub fn stat(values: &[f64]) -> Result<Stat, String> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return Err("no samples".to_owned());
    };
    let middle = sorted.len() / 2;
    let median = if sorted.len() % 2 == 0 {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    };
    Ok(Stat {
        min,
        median,
        max,
        samples: u32::try_from(sorted.len()).map_err(|_| "too many samples")?,
    })
}

/// The number at `key` of what a worker printed.
pub fn number(report: &Value, key: &str) -> Result<f64, String> {
    report[key]
        .as_f64()
        .ok_or_else(|| format!("read_path reported no number `{key}`"))
}

/// Opens with `mode` in `samples` fresh processes. `target` is called before
/// each one and gives the file or directory to open.
pub fn cold_start(
    worker: &dyn Worker,
    mode: &str,
    target: &mut dyn FnMut() -> Result<PathBuf, String>,
    samples: u32,
) -> Result<Opens, String> {
    let (mut open_ms, mut rss, mut peak) = (Vec::new(), Vec::new(), Vec::new());
    let mut footprint = Vec::new();
    for _ in 0..samples {
        let target = target()?;
        let report = worker.run(&[mode.into(), target.into_os_string()])?;
        open_ms.push(number(&report, "elapsed_ms")?);
        rss.push(number(&report, "rss_after_kib")? * 1024.0);
        peak.push(number(&report, "peak_rss_bytes")?);
        footprint.extend(report["peak_footprint_bytes"].as_f64());
    }
    Ok(Opens {
        open_ms: stat(&open_ms)?,
        rss_bytes: stat(&rss)?,
        peak_rss_bytes: stat(&peak)?,
        peak_footprint_bytes: (!footprint.is_empty())
            .then(|| stat(&footprint))
            .transpose()?,
    })
}

/// Runs each of `scenarios` of the `cold` mode in `samples` fresh processes and
/// takes the median of every number. `image` is called before each process and
/// gives the image to open.
pub fn first_queries(
    worker: &dyn Worker,
    scenarios: &[&str],
    image: &mut dyn FnMut() -> Result<PathBuf, String>,
    probes: &Path,
    samples: u32,
) -> Result<Scenarios, String> {
    let mut all = Scenarios::new();
    for &scenario in scenarios {
        let mut runs: BTreeMap<String, Vec<f64>> = BTreeMap::new();
        for _ in 0..samples {
            let target = image()?;
            let answer = worker.run(&[
                "cold".into(),
                target.into_os_string(),
                probes.into(),
                scenario.into(),
            ])?;
            let mut add = |name: String, value: f64| runs.entry(name).or_default().push(value);
            for key in ["open_ms", "total_ms", "page_verifications", "disk_reads"] {
                add(key.to_owned(), number(&answer, key)?);
            }
            add("rss_bytes".to_owned(), number(&answer, "rss_kib")? * 1024.0);
            add(
                "peak_rss_bytes".to_owned(),
                number(&answer, "peak_rss_bytes")?,
            );
            if let Some(footprint) = answer["peak_footprint_bytes"].as_f64() {
                add("peak_footprint_bytes".to_owned(), footprint);
            }
            for (done, elapsed) in answer["elapsed_ms_after"].as_object().into_iter().flatten() {
                if let Some(elapsed) = elapsed.as_f64() {
                    add(format!("elapsed_ms_after_{done}"), elapsed);
                }
            }
        }
        let medians = runs
            .into_iter()
            .map(|(name, values)| Ok((name, stat(&values)?.median)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        all.insert(scenario.to_owned(), medians);
    }
    Ok(all)
}

/// What a query mode of the worker printed besides the latencies, with its
/// resident size in bytes like every other memory number of the report.
#[must_use]
pub fn query_run(answer: &Value) -> BTreeMap<String, Value> {
    let mut run: BTreeMap<String, Value> = answer
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    for key in ["queries", "mode", "budget_ms", "peak_rss_kib"] {
        run.remove(key);
    }
    if let Some(kib) = run.remove("rss_kib").and_then(|kib| kib.as_u64()) {
        run.insert("rss_bytes".to_owned(), (kib * 1024).into());
    }
    run
}

/// A problem for every query whose hit count contradicts its name: a `_miss`
/// query must never hit and every other query must hit on every call. A
/// matching regression would otherwise make a benchmark faster by returning
/// nothing.
#[must_use]
pub fn check_query_outcomes(queries: &BTreeMap<String, Query>) -> Vec<String> {
    queries
        .iter()
        .filter_map(|(name, query)| {
            let expected = if name.contains("_miss") {
                0
            } else {
                query.calls
            };
            (query.hit_calls != expected).then(|| {
                format!(
                    "{name}: {} of {} calls hit, expected {expected}",
                    query.hit_calls, query.calls
                )
            })
        })
        .collect()
}

/// The measured queries of a worker report and the kinds that had no inputs.
/// Every kind of [`QUERY_NAMES`] must be there, with the expected outcomes.
pub fn parse_queries(report: &Value) -> Result<Queries, String> {
    let (mut measured, mut not_measured) = (BTreeMap::new(), Vec::new());
    for name in QUERY_NAMES {
        let found = &report["queries"][name];
        if found.is_null() {
            return Err(format!("read_path did not report the query {name}"));
        }
        if found["calls"] == 0 {
            not_measured.push(name.to_owned());
            continue;
        }
        let query: Query = serde_json::from_value(found.clone())
            .map_err(|error| format!("read_path query {name}: {error}"))?;
        measured.insert(name.to_owned(), query);
    }
    let problems = check_query_outcomes(&measured);
    if !problems.is_empty() {
        return Err(format!("wrong query outcomes: {}", problems.join("; ")));
    }
    Ok((measured, not_measured))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::{json, Map};

    use super::*;

    /// A worker that answers from a list and records its calls.
    struct Fake {
        answers: RefCell<Vec<Result<Value, String>>>,
        calls: RefCell<Vec<Vec<OsString>>>,
    }

    impl Fake {
        fn new(answers: Vec<Result<Value, String>>) -> Self {
            Self {
                answers: RefCell::new(answers),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl Worker for Fake {
        fn run(&self, args: &[OsString]) -> Result<Value, String> {
            self.calls.borrow_mut().push(args.to_vec());
            self.answers.borrow_mut().remove(0)
        }
    }

    fn open_answer(elapsed_ms: f64, rss_kib: u64) -> Result<Value, String> {
        Ok(json!({
            "elapsed_ms": elapsed_ms,
            "rss_after_kib": rss_kib,
            "peak_rss_bytes": rss_kib * 2048,
        }))
    }

    #[test]
    fn every_cold_start_sample_is_a_fresh_process_on_a_fresh_target() {
        let worker = Fake::new(vec![
            open_answer(9.0, 30),
            open_answer(1.0, 10),
            open_answer(5.0, 20),
        ]);
        let mut made = 0;
        let mut target = || {
            made += 1;
            Ok(PathBuf::from(format!("copy-{made}")))
        };
        let opens = cold_start(&worker, "open-fpk3", &mut target, 3).unwrap();
        assert_eq!(made, 3);
        assert_eq!(
            worker
                .calls
                .borrow()
                .iter()
                .map(|args| args.join(std::ffi::OsStr::new(" ")))
                .collect::<Vec<_>>(),
            ["open-fpk3 copy-1", "open-fpk3 copy-2", "open-fpk3 copy-3"]
        );
        assert_eq!(
            opens.open_ms,
            Stat {
                min: 1.0,
                median: 5.0,
                max: 9.0,
                samples: 3
            }
        );
        assert_eq!(opens.rss_bytes.median, 20.0 * 1024.0);
        assert_eq!(opens.peak_rss_bytes.max, 30.0 * 2048.0);
    }

    #[test]
    fn a_failed_or_incomplete_sample_fails_the_run() {
        let mut target = || Ok(PathBuf::from("generation"));
        let failed = Fake::new(vec![Err("read_path: broken".to_owned())]);
        let error = cold_start(&failed, "open", &mut target, 1).unwrap_err();
        assert_eq!(error, "read_path: broken");
        let incomplete = Fake::new(vec![Ok(json!({"rss_after_kib": 1}))]);
        let error = cold_start(&incomplete, "open", &mut target, 1).unwrap_err();
        assert!(error.contains("elapsed_ms"), "{error}");
    }

    #[test]
    fn first_queries_are_the_medians_of_fresh_processes() {
        let answer = |base: u64| {
            Ok(json!({
                "open_ms": base, "total_ms": base * 10, "page_verifications": base * 2,
                "disk_reads": base * 3, "rss_kib": base, "peak_rss_bytes": base * 4096,
                "elapsed_ms_after": {"1": base * 5, "10": base * 7},
            }))
        };
        let worker = Fake::new(vec![answer(9), answer(1), answer(5)]);
        let mut made = 0;
        let mut image = || {
            made += 1;
            Ok(PathBuf::from(format!("copy-{made}")))
        };
        let scenarios =
            first_queries(&worker, &["functions"], &mut image, "probes".as_ref(), 3).unwrap();
        assert_eq!(
            worker.calls.borrow()[2].join(std::ffi::OsStr::new(" ")),
            "cold copy-3 probes functions"
        );
        let medians = &scenarios["functions"];
        for (key, value) in [
            ("open_ms", 5.0),
            ("total_ms", 50.0),
            ("page_verifications", 10.0),
            ("disk_reads", 15.0),
            ("rss_bytes", 5.0 * 1024.0),
            ("peak_rss_bytes", 5.0 * 4096.0),
            ("elapsed_ms_after_1", 25.0),
            ("elapsed_ms_after_10", 35.0),
        ] {
            assert_eq!(medians[key], value, "{key}");
        }
    }

    #[test]
    fn peak_footprint_is_recorded_where_time_reports_it() {
        let output = "             2162688  maximum resident set size
             1100000  peak memory footprint
";
        assert_eq!(peak_footprint_of_time(output), Some(1_100_000));
        assert_eq!(peak_footprint_of_time("nothing"), None);

        let answer = |footprint: u64| {
            Ok(json!({
                "elapsed_ms": 1.0, "rss_after_kib": 1, "peak_rss_bytes": 1,
                "peak_footprint_bytes": footprint,
            }))
        };
        let worker = Fake::new(vec![answer(30), answer(10), answer(20)]);
        let mut target = || Ok(PathBuf::from("generation"));
        let opens = cold_start(&worker, "open", &mut target, 3).unwrap();
        assert_eq!(opens.peak_footprint_bytes.unwrap().median, 20.0);

        let worker = Fake::new(vec![open_answer(1.0, 1)]);
        let opens = cold_start(&worker, "open", &mut target, 1).unwrap();
        assert_eq!(opens.peak_footprint_bytes, None);
    }

    #[test]
    fn a_query_run_keeps_everything_but_the_latencies() {
        let run = query_run(&json!({
            "mode": "queries", "budget_ms": 1000, "peak_rss_kib": 3, "queries": {},
            "rss_kib": 2, "index_build_equivalent_ms": 0.5,
            "size_buckets": {"max_bucket": 8},
            "hashes_per_occupied_miss": {"mask_groups": 1.9},
        }));
        assert_eq!(
            run.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "hashes_per_occupied_miss",
                "index_build_equivalent_ms",
                "rss_bytes",
                "size_buckets",
            ]
        );
        assert_eq!(run["rss_bytes"], 2048);
    }

    #[test]
    fn statistics_of_an_even_number_of_samples() {
        let stat = stat(&[4.0, 1.0, 2.0, 3.0]).unwrap();
        assert_eq!((stat.min, stat.median, stat.max), (1.0, 2.5, 4.0));
        assert!(super::stat(&[]).is_err());
    }

    #[test]
    fn peak_rss_is_read_from_the_output_of_time() {
        let output = "        0.01 real         0.00 user         0.00 sys
             2162688  maximum resident set size
                 240  page reclaims
             1100000  peak memory footprint
";
        assert_eq!(peak_rss_of_time(output), Some(2_162_688));
        assert_eq!(peak_rss_of_time("nothing"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_exits_with_an_error_is_an_error() {
        let worker = ProcessWorker {
            reader: PathBuf::from("/usr/bin/false"),
        };
        assert!(worker.run(&[]).is_err());
    }

    fn query(calls: u64, hit_calls: u64) -> Value {
        json!({
            "distinct_queries": calls, "calls": calls, "hit_calls": hit_calls,
            "first_p50_us": 1.0, "first_p95_us": 2.0, "first_p99_us": 3.0, "first_max_us": 4.0,
            "p50_us": 1.0, "p95_us": 2.0, "p99_us": 3.0, "max_us": 4.0,
            "mean_us": 1.5, "throughput_per_s": 1000.0,
        })
    }

    /// A report of a worker in which every query behaves.
    fn queries() -> Map<String, Value> {
        QUERY_NAMES
            .iter()
            .map(|name| {
                let hits = if name.contains("_miss") { 0 } else { 8 };
                ((*name).to_owned(), query(8, hits))
            })
            .collect()
    }

    #[test]
    fn consistent_outcomes_pass_and_queries_without_inputs_are_listed() {
        let mut all = queries();
        all.insert("identify_function_bytes_hit_raw".to_owned(), query(0, 0));
        let (measured, not_measured) = parse_queries(&json!({ "queries": all })).unwrap();
        assert_eq!(measured.len(), QUERY_NAMES.len() - 1);
        assert_eq!(not_measured, ["identify_function_bytes_hit_raw"]);
        assert_eq!(measured["resolve_type_hit"].p95_us, 2.0);
        assert_eq!(measured["resolve_type_hit"].first_max_us, 4.0);
        assert_eq!(measured["resolve_type_hit"].mean_us, 1.5);
    }

    #[test]
    fn a_hit_query_that_misses_fails() {
        let mut all = queries();
        all.insert("resolve_semantics_hit".to_owned(), query(10, 9));
        let error = parse_queries(&json!({ "queries": all })).unwrap_err();
        assert!(error.contains("resolve_semantics_hit"), "{error}");
    }

    #[test]
    fn a_miss_query_that_hits_fails() {
        let mut all = queries();
        all.insert(
            "identify_function_bytes_miss_occupied_bucket".to_owned(),
            query(4, 1),
        );
        let error = parse_queries(&json!({ "queries": all })).unwrap_err();
        assert!(error.contains("expected 0"), "{error}");
    }

    #[test]
    fn a_report_without_a_query_or_a_percentile_fails() {
        let mut missing = queries();
        missing.remove("detect_toolchain_miss");
        let error = parse_queries(&json!({ "queries": missing })).unwrap_err();
        assert!(error.contains("detect_toolchain_miss"), "{error}");

        let mut old = queries();
        old["resolve_type_hit"]
            .as_object_mut()
            .unwrap()
            .remove("p95_us");
        let error = parse_queries(&json!({ "queries": old })).unwrap_err();
        assert!(error.contains("p95_us"), "{error}");
    }
}
