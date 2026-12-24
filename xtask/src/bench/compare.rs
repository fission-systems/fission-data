//! Comparing a report with a baseline.
//!
//! Sizes are decided by the data and the writer, so they are always checked.
//! Times and memory are checked only when both reports come from the same kind
//! of machine and neither was loaded; otherwise they are shown.

use std::collections::BTreeMap;

use crate::bench::report::{Dataset, Report, SCHEMA};

/// How much worse than the baseline a metric may be, as a fraction of it.
#[derive(Debug, Clone, Copy)]
pub struct Tolerance {
    pub size: f64,
    pub time: f64,
    pub memory: f64,
}

impl Default for Tolerance {
    fn default() -> Self {
        Self {
            size: 0.01,
            time: 0.5,
            memory: 0.2,
        }
    }
}

/// One metric that is worse or better than the baseline by more than its
/// tolerance.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub metric: String,
    pub baseline: f64,
    pub current: f64,
    /// Worse, not better.
    pub worse: bool,
    /// A worse metric that fails the comparison.
    pub gating: bool,
}

#[derive(Debug, Default)]
pub struct Comparison {
    pub compared: usize,
    pub changes: Vec<Change>,
    /// Why the reports cannot be compared in part; each fails the comparison.
    pub problems: Vec<String>,
    /// Why times and memory are not checked, if they are not.
    pub notes: Vec<String>,
}

impl Comparison {
    #[must_use]
    pub fn failed(&self) -> bool {
        !self.problems.is_empty() || self.changes.iter().any(|change| change.gating)
    }

    /// The lines to print.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .notes
            .iter()
            .map(|note| format!("note: {note}"))
            .collect();
        for change in &self.changes {
            let verdict = match (change.worse, change.gating) {
                (true, true) => "REGRESSION",
                (true, false) => "worse (not checked)",
                (false, _) => "better",
            };
            lines.push(format!(
                "{verdict}: {} {} -> {}",
                change.metric, change.baseline, change.current
            ));
        }
        lines.extend(
            self.problems
                .iter()
                .map(|problem| format!("problem: {problem}")),
        );
        lines.push(format!(
            "compared {} metrics: {} regressions, {} problems",
            self.compared,
            self.changes.iter().filter(|change| change.gating).count(),
            self.problems.len()
        ));
        lines
    }
}

#[derive(Debug, Clone, Copy)]
enum Class {
    Size,
    Time,
    Memory,
}

/// One number of a report. A difference up to `noise` is never a change.
struct Metric {
    class: Class,
    value: f64,
    noise: f64,
}

/// Below these, a difference is the noise of the timer or of the allocator.
const NOISE_US: f64 = 1.0;
const NOISE_MS: f64 = 1.0;
const NOISE_BYTES: f64 = 1_048_576.0;

/// Every number of a dataset that can get worse, by name.
fn metrics(dataset: &Dataset) -> BTreeMap<String, Metric> {
    let mut metrics = BTreeMap::new();
    let mut add = |name: String, class: Class, value: f64| {
        let noise = match class {
            Class::Size => 0.0,
            Class::Time if name.ends_with("_us") => NOISE_US,
            Class::Time => NOISE_MS,
            Class::Memory => NOISE_BYTES,
        };
        metrics.insert(
            name,
            Metric {
                class,
                value,
                noise,
            },
        );
    };
    for (backend, size) in &dataset.disk {
        add(
            format!("disk/{backend}/raw_bytes"),
            Class::Size,
            size.raw_bytes as f64,
        );
        add(
            format!("disk/{backend}/gzip_bytes"),
            Class::Size,
            size.gzip_bytes as f64,
        );
    }
    for (name, backend) in &dataset.backends {
        let cold = &backend.cold_start;
        let uncached = cold.uncached.as_ref().map(|opens| ("uncached_", opens));
        for (prefix, opens) in std::iter::once(("", &cold.cached)).chain(uncached) {
            add(
                format!("{name}/{prefix}open_ms"),
                Class::Time,
                opens.open_ms.median,
            );
            add(
                format!("{name}/{prefix}rss_bytes"),
                Class::Memory,
                opens.rss_bytes.median,
            );
            add(
                format!("{name}/{prefix}peak_rss_bytes"),
                Class::Memory,
                opens.peak_rss_bytes.median,
            );
        }
        for (query, found) in &backend.queries {
            for (percentile, value) in [
                ("p50_us", found.p50_us),
                ("p95_us", found.p95_us),
                ("p99_us", found.p99_us),
            ] {
                add(format!("{name}/{query}/{percentile}"), Class::Time, value);
            }
        }
        for (scenario, values) in &backend.first_queries {
            for (key, class) in [("total_ms", Class::Time), ("peak_rss_bytes", Class::Memory)] {
                if let Some(&value) = values.get(key) {
                    add(format!("{name}/first/{scenario}/{key}"), class, value);
                }
            }
        }
    }
    metrics
}

/// Why times and memory of the two reports say nothing about the code.
fn unchecked(baseline: &Report, current: &Report) -> Vec<String> {
    let mut notes = Vec::new();
    let machine = |report: &Report| {
        let environment = &report.environment;
        (
            environment.os.clone(),
            environment.arch.clone(),
            environment.cpu.clone(),
            environment.logical_cpus,
        )
    };
    if machine(baseline) != machine(current) {
        notes.push(
            "the reports are of different machines: times and memory are not checked".to_owned(),
        );
    }
    for (name, report) in [("baseline", baseline), ("report", current)] {
        if report.indicative_only {
            notes.push(format!(
                "the {name} was taken on a loaded machine: times and memory are indicative only \
                 and are not checked"
            ));
        }
    }
    notes
}

#[must_use]
pub fn compare(baseline: &Report, current: &Report, tolerance: &Tolerance) -> Comparison {
    let mut comparison = Comparison::default();
    for (name, report) in [("baseline", baseline), ("report", current)] {
        if report.schema != SCHEMA {
            comparison.problems.push(format!(
                "the {name} has schema {:?}, this tool compares {SCHEMA:?}",
                report.schema
            ));
        }
    }
    if !comparison.problems.is_empty() {
        return comparison;
    }
    comparison.notes = unchecked(baseline, current);
    let timing_checked = comparison.notes.is_empty();
    for (label, before) in &baseline.datasets {
        let Some(after) = current.datasets.get(label) else {
            comparison
                .problems
                .push(format!("{label}: the dataset was not measured"));
            continue;
        };
        if before.input.sha256 != after.input.sha256 {
            comparison.problems.push(format!(
                "{label}: not comparable, the input data differs from that of the baseline; \
                 take a new baseline"
            ));
            continue;
        }
        let after = metrics(after);
        for (name, before) in metrics(before) {
            let metric = format!("{label}/{name}");
            let Some(after) = after.get(&name) else {
                comparison
                    .problems
                    .push(format!("{metric}: measured in the baseline, not now"));
                continue;
            };
            comparison.compared += 1;
            let allowed = match before.class {
                Class::Size => tolerance.size,
                Class::Time => tolerance.time,
                Class::Memory => tolerance.memory,
            };
            let difference = after.value - before.value;
            if difference.abs() <= before.noise || difference.abs() <= before.value * allowed {
                continue;
            }
            let worse = difference > 0.0;
            comparison.changes.push(Change {
                metric,
                baseline: before.value,
                current: after.value,
                worse,
                gating: worse && (timing_checked || matches!(before.class, Class::Size)),
            });
        }
    }
    comparison
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::report::{
        Backend, ColdStart, Environment, Input, LoadAverage, Opens, Query, Settings, Size, Stat,
    };

    fn stat(value: f64) -> Stat {
        Stat {
            min: value,
            median: value,
            max: value,
            samples: 1,
        }
    }

    fn report() -> Report {
        let query = Query {
            distinct_queries: 1,
            calls: 1,
            hit_calls: 1,
            first_p50_us: 1.0,
            first_p95_us: 1.0,
            first_p99_us: 1.0,
            p50_us: 10.0,
            p95_us: 20.0,
            p99_us: 30.0,
            max_us: 40.0,
            throughput_per_s: 1.0,
        };
        let backend = Backend {
            cold_start: ColdStart {
                cached: Opens {
                    open_ms: stat(100.0),
                    rss_bytes: stat(50e6),
                    peak_rss_bytes: stat(60e6),
                },
                uncached: None,
            },
            queries: BTreeMap::from([("resolve_type_hit".to_owned(), query)]),
            not_measured: Vec::new(),
            first_queries: BTreeMap::new(),
        };
        let size = Size {
            raw_bytes: 1_000_000,
            gzip_bytes: 100_000,
            parts: BTreeMap::new(),
            ratios: BTreeMap::new(),
        };
        let dataset = Dataset {
            input: Input {
                kind: "generation".to_owned(),
                location: "datasets/zlib".to_owned(),
                sha256: "aa".to_owned(),
                entities: 1,
                function_impls: Some(1),
            },
            disk: BTreeMap::from([("fpk3".to_owned(), size)]),
            backends: BTreeMap::from([("fpk3".to_owned(), backend)]),
            diagnostics: None,
        };
        Report {
            schema: SCHEMA.to_owned(),
            indicative_only: false,
            notes: Vec::new(),
            environment: Environment {
                os: "os".to_owned(),
                arch: "arch".to_owned(),
                cpu: "cpu".to_owned(),
                logical_cpus: 8,
                memory_bytes: 1,
                rustc: "rustc 1".to_owned(),
                git_commit: "c".to_owned(),
                git_dirty: false,
            },
            load_average: LoadAverage {
                at_start: [0.0; 3],
                at_end: [0.0; 3],
            },
            settings: Settings {
                samples: 1,
                query_budget_ms: 1,
                scale_impls: 0,
                scale_seed: 1,
                uncached: false,
            },
            process_peak_rss_bytes: stat(1e6),
            datasets: BTreeMap::from([("zlib".to_owned(), dataset)]),
        }
    }

    fn backend(report: &mut Report) -> &mut Backend {
        report
            .datasets
            .get_mut("zlib")
            .unwrap()
            .backends
            .get_mut("fpk3")
            .unwrap()
    }

    fn size(report: &mut Report) -> &mut Size {
        report
            .datasets
            .get_mut("zlib")
            .unwrap()
            .disk
            .get_mut("fpk3")
            .unwrap()
    }

    fn run(baseline: &Report, current: &Report) -> Comparison {
        compare(baseline, current, &Tolerance::default())
    }

    #[test]
    fn a_report_matches_itself() {
        let comparison = run(&report(), &report());
        assert!(!comparison.failed());
        assert!(comparison.changes.is_empty());
        assert!(comparison.compared >= 6, "{}", comparison.compared);
    }

    #[test]
    fn a_larger_file_fails_even_on_a_loaded_machine() {
        let mut current = report();
        current.indicative_only = true;
        size(&mut current).raw_bytes = 1_100_000;
        let comparison = run(&report(), &current);
        assert!(comparison.failed());
        assert_eq!(comparison.changes[0].metric, "zlib/disk/fpk3/raw_bytes");
        assert!(comparison.changes[0].worse && comparison.changes[0].gating);
    }

    #[test]
    fn a_slower_query_fails_on_the_same_quiet_machine() {
        let mut current = report();
        backend(&mut current)
            .queries
            .get_mut("resolve_type_hit")
            .unwrap()
            .p95_us = 40.0;
        let comparison = run(&report(), &current);
        assert!(comparison.failed());
        assert_eq!(
            comparison.changes[0].metric,
            "zlib/fpk3/resolve_type_hit/p95_us"
        );
    }

    #[test]
    fn a_faster_open_is_shown_and_does_not_fail() {
        let mut current = report();
        backend(&mut current).cold_start.cached.open_ms = stat(10.0);
        let comparison = run(&report(), &current);
        assert!(!comparison.failed());
        assert!(!comparison.changes[0].worse);
    }

    #[test]
    fn times_of_a_loaded_machine_are_indicative_only() {
        let mut current = report();
        current.indicative_only = true;
        backend(&mut current).cold_start.cached.open_ms = stat(900.0);
        let comparison = run(&report(), &current);
        assert!(!comparison.failed());
        assert!(comparison.changes[0].worse && !comparison.changes[0].gating);
        assert!(comparison.notes[0].contains("loaded"));
    }

    #[test]
    fn times_of_another_machine_are_not_checked() {
        let mut current = report();
        current.environment.cpu = "other".to_owned();
        backend(&mut current).cold_start.cached.peak_rss_bytes = stat(600e6);
        let comparison = run(&report(), &current);
        assert!(!comparison.failed());
        assert!(comparison.notes[0].contains("machine"));
    }

    #[test]
    fn a_change_below_the_timer_noise_does_not_fail() {
        let mut baseline = report();
        let mut current = report();
        for (report, p50) in [(&mut baseline, 0.04), (&mut current, 0.09)] {
            backend(report)
                .queries
                .get_mut("resolve_type_hit")
                .unwrap()
                .p50_us = p50;
        }
        assert!(run(&baseline, &current).changes.is_empty());
    }

    #[test]
    fn other_input_data_is_not_comparable() {
        let mut current = report();
        current.datasets.get_mut("zlib").unwrap().input.sha256 = "bb".to_owned();
        let comparison = run(&report(), &current);
        assert!(comparison.failed());
        assert!(
            comparison.problems[0].contains("not comparable"),
            "{:?}",
            comparison.problems
        );
    }

    #[test]
    fn a_metric_or_dataset_that_disappears_fails() {
        let mut current = report();
        backend(&mut current).queries.clear();
        let comparison = run(&report(), &current);
        assert!(comparison.failed());
        assert!(comparison.problems[0].contains("resolve_type_hit"));

        let mut current = report();
        current.datasets.clear();
        assert!(run(&report(), &current).failed());
    }

    #[test]
    fn a_baseline_of_another_schema_fails() {
        let mut baseline = report();
        baseline.schema = "other/1".to_owned();
        assert!(run(&baseline, &report()).failed());
    }

    #[test]
    fn a_report_survives_the_round_trip_through_json() {
        let text = serde_json::to_string(&report()).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&text).unwrap(), report());
    }
}
