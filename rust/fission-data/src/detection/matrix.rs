//! Every rule against every fixture.
//!
//! A rule must hold for the binaries its compiler or library is in and for no
//! other one. Where detection is known to be wrong, the case list says so,
//! and then exactly that answer is required.

use std::collections::{BTreeMap, BTreeSet};

use fission_kb::detection::{BinaryFormat, RuleMatch, RuleSet, RuleTarget};

use crate::detection::fixtures::Fixture;
use crate::error::{Error, Result};
use crate::kb::common::invalid;

/// The compiler family or library that a rule reports.
#[must_use]
pub fn target_name(target: &RuleTarget) -> &str {
    match target {
        RuleTarget::Compiler(name) | RuleTarget::Library(name) => name,
    }
}

/// What a rule did on all fixtures.
#[derive(Debug)]
pub struct RuleCount {
    pub id: String,
    /// The compiler family or library it reports.
    pub name: String,
    /// Whether it reports a library, not a compiler.
    pub library: bool,
    pub format: BinaryFormat,
    /// The fixtures of its format whose truth it names.
    pub positives: Vec<String>,
    /// The fixtures of its format that it must not hold for.
    pub negatives: Vec<String>,
    /// Fixtures it holds for although it must not, all of them known limits.
    pub false_positives: Vec<String>,
    /// Positives it does not hold for, all of them known limits.
    pub misses: Vec<String>,
}

/// The answer of the rules on one fixture.
#[derive(Debug)]
pub struct Outcome {
    pub fixture: String,
    pub truth: BTreeSet<String>,
    pub matches: Vec<RuleMatch>,
}

impl Outcome {
    #[must_use]
    pub fn reported(&self) -> BTreeSet<String> {
        self.matches
            .iter()
            .map(|matched| target_name(&matched.target).to_owned())
            .collect()
    }
}

#[derive(Debug)]
pub struct Matrix {
    pub rules: Vec<RuleCount>,
    pub outcomes: Vec<Outcome>,
}

/// The names, for a message or a report.
#[must_use]
pub fn listed(names: &BTreeSet<String>) -> String {
    if names.is_empty() {
        "nothing".to_owned()
    } else {
        names.iter().cloned().collect::<Vec<_>>().join(", ")
    }
}

/// The version a true answer has to state.
fn expected_version(fixture: &Fixture<'_>, target: &RuleTarget) -> Option<Result<String>> {
    match target {
        RuleTarget::Library(name) => fixture
            .case
            .libraries
            .get(name)
            .filter(|version| !version.is_empty())
            .cloned()
            .map(Ok),
        _ if !fixture.case.versions => None,
        _ => {
            let family = target_name(target);
            Some(
                fixture
                    .toolchains
                    .iter()
                    .find(|toolchain| toolchain.family == family)
                    .map(|toolchain| toolchain.version.clone())
                    .ok_or_else(|| {
                        invalid(format!(
                            "{}: no toolchain of the case is {family}, so its version is \
                             unknown",
                            fixture.name
                        ))
                    }),
            )
        }
    }
}

fn check(fixture: &Fixture<'_>, outcome: &Outcome, problems: &mut Vec<String>) {
    let name = &fixture.name;
    let reported = outcome.reported();
    if reported.len() != outcome.matches.len() {
        problems.push(format!("{name}: two rules report the same"));
    }
    match &fixture.case.limit {
        Some(limit) => {
            if limit.reports == outcome.truth {
                problems.push(format!(
                    "{name}: the limit of {} is the truth, so it is no limit",
                    fixture.case.name
                ));
            } else if reported != limit.reports {
                problems.push(format!(
                    "{name}: the limit of {} says it reports {}, but it reports {}",
                    fixture.case.name,
                    listed(&limit.reports),
                    listed(&reported)
                ));
            }
        }
        None => {
            for missed in outcome.truth.difference(&reported) {
                problems.push(format!("{name}: does not report {missed}"));
            }
            for wrong in reported.difference(&outcome.truth) {
                problems.push(format!("{name}: reports {wrong}, which did not build it"));
            }
        }
    }
    for matched in &outcome.matches {
        if !outcome.truth.contains(target_name(&matched.target)) {
            continue;
        }
        let expected = match expected_version(fixture, &matched.target) {
            Some(Ok(version)) => Some(version),
            Some(Err(error)) => {
                problems.push(error.message);
                continue;
            }
            None => None,
        };
        if matched.version != expected {
            problems.push(format!(
                "{name}: {} reads version {}, not {}",
                matched.rule_id,
                matched.version.as_deref().unwrap_or("none"),
                expected.as_deref().unwrap_or("none")
            ));
        }
    }
}

/// Runs the rules on the fixtures; fails on any answer that is neither the
/// truth nor a listed limit.
pub fn run(rules: &RuleSet, fixtures: &[Fixture<'_>]) -> Result<Matrix> {
    let mut problems = Vec::new();
    let mut outcomes = Vec::new();
    for fixture in fixtures {
        let case = fixture.case;
        let truth = case
            .compilers
            .iter()
            .chain(case.libraries.keys())
            .cloned()
            .collect();
        let matches = rules
            .matches(&fixture.facts.facts())
            .map_err(|error| Error::value(format!("{}: {error}", fixture.name)))?;
        let outcome = Outcome {
            fixture: fixture.name.clone(),
            truth,
            matches,
        };
        check(fixture, &outcome, &mut problems);
        outcomes.push(outcome);
    }

    let formats: BTreeMap<&str, _> = fixtures
        .iter()
        .map(|fixture| (fixture.name.as_str(), fixture.facts.format))
        .collect();
    let counts = rules
        .rules()
        .iter()
        .map(|rule| {
            let name = target_name(rule.target()).to_owned();
            let mut count = RuleCount {
                id: rule.id().to_owned(),
                library: matches!(rule.target(), RuleTarget::Library(_)),
                format: rule.binary_format(),
                positives: Vec::new(),
                negatives: Vec::new(),
                false_positives: Vec::new(),
                misses: Vec::new(),
                name,
            };
            // A rule never holds for a binary of another format, so only
            // those of its own say something about it.
            for outcome in outcomes.iter().filter(|outcome| {
                formats.get(outcome.fixture.as_str()) == Some(&rule.binary_format())
            }) {
                let held = outcome
                    .matches
                    .iter()
                    .any(|matched| matched.rule_id == count.id);
                if outcome.truth.contains(&count.name) {
                    count.positives.push(outcome.fixture.clone());
                    if !held {
                        count.misses.push(outcome.fixture.clone());
                    }
                } else {
                    count.negatives.push(outcome.fixture.clone());
                    if held {
                        count.false_positives.push(outcome.fixture.clone());
                    }
                }
            }
            count
        })
        .collect::<Vec<_>>();
    for count in &counts {
        if count.positives.is_empty() {
            problems.push(format!("rule {}: no fixture is a positive", count.id));
        }
    }

    if problems.is_empty() {
        Ok(Matrix {
            rules: counts,
            outcomes,
        })
    } else {
        problems.sort();
        Err(invalid(problems.join("\n")))
    }
}
