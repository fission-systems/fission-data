//! Toolchain detection knowledge: a hand-written rule file, the facts read
//! from binaries that the pinned toolchains built, and the records and image
//! that are built from both.

use std::path::Path;

use fission_kb::detection::RuleSet;

use crate::error::Result;
use crate::kb::common::invalid;
use crate::text::read_bytes;

pub mod capture;
pub mod cases;
pub mod dataset;
pub mod facts;
pub mod fixtures;
pub mod matrix;
pub mod report;

/// The hand-written rules.
pub const RULES: &str = "catalog/detection-rules.json";
/// The list of the binaries that fixtures are captured from.
pub const CASES: &str = "fixtures/detection/cases.toml";
pub const CASES_SCHEMA: &str = "fission-data/detection-cases/1";
/// The sources of those binaries.
pub const SOURCES: &str = "fixtures/detection/sources";
/// The captured facts.
pub const FIXTURES: &str = "fixtures/detection/facts";
pub const FIXTURE_SCHEMA: &str = "fission-data/detection-fixture/1";

/// The rules of the repository at `root`.
pub fn rules(root: &Path) -> Result<RuleSet> {
    RuleSet::from_json(&read_bytes(&root.join(RULES))?)
        .map_err(|error| invalid(format!("{RULES}: {error}")))
}

/// The file name of the fixture of one binary of a case.
#[must_use]
pub fn fixture_name(case: &str, binary: &str) -> String {
    format!("{case}.{binary}.json")
}
