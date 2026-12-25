//! The committed fixtures, each checked against the case list, the pins, the
//! sources and the rules it was captured for.

use std::collections::BTreeSet;
use std::path::Path;

use crate::compilerdb::image_reference;
use crate::detection::cases::Case;
use crate::detection::facts::{Binary, Needles};
use crate::detection::{fixture_name, FIXTURES, FIXTURE_SCHEMA, SOURCES};
use crate::error::{Error, Result};
use crate::kb::common::{invalid, sha256_hex, strings, text_at};
use crate::text::{load_json, read_bytes};
use crate::toolchains::Pins;
use crate::value::Value;

/// A toolchain that built a fixture.
#[derive(Debug, Clone)]
pub struct Built {
    pub id: String,
    pub family: String,
    pub version: String,
}

/// The facts of one binary of a case.
#[derive(Debug)]
pub struct Fixture<'a> {
    /// The file name without its extension.
    pub name: String,
    pub file_sha256: String,
    pub case: &'a Case,
    pub platform: String,
    pub toolchains: Vec<Built>,
    pub facts: Binary,
}

/// What differs between a fixture and what the case and the pins say, if
/// anything.
fn read<'a>(
    root: &Path,
    pins: &Pins,
    needles: &Needles,
    case: &'a Case,
    binary: &str,
) -> Result<Fixture<'a>> {
    let file = fixture_name(&case.name, binary);
    let name = file.trim_end_matches(".json").to_owned();
    let path = root.join(FIXTURES).join(&file);
    let refuse = |reason: String| invalid(format!("{name}: {reason}"));
    if !path.is_file() {
        return Err(refuse(
            "the fixture is missing; capture the case".to_owned(),
        ));
    }
    let value = load_json(&path)?;
    if text_at(&value, "schema")? != FIXTURE_SCHEMA {
        return Err(refuse("unknown fixture schema".to_owned()));
    }
    if text_at(&value, "case")? != case.name || text_at(&value, "binary")? != binary {
        return Err(refuse(
            "the file name is not that of its content".to_owned(),
        ));
    }
    let platform = text_at(&value, "platform")?.to_owned();

    let mut toolchains = Vec::new();
    let wanted: Vec<&String> = std::iter::once(&case.toolchain).chain(&case.with).collect();
    let recorded = value.at("toolchains")?.items()?;
    if recorded.len() != wanted.len() {
        return Err(refuse("captured with other toolchains".to_owned()));
    }
    for (entry, id) in recorded.iter().zip(wanted) {
        if text_at(entry, "id")? != id {
            return Err(refuse("captured with other toolchains".to_owned()));
        }
        let toolchain = pins.toolchain(id).map_err(|error| refuse(error.message))?;
        let (family, version) = (text_at(entry, "family")?, text_at(entry, "version")?);
        if family != toolchain.family || version != toolchain.version {
            return Err(refuse(format!(
                "the toolchain {id} is {} {}, not {family} {version}",
                toolchain.family, toolchain.version
            )));
        }
        for (family, version) in toolchain.compilers() {
            if let Some(held) = pins.held_out_line(family, version) {
                return Err(refuse(format!(
                    "built with {family} {version}, which is held out ({family} {})",
                    held.version
                )));
            }
        }
        let pinned = toolchain
            .platform(&platform)
            .ok_or_else(|| refuse(format!("{id} is not pinned for {platform}")))?;
        let archives: Vec<&str> = pinned
            .archives
            .iter()
            .map(|archive| archive.sha256.as_str())
            .collect();
        if *entry.at("archives")? != strings(&archives) {
            return Err(refuse(format!("captured from other archives than {id}")));
        }
        if text_at(&value, "image")? != image_reference(pins, toolchain, &platform)? {
            return Err(refuse(format!(
                "captured in another image than that of {id}, not the pinned image"
            )));
        }
        toolchains.push(Built {
            id: toolchain.id.clone(),
            family: toolchain.family.clone(),
            version: toolchain.version.clone(),
        });
    }

    let sources = value.at("sources")?.as_map()?;
    let same_sources = sources.iter().count() == case.sources.len()
        && case.sources.iter().all(|source| {
            read_bytes(&root.join(SOURCES).join(source))
                .is_ok_and(|bytes| sources.get(source) == Some(&Value::Str(sha256_hex(&bytes))))
        });
    if !same_sources {
        return Err(refuse(
            "captured from other sources; capture the case again".to_owned(),
        ));
    }
    let commands = Value::List(case.build.iter().map(strings).collect());
    if *value.at("commands")? != commands {
        return Err(refuse(
            "captured with other commands; capture the case again".to_owned(),
        ));
    }
    let facts = Binary::from_value(value.at("facts")?).map_err(|error| refuse(error.message))?;
    if text_at(&value, "needles_sha256")? != needles.sha256(facts.format) {
        return Err(refuse(
            "captured for other rules; capture the case again".to_owned(),
        ));
    }
    Ok(Fixture {
        file_sha256: sha256_hex(&read_bytes(&path)?),
        name,
        case,
        platform,
        toolchains,
        facts,
    })
}

/// The fixtures of every binary of every case, in the order of the cases.
pub fn load<'a>(
    root: &Path,
    pins: &Pins,
    needles: &Needles,
    cases: &'a [Case],
) -> Result<Vec<Fixture<'a>>> {
    let mut problems = Vec::new();
    let mut fixtures = Vec::new();
    for case in cases {
        for binary in &case.binaries {
            match read(root, pins, needles, case, binary) {
                Ok(fixture) => fixtures.push(fixture),
                Err(error) => problems.push(error.message),
            }
        }
    }
    let described: BTreeSet<String> = cases
        .iter()
        .flat_map(|case| {
            case.binaries
                .iter()
                .map(|binary| fixture_name(&case.name, binary))
        })
        .collect();
    let directory = root.join(FIXTURES);
    let entries = std::fs::read_dir(&directory).map_err(|error| Error::os(&error, &directory))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::os(&error, &directory))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        if !described.contains(&file) {
            problems.push(format!("{FIXTURES}/{file}: no case describes it"));
        }
    }
    if problems.is_empty() {
        Ok(fixtures)
    } else {
        problems.sort();
        Err(invalid(problems.join("\n")))
    }
}
