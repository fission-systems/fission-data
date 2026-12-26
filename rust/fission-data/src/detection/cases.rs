//! The binaries that fixtures are captured from, and what detection has to
//! say about each.
//!
//! What is true of a binary is written here by hand, from how it was built.
//! The facts of the binary are never written by hand: `cargo xtask
//! capture-detection` reads them from the file the build gives.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::detection::{CASES, CASES_SCHEMA, SOURCES};
use crate::error::Result;
use crate::kb::common::{invalid, text_at};
use crate::text::load_toml;
use crate::value::Value;

/// The keys of a case.
const KEYS: [&str; 10] = [
    "name",
    "toolchain",
    "with",
    "sources",
    "build",
    "binaries",
    "compilers",
    "libraries",
    "versions",
    "limit",
];

/// A configuration in which detection is known to be wrong: it reports these
/// compilers and libraries instead of the true ones.
#[derive(Debug, Clone)]
pub struct Limit {
    pub reports: BTreeSet<String>,
    pub reason: String,
}

/// Something detection does that no fixture measures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotCovered {
    pub what: String,
    pub why: String,
}

/// One build and what is true of the binaries it gives.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: String,
    /// The pinned toolchain whose image and programs build it.
    pub toolchain: String,
    /// Further pinned toolchains installed into the same container.
    pub with: Vec<String>,
    /// Files of `fixtures/detection/sources`.
    pub sources: Vec<String>,
    /// The commands, run in order where the sources are.
    pub build: Vec<Vec<String>>,
    /// The files of the build that facts are read from.
    pub binaries: Vec<String>,
    /// The families of the compilers that built the code.
    pub compilers: BTreeSet<String>,
    /// The libraries detection has to report, with the version the binary
    /// states, or an empty text if it states none.
    pub libraries: BTreeMap<String, String>,
    /// Whether the binaries state the version of their compiler.
    pub versions: bool,
    pub limit: Option<Limit>,
}

/// A name that is safe as a part of a file name.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
}

fn texts(value: &Value) -> Result<Vec<String>> {
    value
        .items()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn optional_texts(entry: &Value, key: &str) -> Result<Vec<String>> {
    entry
        .entry(key)?
        .map(texts)
        .transpose()
        .map(Option::unwrap_or_default)
}

fn required_texts(entry: &Value, case: &str, key: &str) -> Result<Vec<String>> {
    let texts = optional_texts(entry, key)?;
    if texts.is_empty() {
        return Err(invalid(format!("case {case}: {key} is empty")));
    }
    Ok(texts)
}

fn case(root: &Path, entry: &Value) -> Result<Case> {
    let name = text_at(entry, "name")?.to_owned();
    let refuse = |reason: String| invalid(format!("case {name}: {reason}"));
    if !is_name(&name) {
        return Err(refuse("the name is not safe in a file name".to_owned()));
    }
    for (key, _) in entry.as_map()?.iter() {
        if !KEYS.contains(&key.as_str()) {
            return Err(refuse(format!("unknown key {key}")));
        }
    }
    let sources = required_texts(entry, &name, "sources")?;
    for source in &sources {
        if !is_name(source) || !root.join(SOURCES).join(source).is_file() {
            return Err(refuse(format!("{SOURCES}/{source} is not a source file")));
        }
    }
    let binaries = required_texts(entry, &name, "binaries")?;
    for binary in &binaries {
        if !is_name(binary) {
            return Err(refuse(format!("{binary:?} is not a name of a file")));
        }
    }
    if binaries.iter().collect::<BTreeSet<_>>().len() != binaries.len() {
        return Err(refuse("a binary is listed twice".to_owned()));
    }
    let build = entry
        .at("build")?
        .items()?
        .iter()
        .map(texts)
        .collect::<Result<Vec<_>>>()?;
    if build.is_empty() || build.iter().any(Vec::is_empty) {
        return Err(refuse("build is empty".to_owned()));
    }
    let libraries = match entry.entry("libraries")? {
        Some(libraries) => libraries
            .as_map()?
            .iter()
            .map(|(library, version)| Ok((library.clone(), version.as_str()?.to_owned())))
            .collect::<Result<_>>()?,
        None => BTreeMap::new(),
    };
    let versions = match entry.entry("versions")? {
        Some(Value::Bool(versions)) => *versions,
        Some(_) => return Err(refuse("versions is not a boolean".to_owned())),
        None => true,
    };
    let limit = match entry.entry("limit")? {
        Some(limit) => {
            let reason = text_at(limit, "reason")?.to_owned();
            if reason.trim().is_empty() {
                return Err(refuse("a limit needs a reason".to_owned()));
            }
            Some(Limit {
                reports: texts(limit.at("reports")?)?.into_iter().collect(),
                reason,
            })
        }
        None => None,
    };
    Ok(Case {
        toolchain: text_at(entry, "toolchain")?.to_owned(),
        with: optional_texts(entry, "with")?,
        compilers: required_texts(entry, &name, "compilers")?
            .into_iter()
            .collect(),
        name,
        sources,
        build,
        binaries,
        libraries,
        versions,
        limit,
    })
}

/// The cases of the repository at `root`, in the order of the file.
pub fn load(root: &Path) -> Result<Vec<Case>> {
    let document = load_toml(&root.join(CASES))?;
    if text_at(&document, "schema")? != CASES_SCHEMA {
        return Err(invalid(format!("{CASES}: unknown schema")));
    }
    let cases = document
        .entry("case")?
        .map(Value::items)
        .transpose()?
        .unwrap_or_default()
        .iter()
        .map(|entry| case(root, entry))
        .collect::<Result<Vec<_>>>()?;
    if cases.is_empty() {
        return Err(invalid(format!("{CASES}: no case")));
    }
    let mut names = BTreeSet::new();
    for case in &cases {
        if !names.insert(&case.name) {
            return Err(invalid(format!("case {} is listed twice", case.name)));
        }
    }
    Ok(cases)
}

/// What the case list says no fixture measures.
pub fn not_covered(root: &Path) -> Result<Vec<NotCovered>> {
    load_toml(&root.join(CASES))?
        .entry("not_covered")?
        .map(Value::items)
        .transpose()?
        .unwrap_or_default()
        .iter()
        .map(|entry| {
            let refuse = |reason: String| invalid(format!("{CASES}: not_covered: {reason}"));
            for (key, _) in entry.as_map()?.iter() {
                if key != "what" && key != "why" {
                    return Err(refuse(format!("unknown key {key}")));
                }
            }
            let text = |key: &str| -> Result<String> {
                let text = text_at(entry, key)?;
                if text.trim().is_empty() {
                    return Err(refuse(format!("{key} is empty")));
                }
                Ok(text.to_owned())
            };
            Ok(NotCovered {
                what: text("what")?,
                why: text("why")?,
            })
        })
        .collect()
}
