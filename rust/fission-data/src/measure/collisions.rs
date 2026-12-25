//! Functions of unrelated code that the implementations of a knowledge base
//! match by bytes, under different limits on how little code may identify a
//! function (docs/FPK3_SPEC.md, section 10.2).
//!
//! The archives must hold none of the knowledge base's own libraries: a match
//! with another symbol name counts as false. The matching rules of section
//! 10.2 are applied here, so that limits the resolver does not have can be
//! tried.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::masks::{merged, zeroed, Mask};
use super::objects::{self, members};
use super::{archives_below, read};
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;

/// (bytes without relocations, bytes outside them), 0 for no limit.
const LIMITS: [(u64, u64); 5] = [(0, 0), (8, 8), (8, 24), (8, 32), (32, 32)];
const ENTITIES: &str = "generation-entities.jsonl";

struct Implementation {
    name: String,
    size: u64,
    mask: Mask,
    /// Bytes outside the mask.
    fixed: u64,
    raw: String,
    normalized: String,
    /// The optimization levels of the datasets that hold it.
    levels: BTreeSet<String>,
}

impl Implementation {
    fn allowed(&self, (unmasked, fixed): (u64, u64)) -> bool {
        self.fixed
            >= if self.mask.is_empty() {
                unmasked
            } else {
                fixed
            }
    }

    fn matches(&self, code: &[u8], raw: &str) -> bool {
        raw == self.raw || sha256_hex(&zeroed(code, &self.mask)) == self.normalized
    }
}

/// The implementations of the generation in `directory`.
fn implementations(directory: &Path) -> Result<Vec<Implementation>> {
    let path = directory.join(ENTITIES);
    let data = read(&path)?;
    let invalid =
        |line: usize, problem: &str| Error::value(format!("{}:{line}: {problem}", path.display()));
    let mut symbols = HashMap::new();
    let mut found = Vec::new();
    for (number, line) in crate::text::decode(&data)?.lines().enumerate() {
        let number = number + 1;
        let mut entity: Value =
            serde_json::from_str(line).map_err(|error| invalid(number, &error.to_string()))?;
        let id = entity["entity_id"].as_str().unwrap_or_default().to_owned();
        if entity["domain"] == "symbol" {
            symbols.insert(id, entity["payload"].take());
        } else if id.starts_with("fnimpl:") {
            found.push((number, entity));
        }
    }
    found
        .into_iter()
        .map(|(number, entity)| {
            let missing = |field: &str| invalid(number, &format!("missing {field}"));
            let payload = &entity["payload"];
            let text = |field: &str| {
                let value = payload[field].as_str().ok_or_else(|| missing(field));
                value.map(str::to_owned)
            };
            let symbol = symbols
                .get(&text("symbol_ref")?)
                .ok_or_else(|| missing("symbol"))?;
            let name = ["canonical_name", "mangled"]
                .iter()
                .find_map(|key| symbol[*key].as_str().filter(|name| !name.is_empty()))
                .ok_or_else(|| missing("symbol name"))?
                .to_owned();
            let size = payload["size"].as_u64().ok_or_else(|| missing("size"))?;
            let ranges = payload["relocations"]
                .as_array()
                .ok_or_else(|| missing("relocations"))?
                .iter()
                .map(|relocation| {
                    let offset = relocation["offset"].as_u64()?;
                    Some((offset, offset.checked_add(relocation["width"].as_u64()?)?))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| missing("relocation offset or width"))?;
            let mask = merged(ranges);
            let masked: u64 = mask.iter().map(|(start, end)| end - start).sum();
            let levels = entity["dataset_ids"]
                .as_array()
                .ok_or_else(|| missing("dataset_ids"))?
                .iter()
                .map(|id| Some(id.as_str()?.rsplit_once('/')?.1.to_owned()))
                .collect::<Option<BTreeSet<_>>>()
                .ok_or_else(|| missing("level in dataset_ids"))?;
            Ok(Implementation {
                name,
                size,
                fixed: size.saturating_sub(masked),
                mask,
                raw: text("code_sha256")?,
                normalized: text("normalized_code_sha256")?,
                levels,
            })
        })
        .collect()
}

/// The table of false matches over the archives below the directories, without
/// those named in `exclude`, for the generation in `generation`.
pub fn collisions(
    generation: &Path,
    archives: &[PathBuf],
    exclude: &[String],
) -> Result<Vec<String>> {
    let known = implementations(generation)?;
    let mut by_size: HashMap<u64, Vec<&Implementation>> = HashMap::new();
    for implementation in &known {
        by_size
            .entry(implementation.size)
            .or_default()
            .push(implementation);
    }
    let mut paths = Vec::new();
    for directory in archives {
        archives_below(directory, &mut paths)?;
    }
    paths.retain(|path| {
        let name = path.file_name().and_then(|name| name.to_str());
        !exclude
            .iter()
            .any(|excluded| Some(excluded.as_str()) == name)
    });
    if paths.is_empty() {
        return Err(Error::value("no *.a files"));
    }
    // Equal code under one name counts once.
    let mut corpus = BTreeSet::new();
    for path in &paths {
        for member in members(&read(path)?)? {
            if let Some((_, functions)) = objects::functions(member)? {
                corpus.extend(
                    functions
                        .into_iter()
                        .map(|function| (function.name, function.code.to_vec())),
                );
            }
        }
    }
    let mut hits = Vec::new();
    for (name, code) in &corpus {
        let Some(candidates) = by_size.get(&(code.len() as u64)) else {
            continue;
        };
        let raw = sha256_hex(code);
        let found: Vec<&Implementation> = candidates
            .iter()
            .filter(|candidate| candidate.matches(code, &raw))
            .copied()
            .collect();
        if !found.is_empty() {
            hits.push((name.as_str(), found));
        }
    }

    let mut lines = vec![
        format!(
            "{} archives, {} functions, {} implementations",
            paths.len(),
            corpus.len(),
            known.len()
        ),
        "limits | false matches | one wrong name | names lost | implementations dropped".to_owned(),
    ];
    let levels: BTreeSet<&str> = known
        .iter()
        .flat_map(|implementation| implementation.levels.iter().map(String::as_str))
        .collect();
    let every_name: BTreeSet<&str> = known.iter().map(|i| i.name.as_str()).collect();
    for limit in LIMITS {
        let kept: BTreeSet<&str> = known
            .iter()
            .filter(|i| i.allowed(limit))
            .map(|i| i.name.as_str())
            .collect();
        let (mut false_matches, mut wrong) = (0, 0);
        for (name, found) in &hits {
            let names: BTreeSet<&str> = found
                .iter()
                .filter(|i| i.allowed(limit))
                .map(|i| i.name.as_str())
                .collect();
            false_matches += usize::from(names.iter().any(|other| other != name));
            wrong += usize::from(names.len() == 1 && !names.contains(name));
        }
        let dropped: Vec<String> = levels
            .iter()
            .map(|&level| {
                let count = known
                    .iter()
                    .filter(|i| i.levels.contains(level) && !i.allowed(limit))
                    .count();
                format!("{level} {count}")
            })
            .collect();
        lines.push(format!(
            "({}, {}) | {false_matches} | {wrong} | {} | {}",
            limit.0,
            limit.1,
            every_name.difference(&kept).count(),
            dropped.join(", ")
        ));
    }
    Ok(lines)
}
