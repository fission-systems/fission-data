//! The commands of `cargo xtask semantics`, a port of the command line of
//! `tools/build_semanticdb.py`: `build` writes the datasets, `cite` prints an
//! evidence entry for a line range of a pinned source and `review-request`
//! writes what a human reviewer is asked to check. None of them writes a
//! review record.
//!
//! What a command was asked to do and could not is either returned as an error
//! or, where it can go on, printed as an `error:` line with `false` returned.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::semantic::line_range_sha256;
use crate::semantic_build::{
    build_dataset, load_pinned_sources, render_outputs, render_review_request, Dataset,
};
use crate::text::{join, load_toml};
use crate::value::{Key, Value};

/// A line a command prints.
pub enum Line {
    /// Standard output: the result of the command.
    Out(String),
    /// Standard error.
    Err(String),
}

/// The line range of a pinned source to cite.
pub struct Citation<'a> {
    /// Directory of the pinned source archives.
    pub inputs: &'a Path,
    /// Id of the source in `catalog/sources.toml`.
    pub source: &'a str,
    /// File in the archive, relative to its root directory.
    pub file: &'a str,
    /// First line, counted from 1.
    pub start: i128,
    /// Last line.
    pub end: i128,
    /// Whether the lines are documentation rather than source code.
    pub documentation: bool,
}

/// What a reviewer is asked to check.
pub struct ReviewRequest<'a> {
    /// The functions, separated by commas.
    pub functions: &'a str,
    /// Name of the review round, part of the file name.
    pub round: &'a str,
    /// Directory of the pinned source archives, to print the cited lines too.
    pub inputs: Option<&'a Path>,
}

fn sources(root: &Path) -> Result<Value> {
    load_toml(&root.join("catalog/sources.toml"))
}

/// The `[[source]]` with the id `id`.
fn source(sources: &Value, id: &Value) -> Result<Value> {
    for source in sources.items_of("source")? {
        if source.at("id")? == id {
            return Ok(source);
        }
    }
    Err(Error::value(format!("unknown source {}", id.repr())))
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    fs::write(path, data).map_err(|error| Error::os(&error, path))
}

/// Line `number` of a source file as it is quoted.
fn quoted(lines: &[&[u8]], number: i128) -> String {
    let line = usize::try_from(number - 1)
        .ok()
        .and_then(|index| lines.get(index))
        .copied()
        .unwrap_or_default();
    format!("{number:6}  {}", String::from_utf8_lossy(line))
}

/// Prints why `dataset` cannot be used; `false` if it cannot.
fn usable(spec: &Value, dataset: &Dataset, report: &mut dyn FnMut(Line)) -> Result<bool> {
    let id = spec.at("id")?;
    for error in &dataset.errors {
        report(Line::Err(format!("error: {id}: {error}")));
    }
    Ok(dataset.errors.is_empty())
}

/// Writes the files of every `[[semantic_build]]` dataset. A dataset with
/// errors is not written; the others are.
pub fn build(root: &Path, report: &mut dyn FnMut(Line)) -> Result<bool> {
    let mut built = true;
    for spec in sources(root)?.items_of("semantic_build")? {
        let dataset = build_dataset(root, &spec)?;
        if !usable(&spec, &dataset, report)? {
            built = false;
            continue;
        }
        let out_dir = spec.at("out_dir")?.as_str()?;
        let directory = join(root, out_dir);
        for (name, data) in render_outputs(&dataset.records, &dataset.stats)? {
            write(&directory.join(name), &data)?;
        }
        report(Line::Out(format!(
            "wrote {out_dir}: {} records, {} facts",
            dataset.stats.at("api_entries")?,
            dataset.stats.at("facts_total")?
        )));
    }
    Ok(built)
}

/// Prints the evidence entry of a line range, and the lines on standard error.
pub fn cite(root: &Path, citation: &Citation, report: &mut dyn FnMut(Line)) -> Result<()> {
    let Citation {
        inputs,
        source: id,
        file,
        start,
        end,
        documentation,
    } = *citation;
    let source = source(&sources(root)?, &Value::str(id))?;
    let files = load_pinned_sources(inputs, &source)?;
    let data = files
        .get(file)
        .ok_or_else(|| Error::value(format!("{file} is not in the {id} archive")))?;
    let digest = line_range_sha256(data, start, end)?;
    let lines: Vec<&[u8]> = data.split(|&byte| byte == b'\n').collect();
    for number in start..=end {
        report(Line::Err(quoted(&lines, number)));
    }
    let kind = if documentation {
        "documentation"
    } else {
        "source"
    };
    report(Line::Out(format!(
        "{{ kind = \"{kind}\", source = \"{id}\", file = \"{file}\", line_start = {start}, \
         line_end = {end}, sha256 = \"{digest}\" }}"
    )));
    Ok(())
}

/// Prints the cited lines of every fact of `functions`; `false` if evidence
/// points outside its file.
fn print_evidence(
    records: &[Value],
    functions: &[String],
    files: &BTreeMap<String, Vec<u8>>,
    report: &mut dyn FnMut(Line),
) -> Result<bool> {
    let mut by_symbol = BTreeMap::new();
    for record in records {
        by_symbol.insert(record.at("symbol")?.key()?, record);
    }
    let mut complete = true;
    for name in functions {
        let Some(record) = by_symbol.get(&Key::Str(name.clone())) else {
            continue;
        };
        for fact in record.at("facts")?.items()? {
            let id = fact.at("fact_id")?;
            report(Line::Out(format!("\n== {id}")));
            for item in fact.at("evidence")?.items()? {
                let file = item.at("file")?.as_str()?;
                let (start, end) = (item.at("line_start")?, item.at("line_end")?);
                let location = format!("{file}:{start}-{end}");
                // The text after the last newline counts as a line here.
                let lines: Vec<&[u8]> = files
                    .get(file)
                    .map(|data| data.split(|&byte| byte == b'\n').collect())
                    .unwrap_or_default();
                let range = match (start, end) {
                    (&Value::Int(start), &Value::Int(end)) => Some((start, end)),
                    _ => None,
                };
                let Some((start, end)) = range.filter(|&(start, end)| {
                    1 <= start && start <= end && end <= lines.len() as i128
                }) else {
                    report(Line::Err(format!(
                        "error: {id}: evidence {location} is outside the pinned source"
                    )));
                    complete = false;
                    continue;
                };
                report(Line::Out(format!("-- {} {location}", item.at("kind")?)));
                for number in start..=end {
                    report(Line::Out(quoted(&lines, number)));
                }
            }
        }
    }
    Ok(complete)
}

/// Writes `docs/reviews/semanticdb-<library>-<version>-<round>.md` for every
/// `[[semantic_build]]` dataset and, with `inputs`, prints the cited lines.
pub fn review_request(
    root: &Path,
    request: &ReviewRequest,
    report: &mut dyn FnMut(Line),
) -> Result<bool> {
    let functions: Vec<String> = request
        .functions
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    let sources = sources(root)?;
    let mut complete = true;
    for spec in sources.items_of("semantic_build")? {
        let dataset = build_dataset(root, &spec)?;
        if !usable(&spec, &dataset, report)? {
            return Ok(false);
        }
        let mut symbols = BTreeSet::new();
        for record in &dataset.records {
            symbols.insert(record.at("symbol")?.key()?);
        }
        let missing: Vec<Value> = functions
            .iter()
            .filter(|name| !symbols.contains(&Key::Str((*name).clone())))
            .map(Value::str)
            .collect();
        if !missing.is_empty() {
            report(Line::Err(format!(
                "error: {}: unknown functions {}",
                spec.at("id")?,
                Value::List(missing).repr()
            )));
            complete = false;
            continue;
        }
        // Every name has a record here: there is no text only when none is named.
        let text = render_review_request(&dataset.records, &functions, request.round)?
            .ok_or_else(|| Error::value("--functions names no function"))?;
        let relative = format!(
            "docs/reviews/semanticdb-{}-{}-{}.md",
            spec.at("library")?,
            spec.at("library_version")?,
            request.round
        );
        write(&join(root, &relative), text.as_bytes())?;
        report(Line::Out(format!("wrote {relative}")));
        if let Some(inputs) = request.inputs {
            let source = source(&sources, spec.at("source")?)?;
            let files = load_pinned_sources(inputs, &source)?;
            complete &= print_evidence(&dataset.records, &functions, &files, report)?;
        }
    }
    Ok(complete)
}
