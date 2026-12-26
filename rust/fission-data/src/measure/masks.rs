//! The relocation mask distribution of real static libraries.
//!
//! Identifying a function by its bytes costs `1 + M_n` hashes, where `M_n` is
//! the number of distinct non-empty relocation masks among the known functions
//! of size `n` (docs/FPK3_SPEC.md, section 10.2). The committed data covers
//! one library, and synthetic generations copy its masks, so neither shows how
//! `M_n` grows with a corpus of many libraries. This reads archives and
//! reports it directly, for growing subsets of them, and how many hashes a
//! lookup needs when the members carry `normalized_code_sample`.
//!
//! Functions with the same bytes and mask are counted once, because one build
//! of a library often ships in several archives.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;
use sha2::{Digest, Sha256};

use super::objects::{self, members};
use super::random::Random;
use super::{archives_below, read};
use crate::error::{Error, Result};
use crate::functiondb::{normalized_code_sample, relocation_width};
use crate::json;
use crate::value::{Map, Value};

/// Lookups that [`hashes`] averages over, and the seed that chooses them.
const QUERIES: usize = 3000;
const QUERY_SEED: i64 = 1;

/// Ranges of a function that relocations cover, ascending and apart.
pub(super) type Mask = Vec<(u64, u64)>;

/// The members of one size by mask, in the order first seen.
type Groups<'a> = IndexMap<&'a [(u64, u64)], Vec<&'a [u8]>>;
/// The samples of the members of one size and mask.
type Samples<'a> = HashMap<(u64, &'a [(u64, u64)]), HashSet<String>>;

/// What makes two functions one implementation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Masked {
    pub size: u64,
    pub mask: Vec<(u64, u64)>,
    /// SHA-256 of the code with the masked bytes zeroed.
    pub digest: [u8; 32],
}

/// Functions and the code of one copy of each, in the order first seen.
pub type Corpus = IndexMap<Masked, Vec<u8>>;

/// `C_n` and `M_n` as a lookup sees them: weighted by function.
#[derive(Debug, Clone, Default)]
pub struct Distribution {
    pub implementations: u64,
    pub sizes: u64,
    pub candidates_mean: f64,
    pub candidates_max: u64,
    pub masks_mean: f64,
    pub masks_p50: u64,
    pub masks_p90: u64,
    pub masks_p99: u64,
    pub masks_max: u64,
    /// Bytes that the hashes of one lookup read: each covers the whole input.
    pub hashed_bytes_mean: f64,
}

/// Mean hashes to look a function up by its bytes: one of the whole input, and
/// one per non-empty mask, or per non-empty mask with a member that has the
/// same sample.
#[derive(Debug, Clone, PartialEq)]
pub struct Hashes {
    pub without_samples: f64,
    pub with_samples: f64,
}

/// The ranges sorted, with overlapping and touching ones joined.
pub(super) fn merged(mut ranges: Vec<(u64, u64)>) -> Mask {
    ranges.sort_unstable();
    let mut result: Mask = Vec::new();
    for (start, end) in ranges {
        match result.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => result.push((start, end)),
        }
    }
    result
}

/// `code` with the bytes of the mask zeroed.
pub(super) fn zeroed(code: &[u8], mask: &[(u64, u64)]) -> Vec<u8> {
    let mut masked = code.to_vec();
    let at = |offset: u64| usize::try_from(offset).map_or(code.len(), |o| o.min(code.len()));
    for &(start, end) in mask {
        masked[at(start)..at(end.max(start))].fill(0);
    }
    masked
}

/// Every function of an object. Other files have none.
pub fn functions(data: &[u8]) -> Result<Corpus> {
    let mut found = Corpus::new();
    let Some((object, functions)) = objects::functions(data)? else {
        return Ok(found);
    };
    let mut relocations: HashMap<usize, Vec<(u64, u64)>> = object
        .rela_by_section()?
        .into_iter()
        .map(|(section, entries)| {
            let mut found: Vec<(u64, u64)> = Vec::new();
            for entry in entries {
                let Some(width) = relocation_width(entry.kind) else {
                    return Err(Error::value(format!(
                        "unknown relocation type {}",
                        entry.kind
                    )));
                };
                if width > 0 {
                    found.push((entry.offset, width));
                }
            }
            found.sort_unstable();
            Ok((section, found))
        })
        .collect::<Result<HashMap<usize, Vec<(u64, u64)>>>>()?;
    for function in functions {
        let entries = relocations.entry(function.section).or_default();
        let end = function.start.saturating_add(function.size);
        let first = entries.partition_point(|&(at, _)| at < function.start);
        let last = entries.partition_point(|&(at, _)| at < end);
        let mask = merged(
            entries[first..last.max(first)]
                .iter()
                .map(|&(at, width)| {
                    let offset = at - function.start;
                    (offset, offset.saturating_add(width).min(function.size))
                })
                .collect(),
        );
        let digest = Sha256::digest(zeroed(function.code, &mask)).into();
        let key = Masked {
            size: function.size,
            mask,
            digest,
        };
        found.insert(key, function.code.to_vec());
    }
    Ok(found)
}

/// The statistics of a corpus.
pub fn distribution(corpus: &Corpus) -> Distribution {
    let mut candidates: HashMap<u64, u64> = HashMap::new();
    let mut masks: HashMap<u64, HashSet<&[(u64, u64)]>> = HashMap::new();
    for function in corpus.keys() {
        *candidates.entry(function.size).or_default() += 1;
        if !function.mask.is_empty() {
            masks
                .entry(function.size)
                .or_default()
                .insert(&function.mask);
        }
    }
    let count = |size: u64| masks.get(&size).map_or(0, |found| found.len() as u64);
    let mut seen: Vec<u64> = corpus.keys().map(|function| count(function.size)).collect();
    seen.sort_unstable();
    let total = corpus.len().max(1) as f64;
    let hashed: u128 = corpus
        .keys()
        .map(|function| u128::from(1 + count(function.size)) * u128::from(function.size))
        .sum();
    let quantile = |q: f64| match seen.len() {
        0 => 0,
        length => seen[((length - 1) as f64 * q).round_ties_even() as usize],
    };
    Distribution {
        implementations: corpus.len() as u64,
        sizes: candidates.len() as u64,
        candidates_mean: candidates.values().map(|&n| n * n).sum::<u64>() as f64 / total,
        candidates_max: candidates.values().copied().max().unwrap_or(0),
        masks_mean: seen.iter().sum::<u64>() as f64 / total,
        masks_p50: quantile(0.5),
        masks_p90: quantile(0.9),
        masks_p99: quantile(0.99),
        masks_max: quantile(1.0),
        hashed_bytes_mean: hashed as f64 / total,
    }
}

/// The mean of looking up `queries` functions of the corpus.
pub fn hashes(corpus: &Corpus, queries: usize) -> Result<Hashes> {
    let queries = queries.min(corpus.len());
    if queries == 0 {
        return Err(Error::value("no functions to look up"));
    }
    let mut groups: HashMap<u64, Groups> = HashMap::new();
    for (function, code) in corpus {
        if !function.mask.is_empty() {
            let group = groups.entry(function.size).or_default();
            group.entry(&function.mask).or_default().push(code);
        }
    }
    let mut samples = Samples::new();
    let (mut without, mut with) = (queries, queries);
    for index in Random::new(QUERY_SEED).sample(corpus.len(), queries) {
        let Some((function, code)) = corpus.get_index(index) else {
            continue;
        };
        for (&mask, known) in groups.get(&function.size).into_iter().flatten() {
            let known = samples.entry((function.size, mask)).or_insert_with(|| {
                known
                    .iter()
                    .map(|member| normalized_code_sample(member, mask))
                    .collect()
            });
            without += 1;
            with += usize::from(known.contains(&normalized_code_sample(code, mask)));
        }
    }
    Ok(Hashes {
        without_samples: without as f64 / queries as f64,
        with_samples: with as f64 / queries as f64,
    })
}

fn table<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Dict(Map::from_iter(
        entries.map(|(key, value)| (key.to_owned(), value)),
    ))
}

fn row(archives: usize, found: &Distribution, lookups: &Hashes) -> Value {
    let number = |value: u64| Value::Int(value.into());
    table([
        ("archives", number(archives as u64)),
        ("implementations", number(found.implementations)),
        ("sizes", number(found.sizes)),
        ("candidates_mean", Value::Float(found.candidates_mean)),
        ("candidates_max", number(found.candidates_max)),
        ("masks_mean", Value::Float(found.masks_mean)),
        ("masks_p50", number(found.masks_p50)),
        ("masks_p90", number(found.masks_p90)),
        ("masks_p99", number(found.masks_p99)),
        ("masks_max", number(found.masks_max)),
        ("hashed_bytes_mean", Value::Float(found.hashed_bytes_mean)),
        (
            "hashes",
            table([
                ("without_samples", Value::Float(lookups.without_samples)),
                ("with_samples", Value::Float(lookups.with_samples)),
            ]),
        ),
    ])
}

/// The JSON report over the archives below `directory`, added in the order
/// that `seed` gives. A row is made when the corpus first holds each of
/// `steps` implementations, and after the last archive.
pub fn relocation_masks(directory: &Path, seed: i64, steps: &[i64]) -> Result<String> {
    let mut paths = Vec::new();
    archives_below(directory, &mut paths)?;
    paths.retain(|path| path.is_file());
    paths.sort_unstable();
    Random::new(seed).shuffle(&mut paths);
    let mut steps = steps.to_vec();
    steps.sort_unstable_by_key(|&step| std::cmp::Reverse(step));
    let mut corpus = Corpus::new();
    let mut rows = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        for member in members(&read(path)?)? {
            corpus.extend(functions(member)?);
        }
        let reached = |step: &i64| i128::from(*step) <= corpus.len() as i128;
        if index + 1 == paths.len() || steps.last().is_some_and(reached) {
            while steps.last().is_some_and(reached) {
                steps.pop();
            }
            let lookups = hashes(&corpus, QUERIES)?;
            rows.push(row(index + 1, &distribution(&corpus), &lookups));
        }
    }
    json::indented_in_order(&table([
        ("archives", Value::Int(paths.len() as i128)),
        ("corpora", Value::List(rows)),
    ]))
}
