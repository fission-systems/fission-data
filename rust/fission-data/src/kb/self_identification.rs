//! The self-identification check: the bytes of every function implementation
//! of the slice are looked up in the knowledge base built from the same
//! records, through the reader that consumers use. An implementation passes if
//! its bytes give it, and no lookup gives it, or gives its bytes, another
//! name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::{ConsumerContext, TargetContext};

use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::kb::checks::Check;
use crate::kb::common::{invalid, text_at, to_json};
use crate::kb::generation::build_generation;
use crate::kb::zlib::{self, VARIANTS};
use crate::text::{decode, read_bytes, split_lines};
use crate::value::Value;

/// Where the results are committed.
pub const PATH: &str = "fixtures/phase1/checks/function_self_identification.json";

/// What looking up the bytes of one implementation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub id: String,
    pub name: String,
    /// Each implementation the lookup returned, with its name.
    pub found: Vec<(String, String)>,
}

/// The implementations that no lookup can confuse with another name.
pub fn unconfused(lookups: &[Lookup]) -> BTreeSet<&str> {
    let mut trusted: BTreeSet<&str> = lookups.iter().map(|lookup| lookup.id.as_str()).collect();
    for lookup in lookups {
        let found_itself = lookup.found.iter().any(|(id, _)| *id == lookup.id);
        if !found_itself || lookup.found.iter().any(|(_, name)| *name != lookup.name) {
            // Every candidate is blocked: whichever stayed would give its name
            // to the other one's bytes.
            trusted.remove(lookup.id.as_str());
            for (id, _) in &lookup.found {
                trusted.remove(id.as_str());
            }
        }
    }
    trusted
}

/// The code of the functions of one build, by their v1 function id.
pub type Code = BTreeMap<String, Vec<u8>>;

/// The records of one built table.
fn rows(path: &Path) -> Result<Vec<Value>> {
    let data = read_bytes(path)?;
    split_lines(decode(&data)?)
        .into_iter()
        .filter(|line| !line.is_empty())
        .map(crate::json::parse)
        .collect()
}

fn consumer() -> Result<ConsumerContext> {
    let target = TargetContext::from_value(&to_json(&zlib::target())?).map_err(reader)?;
    Ok(ConsumerContext::new("c", target))
}

fn reader(error: fission_kb::Error) -> Error {
    invalid(error.to_string())
}

/// Runs the check on the code of each variant and returns the results file.
///
/// The lookups run against a generation built from the repository at `root`
/// without any result, so the outcome does not depend on the committed one.
pub fn check(root: &Path, code: &BTreeMap<&str, Code>) -> Result<Value> {
    let out = tempfile::tempdir().map_err(|error| Error::os(&error, Path::new("tempdir")))?;
    for variant in VARIANTS {
        zlib::build_zlib_without_results(root, &out.path().join(variant), variant)?;
    }
    build_generation(root, out.path(), "self-identification")?;
    let resolver = KnowledgeResolver::open(out.path()).map_err(reader)?;
    let context = consumer()?;

    let mut inputs = Vec::new();
    let mut claims = BTreeMap::new();
    let mut lookups = Vec::new();
    for variant in VARIANTS {
        let (_, build) = zlib::pinned_build(root, variant)?;
        let jsonl = text_at(&build, "jsonl")?.to_owned();
        inputs.push(Value::table([
            ("path", Value::str(&jsonl)),
            (
                "sha256",
                Value::Str(sha256_hex(&read_bytes(&root.join(&jsonl))?)),
            ),
        ]));
        let code = code
            .get(variant)
            .ok_or_else(|| invalid(format!("no code of the {variant} build")))?;
        // The record of each v1 function, and the name the reader gives it.
        for record in rows(&out.path().join(variant).join("functions.jsonl"))? {
            if record.at("record_kind")?.as_str()? != "implementation" {
                continue;
            }
            let legacy = record.at("legacy_ids")?.items()?;
            let legacy = legacy
                .first()
                .ok_or_else(|| invalid("implementation without a v1 id"))?
                .as_str()?;
            let id = text_at(&record, "entity_id")?;
            let bytes = code
                .get(legacy)
                .ok_or_else(|| invalid(format!("no code of {legacy}")))?;
            let found: Vec<(String, String)> = resolver
                .identify_function_bytes(bytes, &context)
                .map_err(reader)?
                .into_iter()
                .map(|one| (one.entity_id, one.symbol_name.unwrap_or_default()))
                .collect();
            let name = legacy.rsplit(':').next().unwrap_or(legacy);
            claims.insert(id.to_owned(), text_at(&record, "claim_sha256")?.to_owned());
            lookups.push(Lookup {
                id: id.to_owned(),
                name: name.to_owned(),
                found,
            });
        }
    }

    let trusted = unconfused(&lookups);
    let implementations = lookups
        .iter()
        .map(|lookup| {
            let names: BTreeSet<&str> =
                lookup.found.iter().map(|(_, name)| name.as_str()).collect();
            let result = if trusted.contains(lookup.id.as_str()) {
                "pass"
            } else {
                "fail"
            };
            let entry = Value::table([
                ("claim_sha256", Value::str(&claims[&lookup.id])),
                (
                    "found",
                    Value::List(names.into_iter().map(Value::str).collect()),
                ),
                ("result", Value::str(result)),
            ]);
            (lookup.id.clone(), entry)
        })
        .collect::<BTreeMap<_, _>>();
    Ok(Value::table([
        (
            "check",
            Value::str(Check::FunctionSelfIdentification.name()),
        ),
        (
            "implementations",
            Value::Dict(implementations.into_iter().collect()),
        ),
        ("inputs", Value::List(inputs)),
    ]))
}
