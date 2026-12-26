//! Changes to a committed FKB dataset made by someone who knows the format:
//! the hashes, the JSONL file, the FPK2 table and the manifest digests that
//! cover a change are all computed again, so that only a rule about the change
//! itself can reject it.
//!
//! Each test binary uses its own part of this module.

use fission_data::fpk::sha256_hex as digest;
use fission_data::json::{canonical, parse};
use fission_data::kb::envelope::{compute_claim_sha256, compute_record_sha256};
use fission_data::kb::extractors::extractors_for_kind;
use fission_data::kb::fpk2::pack_fpk2;
use fission_data::kb::registry::{index_row, load_registry, DEFAULT_REGISTRY};
use fission_data::kb::zlib::BLOCK_TARGET;
use fission_data::value::Value;

use super::{repository_root, Repo};

pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.at(key).unwrap().as_str().unwrap()
}

pub fn put(table: &mut Value, key: &str, item: Value) {
    table.as_map_mut().unwrap().insert(key.to_owned(), item);
}

pub fn at_mut<'a>(table: &'a mut Value, key: &str) -> &'a mut Value {
    table
        .as_map_mut()
        .unwrap()
        .get_mut(key)
        .unwrap_or_else(|| panic!("no member {key}"))
}

pub fn list_mut(value: &mut Value) -> &mut Vec<Value> {
    match value {
        Value::List(items) => items,
        other => panic!("not a list: {}", other.repr()),
    }
}

/// The rows of `<dataset>/<name>`.
pub fn rows(repo: &Repo, path: &str) -> Vec<Value> {
    repo.read(path)
        .lines()
        .map(|line| parse(line).unwrap())
        .collect()
}

fn jsonl_of(records: &[Value]) -> String {
    records
        .iter()
        .map(|row| canonical(row).unwrap() + "\n")
        .collect()
}

/// Recomputes `record_sha256`.
pub fn rehash(record: &mut Value) {
    let digest = compute_record_sha256(record).unwrap();
    put(record, "record_sha256", Value::str(digest.as_str()));
}

/// Recomputes `claim_sha256` and `record_sha256`.
pub fn reclaim(record: &mut Value) {
    let digest = compute_claim_sha256(record).unwrap();
    put(record, "claim_sha256", Value::str(digest.as_str()));
    rehash(record);
}

/// Rewrites one table of a dataset (a domain, or `compatibility`) after
/// `edit`, with every digest that covers it.
pub fn reseal(repo: &Repo, dataset: &str, table: &str, edit: impl FnOnce(&mut Vec<Value>)) {
    let manifest_path = format!("{dataset}/dataset.json");
    repo.edit_json(&manifest_path, |manifest| {
        let info = if table == "compatibility" {
            manifest.get_mut(table).unwrap()
        } else {
            at_mut(manifest.get_mut("domains").unwrap(), table)
        };
        let jsonl_path = format!("{dataset}/{}", text(info, "jsonl"));
        let fpk_path = format!("{dataset}/{}", text(info, "fpk"));
        let Value::Int(kind) = *info.at("kind").unwrap() else {
            panic!("kind is not an integer");
        };

        let mut records = rows(repo, &jsonl_path);
        edit(&mut records);
        let jsonl = jsonl_of(&records);

        let registry = load_registry(&repository_root().join(DEFAULT_REGISTRY)).unwrap();
        let kind = u16::try_from(kind).unwrap();
        let extractors = extractors_for_kind(i128::from(kind)).unwrap();
        let packed: Vec<_> = jsonl
            .lines()
            .map(|line| index_row(&extractors, line.to_owned()).unwrap())
            .collect();
        let fpk = pack_fpk2(kind, &packed, &registry[&kind].index_specs(), BLOCK_TARGET).unwrap();

        repo.write(&jsonl_path, &jsonl);
        repo.write(&fpk_path, &fpk);
        put(info, "record_count", Value::Int(records.len() as i128));
        put(
            info,
            "jsonl_sha256",
            Value::str(digest(jsonl.as_bytes()).as_str()),
        );
        put(info, "fpk_sha256", Value::str(digest(&fpk).as_str()));
    });
}

/// Rewrites only the JSONL file of a table, with its digest and record count;
/// the FPK2 table keeps the old rows.
pub fn reseal_jsonl_only(
    repo: &Repo,
    dataset: &str,
    table: &str,
    edit: impl FnOnce(&mut Vec<Value>),
) {
    repo.edit_json(&format!("{dataset}/dataset.json"), |manifest| {
        let info = at_mut(manifest.get_mut("domains").unwrap(), table);
        let path = format!("{dataset}/{}", text(info, "jsonl"));
        let mut records = rows(repo, &path);
        edit(&mut records);
        let jsonl = jsonl_of(&records);
        repo.write(&path, &jsonl);
        put(info, "record_count", Value::Int(records.len() as i128));
        put(
            info,
            "jsonl_sha256",
            Value::str(digest(jsonl.as_bytes()).as_str()),
        );
    });
}

/// Adds a row to the provenance table of a dataset.
pub fn add_provenance(repo: &Repo, dataset: &str, row: Value) {
    reseal(repo, dataset, "provenance", |records| {
        records.push(row);
        records.sort_by(|a, b| text(a, "id").cmp(text(b, "id")));
    });
}
