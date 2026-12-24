//! Values the cases are written in.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use fission_data::error::{Error, Result};
use fission_data::json::parse;
use fission_data::kb::generation::{Generation, ValidatedShard, Validators};
use fission_data::kb::zlib::{VARIANTS, VERSION_ROOT};
use fission_data::value::Value;

pub use super::common::repository_root;

/// The value of a JSON literal.
#[track_caller]
pub fn value(text: &str) -> Value {
    parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// Sets `key` of a table.
#[track_caller]
pub fn set(table: &mut Value, key: &str, item: Value) {
    table.as_map_mut().unwrap().insert(key.to_owned(), item);
}

/// A copy of `table` with `key` set.
#[track_caller]
pub fn with(table: &Value, key: &str, item: Value) -> Value {
    let mut copy = table.clone();
    set(&mut copy, key, item);
    copy
}

/// A copy of `table` without `key`.
#[track_caller]
pub fn without(table: &Value, key: &str) -> Value {
    let mut copy = table.clone();
    copy.as_map_mut().unwrap().shift_remove(key);
    copy
}

/// The member at a path of keys and list positions.
#[track_caller]
pub fn member<'a>(mut value: &'a Value, path: &[&str]) -> &'a Value {
    for step in path {
        value = match value {
            Value::List(items) => &items[step.parse::<usize>().unwrap()],
            _ => value.get(step).unwrap(),
        };
    }
    value
}

/// The member at a path, to be changed.
#[track_caller]
pub fn member_mut<'a>(mut value: &'a mut Value, path: &[&str]) -> &'a mut Value {
    for step in path {
        value = match value {
            Value::List(items) => &mut items[step.parse::<usize>().unwrap()],
            Value::Dict(fields) => fields
                .get_mut(*step)
                .unwrap_or_else(|| panic!("no member {step}")),
            other => panic!("{step}: not a container: {}", other.repr()),
        };
    }
    value
}

/// The text of a string member.
#[track_caller]
pub fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    member(value, path).as_str().unwrap()
}

/// Asserts that a rule rejects with a message that contains `expected`.
#[track_caller]
pub fn rejects<T>(result: Result<T>, expected: &str) {
    match result {
        Ok(_) => panic!("accepted; expected {expected:?}"),
        Err(Error { message, .. }) => assert!(
            message.contains(expected),
            "{message:?} does not contain {expected:?}"
        ),
    }
}

/// The committed zlib datasets.
pub fn version_root() -> PathBuf {
    repository_root().join(VERSION_ROOT)
}

pub const GENERATION_ID: &str = "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0";

pub struct Committed {
    pub validators: Validators,
    /// The shards of O0, O2 and Os.
    pub shards: Vec<ValidatedShard>,
    pub generation: Generation,
}

/// The committed shards, loaded once for all cases.
pub fn committed() -> &'static Committed {
    static COMMITTED: OnceLock<Committed> = OnceLock::new();
    COMMITTED.get_or_init(|| {
        let validators = Validators::load(&repository_root()).unwrap();
        let shards: Vec<ValidatedShard> = VARIANTS
            .iter()
            .map(|variant| {
                let directory = version_root().join(variant);
                validators.load_shard(&directory).unwrap()
            })
            .collect();
        let generation = validators
            .assemble_generation(&shards, GENERATION_ID, true)
            .unwrap();
        Committed {
            validators,
            shards,
            generation,
        }
    })
}

/// The JSON values of the lines of a file.
pub fn rows(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .lines()
        .map(value)
        .collect()
}

/// The names of the files directly in a directory.
pub fn files(directory: &Path) -> BTreeSet<String> {
    fs::read_dir(directory)
        .unwrap()
        .map(std::result::Result::unwrap)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect()
}

/// Asserts that two directories hold the same files with the same bytes.
#[track_caller]
pub fn assert_same_files(committed: &Path, rebuilt: &Path) {
    assert_eq!(files(committed), files(rebuilt), "{}", committed.display());
    for name in files(committed) {
        assert!(
            std::fs::read(committed.join(&name)).unwrap()
                == std::fs::read(rebuilt.join(&name)).unwrap(),
            "{} differs",
            committed.join(&name).display()
        );
    }
}
