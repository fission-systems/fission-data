//! The files of the repository that records, evidence and captures name: each
//! has to be there and to have the digest stated beside it.

use std::io::ErrorKind;
use std::path::{Component, Path};

use crate::error::Result;
use crate::fpk::sha256_hex;
use crate::kb::common::invalid;
use crate::value::Value;

/// The keys that name a file of the repository, with the key of its digest.
const REFERENCES: [(&str, &str); 5] = [
    ("path", "sha256"),
    ("text_file", "sha256"),
    ("fixture", "fixture_sha256"),
    ("raw_observation_path", "raw_observation_sha256"),
    ("observation", "sha256"),
];

/// What is wrong with one named file.
fn problem(root: &Path, name: &str, digest_key: &str, digest: Option<&Value>) -> Option<String> {
    let inside = !name.is_empty()
        && Path::new(name)
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if !inside {
        return Some(format!(
            "names {name}, which is not a path inside the repository"
        ));
    }
    let data = match std::fs::read(root.join(name)) {
        Ok(data) => data,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Some(format!("names {name}, which does not exist"));
        }
        Err(error) => return Some(format!("names {name}: {error}")),
    };
    let actual = sha256_hex(&data);
    match digest.and_then(|digest| digest.as_str().ok()) {
        None => Some(format!("names {name} without its {digest_key}")),
        Some(recorded) if recorded != actual => Some(format!(
            "{name} has digest {actual}, not the recorded {recorded}"
        )),
        Some(_) => None,
    }
}

/// What is wrong with the files below `root` that `value` names, at any depth.
pub fn file_errors(root: &Path, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Dict(fields) => {
                for (path_key, digest_key) in REFERENCES {
                    if let Some(Value::Str(name)) = fields.get(path_key) {
                        let digest = fields.get(digest_key);
                        errors.extend(problem(root, name, digest_key, digest));
                    }
                }
                pending.extend(fields.values().rev());
            }
            Value::List(items) => pending.extend(items.iter().rev()),
            _ => {}
        }
    }
    errors
}

/// Refuses a value that names a file which is not there as described.
pub fn require_files(root: &Path, value: &Value) -> Result<()> {
    let errors = file_errors(root, value);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(invalid(errors.join("; ")))
    }
}
