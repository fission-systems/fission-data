//! Disposable copies of repository data that tests may break.
//!
//! Each test binary uses its own part of this module.
#![allow(dead_code)]

pub mod forge;
pub mod semantic;

use std::fs;
use std::path::{Path, PathBuf};

use fission_data::json::{canonical, indented, parse};
use fission_data::value::{Map, Value};
use fission_data::Report;

/// The root of the repository this crate belongs to.
pub fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

pub fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The files of `datasets/` that name the toolchain of a dataset or files of
/// the repository.
fn copy_declarations(from: &Path, to: &Path) {
    const NAMES: [&str; 5] = [
        "dataset.json",
        "compilers.jsonl",
        "patterns.jsonl",
        "provenance.jsonl",
        "runtime.jsonl",
    ];
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if entry.file_type().unwrap().is_dir() {
            copy_declarations(&entry.path(), &to.join(&name));
        } else if NAMES.iter().any(|wanted| name == *wanted) {
            fs::create_dir_all(to).unwrap();
            fs::copy(entry.path(), to.join(&name)).unwrap();
        }
    }
}

/// A repository in a temporary directory.
pub struct Repo {
    directory: tempfile::TempDir,
}

impl Repo {
    pub fn empty() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    /// A copy of everything the validator reads from this repository.
    pub fn copy() -> Self {
        let repo = Self::empty();
        let source = repository_root();
        for directory in [
            "catalog",
            "schemas",
            "licenses",
            "databases",
            "source",
            "docs/reviews",
            "fixtures/phase1",
        ] {
            copy_tree(&source.join(directory), &repo.path(directory));
        }
        for file in ["LICENSE", "NOTICE", "docs/DETECTION_REPORT.md"] {
            fs::copy(source.join(file), repo.path(file)).unwrap();
        }
        copy_tree(&source.join("toolchains"), &repo.path("toolchains"));
        copy_declarations(&source.join("datasets"), &repo.path("datasets"));
        // The FKB datasets are checked and rebuilt from their inputs, and the
        // detection dataset and image from the rules and their fixtures.
        for directory in [
            "fixtures/compilerdb",
            "fixtures/phase1",
            "datasets/fkb",
            "fixtures/detection",
            "fixtures/packs",
            "rust/fission-kb/data",
        ] {
            if source.join(directory).exists() {
                copy_tree(&source.join(directory), &repo.path(directory));
            }
        }
        // The phase-1 zlib shards are validated as full datasets.
        let zlib = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0";
        if source.join(zlib).exists() {
            copy_tree(&source.join(zlib), &repo.path(zlib));
        }
        repo
    }

    pub fn root(&self) -> &Path {
        self.directory.path()
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.root().join(relative)
    }

    pub fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.path(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    }

    pub fn write(&self, relative: &str, content: impl AsRef<[u8]>) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    pub fn remove(&self, relative: &str) {
        fs::remove_file(self.path(relative)).unwrap_or_else(|error| panic!("{relative}: {error}"));
    }

    pub fn append(&self, relative: &str, text: &str) {
        let content = self.read(relative) + text;
        self.write(relative, content);
    }

    /// Replaces the first `old`; the file must contain it.
    pub fn replace(&self, relative: &str, old: &str, new: &str) {
        self.replace_after(relative, "", old, new);
    }

    /// Replaces the first `old` that follows `anchor`; both must be there.
    pub fn replace_after(&self, relative: &str, anchor: &str, old: &str, new: &str) {
        let content = self.read(relative);
        let start = content
            .find(anchor)
            .unwrap_or_else(|| panic!("{relative}: no {anchor:?}"));
        let at = start
            + content[start..]
                .find(old)
                .unwrap_or_else(|| panic!("{relative}: no {old:?} after {anchor:?}"));
        self.write(
            relative,
            format!("{}{new}{}", &content[..at], &content[at + old.len()..]),
        );
    }

    /// Edits the record on line `index` of a JSONL file and keeps the file
    /// canonical.
    pub fn edit_record(&self, relative: &str, index: usize, edit: impl FnOnce(&mut Map)) {
        let content = self.read(relative);
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        let mut record = parse(&lines[index]).unwrap();
        edit(record.as_map_mut().unwrap());
        lines[index] = canonical(&record).unwrap();
        self.write(relative, lines.join("\n") + "\n");
    }

    /// Edits a statistics file and keeps its layout.
    pub fn edit_json(&self, relative: &str, edit: impl FnOnce(&mut Map)) {
        let mut document = parse(&self.read(relative)).unwrap();
        edit(document.as_map_mut().unwrap());
        self.write(relative, indented(&document).unwrap() + "\n");
    }
}

pub fn set(map: &mut Map, key: &str, value: Value) {
    map.insert(key.to_owned(), value);
}

/// Asserts that the report rejects the repository with each expected message
/// somewhere in one of its errors.
#[track_caller]
pub fn assert_rejected(report: &Report, expected: &[&str]) {
    assert!(!expected.is_empty());
    for message in expected {
        assert!(
            report.errors.iter().any(|error| error.contains(message)),
            "no error contains {message:?}\nerrors: {:#?}\naborted: {:?}",
            report.errors,
            report.aborted,
        );
    }
    assert!(!report.is_ok());
}

#[track_caller]
pub fn assert_clean(report: &Report) {
    assert!(
        report.is_ok(),
        "errors: {:#?}\naborted: {:?}",
        report.errors,
        report.aborted
    );
}
