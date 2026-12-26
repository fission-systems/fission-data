//! `cargo xtask collect` on files that are already there: nothing is
//! downloaded. What it reads and builds is tested in `fission-data`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const CONTENT: &[u8] = b"stands for a package";

fn manifest(directory: &Path, extra: &str) -> (std::path::PathBuf, String) {
    let digest: String = Sha256::digest(CONTENT)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = directory.join("manifest.toml");
    fs::write(
        &path,
        format!(
            "[[package]]\n\
             id = \"demo\"\n\
             source = \"debian\"\n\
             url = \"https://snapshot.debian.org/archive/debian/20261220T000000Z/demo.deb\"\n\
             sha256 = \"{digest}\"\n\
             size = {}\n\
             library = \"demo\"\n\
             version = \"1.0\"\n\
             platform = \"linux-x86_64\"\n\
             license = \"MIT\"\n\
             license_source = \"usr/share/doc/demo/copyright\"\n\
             redistribution = \"unconfirmed\"\n\
             members = []\n{extra}",
            CONTENT.len()
        ),
    )
    .unwrap();
    (path, digest)
}

fn collect(stage: &str, manifest: &Path, data: &Path, more: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args(["collect", stage, "--manifest"])
        .arg(manifest)
        .arg("--data")
        .arg(data);
    if let [out] = more {
        command.arg("--out").arg(out);
    }
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn fetch_keeps_a_file_that_is_already_there() {
    let directory = tempfile::tempdir().unwrap();
    let (manifest, digest) = manifest(directory.path(), "");
    let data = directory.path().join("data");
    let store = data.join("inputs").join(digest);
    fs::create_dir_all(&store).unwrap();
    fs::write(store.join("demo.deb"), CONTENT).unwrap();

    let output = collect("fetch", &manifest, &data, &[]);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "cached demo.deb\nok: 1 package file(s) fetched and verified\n"
    );
}

#[test]
fn build_fails_on_what_was_not_fetched_and_on_unknown_keys() {
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let out = directory.path().join("out");
    for (extra, expected) in [("", "collect fetch"), ("checked = true\n", "unknown key")] {
        let (manifest, _) = manifest(directory.path(), extra);

        let output = collect("build", &manifest, &data, &[&out]);

        assert_eq!(output.status.code(), Some(1));
        let error = text(&output.stderr);
        assert!(error.starts_with("error: "), "{error}");
        assert!(error.contains(expected), "{error}");
        assert!(!out.exists());
    }
}
