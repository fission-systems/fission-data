//! Installing, verifying, activating and rolling back knowledge base releases
//! (ADR 0005, section 4). Every archive is built here, from the committed zlib
//! generation.
#![cfg(all(feature = "install", feature = "writer", any(unix, windows)))]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use fission_kb::canonical::sha256_hex;
use fission_kb::fpk3::deep::Fpk3Error;
use fission_kb::fpk3::reader::{OpenOptions, ValidationState};
use fission_kb::fpk3::writer::{write_generation, WriterOptions};
use fission_kb::install::{
    ActiveState, InstallError, InstallReport, InstallRequest, Limits, Outcome, Step, Store,
};
use fission_kb::release::{ImageEntry, ManifestError};
use fission_kb::resolver::KnowledgeResolver;
use serde_json::{json, Value};
use tar::EntryType;
use tempfile::TempDir;

const TARGET: &str = "linux-x86_64";
const MANIFEST: &str = "fission-kb.json";
const IMAGE: &str = "signatures/generation.fpk3";
const NOTICE: &str = "NOTICE";
const SUMS: &str = "SHA256SUMS";

const STEPS: [Step; 8] = [
    Step::ArchiveVerified,
    Step::MemberExtracted,
    Step::Extracted,
    Step::ManifestChecked,
    Step::MembersVerified,
    Step::ImageVerified,
    Step::Published,
    Step::PointerStaged,
];

// ---- Releases and archives --------------------------------------------------

fn generation() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

/// The zlib image at one of two page sizes, which gives two images with
/// different root digests.
fn image(alternative: bool) -> &'static [u8] {
    static IMAGES: [OnceLock<Vec<u8>>; 2] = [OnceLock::new(), OnceLock::new()];
    IMAGES[usize::from(alternative)].get_or_init(|| {
        let page_size = if alternative { 8192 } else { 4096 };
        let options = WriterOptions {
            page_size,
            payload_block_target: page_size,
        };
        write_generation(&generation(), &options).unwrap().bytes
    })
}

/// Entities of each domain in the zlib generation. The image holds no
/// provenance records, so that count is the shards'.
fn domain_counts() -> Value {
    let entities = fs::read_to_string(generation().join("generation-entities.jsonl")).unwrap();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for line in entities.lines() {
        let entity: Value = serde_json::from_str(line).unwrap();
        *counts
            .entry(entity["domain"].as_str().unwrap().to_owned())
            .or_default() += 1;
    }
    counts.insert("provenance".to_owned(), 1422);
    counts
        .into_iter()
        .map(|(domain, count)| (domain, json!({"record_count": count})))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The members of a runtime archive, still open to change.
#[derive(Clone)]
struct Fixture {
    manifest: Value,
    /// Every member but the manifest.
    members: Vec<(String, Vec<u8>)>,
}

impl Fixture {
    /// The release `version`. Releases of different minor versions hold
    /// different images.
    fn new(version: &str) -> Self {
        let minor = version.split('.').nth(1).unwrap();
        let image = image(minor != "0").to_vec();
        let generation_manifest = fs::read(generation().join("generation.json")).unwrap();
        let generation_id =
            serde_json::from_slice::<Value>(&generation_manifest).unwrap()["generation_id"].clone();
        let coverage: serde_json::Map<String, Value> = fission_kb::release::DOMAINS
            .iter()
            .map(|domain| {
                (
                    (*domain).to_owned(),
                    json!({"c": "in_progress", "cpp": "not_supported",
                           "rust": "not_supported", "go": "not_supported"}),
                )
            })
            .collect();
        let manifest = json!({
            "schema": "fission-kb/release-manifest/1",
            "version": version,
            "tag": format!("fkb-{version}"),
            "target": TARGET,
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "consumer_baseline": "89abcdef0123456789abcdef0123456789abcdef",
            "registry_version": "1.0.0",
            "rulesets": {"schema_version": "2.0.0"},
            "generation": {
                "id": generation_id,
                "manifest_sha256": sha256_hex(&generation_manifest),
            },
            "image": serde_json::to_value(ImageEntry::describe(image.as_slice()).unwrap()).unwrap(),
            "artifacts": [
                {"path": NOTICE, "media_type": "text/plain", "bytes": 0, "sha256": ""},
                {"path": SUMS, "media_type": "text/plain", "bytes": 0, "sha256": ""},
            ],
            "domains": domain_counts(),
            "packs": {"c": "1.0.0"},
            "build_inputs": [],
            "licenses": ["Zlib"],
            "provenance_refs": [],
            "compatibility_aliases": {"record_count": 0, "sha256": "0".repeat(64)},
            "knowledge_breaking_changes": [format!("test change of {version}")],
            "coverage": coverage,
        });
        let mut fixture = Self {
            manifest,
            members: vec![
                (IMAGE.to_owned(), image),
                (
                    NOTICE.to_owned(),
                    format!("NOTICE of {version}\n").into_bytes(),
                ),
                (SUMS.to_owned(), Vec::new()),
            ],
        };
        fixture.describe();
        fixture
    }

    fn member(&mut self, path: &str) -> &mut Vec<u8> {
        &mut self
            .members
            .iter_mut()
            .find(|(name, _)| name == path)
            .unwrap()
            .1
    }

    /// Make the manifest and `SHA256SUMS` agree with the members' bytes. The
    /// image's root digest is left as it is.
    fn describe(&mut self) {
        let image = self.member(IMAGE).clone();
        let notice = self.member(NOTICE).clone();
        let sums = format!(
            "{}  {IMAGE}\n{}  {NOTICE}\n",
            sha256_hex(&image),
            sha256_hex(&notice)
        )
        .into_bytes();
        *self.member(SUMS) = sums.clone();
        self.manifest["image"]["bytes"] = json!(image.len());
        self.manifest["image"]["file_sha256"] = json!(sha256_hex(&image));
        for (index, data) in [notice, sums].iter().enumerate() {
            self.manifest["artifacts"][index]["bytes"] = json!(data.len());
            self.manifest["artifacts"][index]["sha256"] = json!(sha256_hex(data));
        }
    }

    fn entries(&self) -> Vec<Vec<u8>> {
        let manifest = serde_json::to_vec_pretty(&self.manifest).unwrap();
        std::iter::once((MANIFEST, manifest.as_slice()))
            .chain(
                self.members
                    .iter()
                    .map(|(path, data)| (path.as_str(), data.as_slice())),
            )
            .map(|(path, data)| file(path, data))
            .collect()
    }

    fn tar(&self) -> Vec<u8> {
        tar_of(&self.entries())
    }

    fn archive(&self) -> Vec<u8> {
        compress(&self.tar())
    }
}

/// One tar entry, written by hand so that it can be anything, with `size` in
/// its header.
fn entry(name: &str, kind: EntryType, link: &str, size: u64, data: &[u8]) -> Vec<u8> {
    let mut header = tar::Header::new_ustar();
    let old = header.as_old_mut();
    old.name[..name.len()].copy_from_slice(name.as_bytes());
    old.linkname[..link.len()].copy_from_slice(link.as_bytes());
    header.set_entry_type(kind);
    header.set_size(size);
    header.set_mode(0o644);
    header.set_cksum();
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len().div_ceil(512) * 512, 0);
    bytes
}

fn file(name: &str, data: &[u8]) -> Vec<u8> {
    entry(name, EntryType::Regular, "", data.len() as u64, data)
}

fn tar_of(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut tar = entries.concat();
    tar.resize(tar.len() + 1024, 0);
    tar
}

/// `tar` as one frame of the reference encoder.
fn encode(tar: &[u8], level: i32, checksum: bool) -> Vec<u8> {
    let mut encoder = zstd::Encoder::new(Vec::new(), level).unwrap();
    encoder.include_checksum(checksum).unwrap();
    encoder.write_all(tar).unwrap();
    encoder.finish().unwrap()
}

fn compress(tar: &[u8]) -> Vec<u8> {
    encode(tar, 1, false)
}

// ---- Stores -----------------------------------------------------------------

/// A store and the directory its downloads are in.
struct Sandbox {
    directory: TempDir,
    store: Store,
}

impl Sandbox {
    fn new() -> Self {
        let directory = TempDir::new().unwrap();
        let store = Store::new(directory.path().join("store"));
        Self { directory, store }
    }

    /// A store with release 1.0.0 installed and active.
    fn installed() -> Self {
        let sandbox = Self::new();
        sandbox.install("1.0.0").unwrap();
        sandbox
    }

    fn download(&self, name: &str, archive: &[u8]) -> (PathBuf, String) {
        let path = self.directory.path().join(name);
        fs::write(&path, archive).unwrap();
        (path, sha256_hex(archive))
    }

    fn install_archive(&self, archive: &[u8]) -> Result<InstallReport, InstallError> {
        let (path, sha256) = self.download("runtime.tar.zst", archive);
        self.store.install(&request(&path, &sha256))
    }

    fn install(&self, version: &str) -> Result<InstallReport, InstallError> {
        self.install_archive(&Fixture::new(version).archive())
    }

    fn target(&self) -> PathBuf {
        self.directory.path().join("store").join(TARGET)
    }

    fn release(&self, version: &str) -> PathBuf {
        self.target()
            .join("releases")
            .join(format!("fkb-{version}"))
    }

    fn pointer(&self) -> Value {
        serde_json::from_slice(&fs::read(self.target().join("current.json")).unwrap()).unwrap()
    }

    /// The active version, after verifying it in full.
    fn active(&self) -> String {
        self.store.verify(TARGET, None).unwrap().version
    }

    /// The `previous` version of the status.
    fn previous(&self) -> Option<String> {
        self.store.status(TARGET).unwrap().previous
    }
}

fn request<'a>(archive: &'a Path, sha256: &'a str) -> InstallRequest<'a> {
    InstallRequest {
        archive,
        archive_sha256: sha256,
        target: TARGET,
        version: None,
        image_root_sha256: None,
    }
}

/// Every file below `directory` with its digest.
fn tree(directory: &Path) -> BTreeMap<PathBuf, String> {
    let mut files = BTreeMap::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for found in fs::read_dir(next).unwrap() {
            let path = found.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let digest = sha256_hex(&fs::read(&path).unwrap());
                files.insert(path, digest);
            }
        }
    }
    files
}

/// Nothing of release 1.1.0 is left, and 1.0.0 is still active and intact.
fn assert_unchanged(sandbox: &Sandbox) {
    assert_eq!(sandbox.active(), "1.0.0");
    assert_eq!(sandbox.pointer()["version"], "1.0.0");
    assert!(!sandbox.release("1.1.0").exists(), "1.1.0 was published");
    assert!(
        !sandbox.target().join("staging").exists(),
        "staging is left"
    );
}

/// Install `archive` over release 1.0.0 with its own digest as the pin, and
/// return why it was refused.
fn refused_by(archive: &[u8], limits: Limits) -> InstallError {
    let sandbox = Sandbox::installed();
    let (path, sha256) = sandbox.download("tampered.tar.zst", archive);
    let store = Store::new(sandbox.directory.path().join("store")).with_limits(limits);
    let error = store.install(&request(&path, &sha256)).unwrap_err();
    assert_unchanged(&sandbox);
    error
}

fn refused(archive: &[u8]) -> InstallError {
    refused_by(archive, Limits::default())
}

/// Release 1.1.0 with a change, refused.
fn refused_release(change: impl FnOnce(&mut Fixture)) -> InstallError {
    let mut fixture = Fixture::new("1.1.0");
    change(&mut fixture);
    refused(&fixture.archive())
}

/// Release 1.1.0 as a tar file with other entries, refused.
fn refused_entries(change: impl FnOnce(&mut Vec<Vec<u8>>)) -> InstallError {
    let mut entries = Fixture::new("1.1.0").entries();
    change(&mut entries);
    refused(&compress(&tar_of(&entries)))
}

// ---- Fresh, idempotent, upgrade, rollback -----------------------------------

#[test]
fn a_fresh_install_activates_the_release() {
    let sandbox = Sandbox::new();
    let status = sandbox.store.status(TARGET).unwrap();
    assert_eq!(status.active, ActiveState::Missing);
    assert!(status.installed.is_empty());

    let archive = Fixture::new("1.0.0").archive();
    let report = sandbox.install_archive(&archive).unwrap();
    assert_eq!(report.outcome, Outcome::Installed);
    let release = report.release;
    assert_eq!(release.version, "1.0.0");
    assert_eq!(release.target, TARGET);
    assert_eq!(release.directory, sandbox.release("1.0.0"));
    assert_eq!(release.archive_sha256, sha256_hex(&archive));
    assert_eq!(release.knowledge_breaking_changes, ["test change of 1.0.0"]);
    assert_eq!(fs::read(&release.image).unwrap(), image(false));
    assert!(!sandbox.target().join("staging").exists());

    let pointer = sandbox.pointer();
    assert_eq!(pointer["version"], "1.0.0");
    assert_eq!(pointer["root_sha256"], release.root_sha256.as_str());
    assert_eq!(pointer["manifest_sha256"], release.manifest_sha256.as_str());
    assert_eq!(pointer["previous"], Value::Null);

    // What a consumer does: open the image with the recorded root.
    let options = OpenOptions::with_expected_root_hex(&release.root_sha256).unwrap();
    let resolver = KnowledgeResolver::open_fpk3(&release.image, &options).unwrap();
    assert_eq!(
        resolver.validation_state(),
        Some(ValidationState::ReleaseAuthenticated)
    );

    let status = sandbox.store.status(TARGET).unwrap();
    assert_eq!(status.active, ActiveState::Installed(release.clone()));
    assert_eq!(status.installed, ["1.0.0"]);
    assert_eq!(status.previous, None);
    assert_eq!(sandbox.store.verify(TARGET, None).unwrap(), release);
    assert_eq!(
        sandbox.store.verify(TARGET, Some("1.0.0")).unwrap(),
        release
    );
}

#[test]
fn reinstalling_the_active_release_does_nothing() {
    let sandbox = Sandbox::installed();
    let before = tree(&sandbox.target());
    let modified = fs::metadata(sandbox.target().join("current.json"))
        .unwrap()
        .modified()
        .unwrap();
    let report = sandbox.install("1.0.0").unwrap();
    assert_eq!(report.outcome, Outcome::AlreadyActive);
    assert_eq!(report.release.version, "1.0.0");
    assert_eq!(tree(&sandbox.target()), before);
    assert_eq!(
        fs::metadata(sandbox.target().join("current.json"))
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
}

#[test]
fn an_upgrade_keeps_the_previous_release() {
    let sandbox = Sandbox::installed();
    let first = tree(&sandbox.release("1.0.0"));
    let report = sandbox.install("1.1.0").unwrap();
    assert_eq!(report.outcome, Outcome::Installed);
    assert_eq!(sandbox.active(), "1.1.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.0.0"));
    assert_eq!(sandbox.pointer()["previous"]["version"], "1.0.0");
    assert_eq!(tree(&sandbox.release("1.0.0")), first);
    assert_eq!(
        sandbox.store.status(TARGET).unwrap().installed,
        ["1.0.0", "1.1.0"]
    );
}

#[test]
fn installed_versions_are_listed_in_version_order() {
    let sandbox = Sandbox::installed();
    sandbox.install("10.0.0").unwrap();
    sandbox.install("2.0.0").unwrap();
    assert_eq!(
        sandbox.store.status(TARGET).unwrap().installed,
        ["1.0.0", "2.0.0", "10.0.0"]
    );
}

#[test]
fn rollback_switches_between_the_last_two_releases() {
    let sandbox = Sandbox::installed();
    let error = sandbox.store.rollback(TARGET).unwrap_err();
    assert!(matches!(error, InstallError::NoPrevious), "{error}");

    sandbox.install("1.1.0").unwrap();
    assert_eq!(sandbox.store.rollback(TARGET).unwrap().version, "1.0.0");
    assert_eq!(sandbox.active(), "1.0.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.1.0"));
    assert_eq!(sandbox.store.rollback(TARGET).unwrap().version, "1.1.0");
    assert_eq!(sandbox.active(), "1.1.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.0.0"));
}

#[test]
fn any_installed_release_can_be_activated() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    sandbox.install("1.2.0").unwrap();
    assert_eq!(
        sandbox.store.activate(TARGET, "1.0.0").unwrap().version,
        "1.0.0"
    );
    assert_eq!(sandbox.active(), "1.0.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.2.0"));

    // Activating the active release changes nothing.
    let before = tree(&sandbox.target());
    sandbox.store.activate(TARGET, "1.0.0").unwrap();
    assert_eq!(tree(&sandbox.target()), before);

    let error = sandbox.store.activate(TARGET, "3.0.0").unwrap_err();
    assert!(
        matches!(&error, InstallError::NotInstalled(version) if version == "3.0.0"),
        "{error}"
    );
    let error = sandbox.store.activate(TARGET, "../1.0.0").unwrap_err();
    assert!(matches!(error, InstallError::InvalidRequest(_)), "{error}");
}

#[test]
fn installing_an_older_release_again_activates_the_installed_copy() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    let first = tree(&sandbox.release("1.0.0"));
    let report = sandbox.install("1.0.0").unwrap();
    assert_eq!(report.outcome, Outcome::Activated);
    assert_eq!(sandbox.active(), "1.0.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.1.0"));
    assert_eq!(tree(&sandbox.release("1.0.0")), first);
}

#[test]
fn a_release_compressed_again_keeps_the_previous_release() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    // The same content in other bytes, so another archive digest.
    let tar = Fixture::new("1.1.0").tar();
    let other = encode(&tar, 1, true);
    assert_ne!(other, compress(&tar));
    let report = sandbox.install_archive(&other).unwrap();
    assert_eq!(report.outcome, Outcome::Activated);
    assert_eq!(sandbox.pointer()["archive_sha256"], sha256_hex(&other));
    assert_eq!(sandbox.previous().as_deref(), Some("1.0.0"));
}

/// How a damaged release is repaired: delete its directory and install it
/// again, even when it is the active one.
#[test]
fn a_deleted_active_release_is_installed_again() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    fs::remove_dir_all(sandbox.release("1.1.0")).unwrap();
    let report = sandbox.install("1.1.0").unwrap();
    assert_eq!(report.outcome, Outcome::Installed);
    assert_eq!(sandbox.active(), "1.1.0");
    assert_eq!(sandbox.previous().as_deref(), Some("1.0.0"));
}

#[test]
fn a_version_is_never_replaced_by_other_content() {
    let sandbox = Sandbox::installed();
    let first = tree(&sandbox.release("1.0.0"));
    let mut other = Fixture::new("1.0.0");
    other.manifest["source_commit"] = json!("f".repeat(40));
    let error = sandbox.install_archive(&other.archive()).unwrap_err();
    assert!(
        matches!(&error, InstallError::Conflict { version } if version == "1.0.0"),
        "{error}"
    );
    assert_eq!(tree(&sandbox.release("1.0.0")), first);
    assert_eq!(sandbox.active(), "1.0.0");
}

fn flip(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_damaged_release_is_reported_and_never_activated() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    flip(&sandbox.release("1.0.0").join(NOTICE));
    let damaged = |error: InstallError, version: &str| match error {
        InstallError::Corrupt {
            version: found,
            cause,
        } => {
            assert_eq!(found, version);
            assert!(
                matches!(*cause, InstallError::MemberMismatch { .. }),
                "{cause}"
            );
        }
        other => panic!("{other}"),
    };
    damaged(sandbox.store.rollback(TARGET).unwrap_err(), "1.0.0");
    damaged(
        sandbox.store.activate(TARGET, "1.0.0").unwrap_err(),
        "1.0.0",
    );
    damaged(
        sandbox.store.verify(TARGET, Some("1.0.0")).unwrap_err(),
        "1.0.0",
    );
    damaged(sandbox.install("1.0.0").unwrap_err(), "1.0.0");
    assert_eq!(sandbox.active(), "1.1.0");

    flip(&sandbox.release("1.1.0").join(NOTICE));
    damaged(sandbox.install("1.1.0").unwrap_err(), "1.1.0");
    damaged(sandbox.store.verify(TARGET, None).unwrap_err(), "1.1.0");
}

/// The previous release is checked against the digests recorded when it was
/// active, so replacing it with another consistent release is noticed.
#[test]
fn a_replaced_previous_release_is_not_rolled_back_to() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    let mut other = Fixture::new("1.0.0");
    other.manifest["source_commit"] = json!("f".repeat(40));
    fs::write(
        sandbox.release("1.0.0").join(MANIFEST),
        serde_json::to_vec(&other.manifest).unwrap(),
    )
    .unwrap();
    let error = sandbox.store.rollback(TARGET).unwrap_err();
    assert!(
        matches!(&error, InstallError::Corrupt { cause, .. }
            if matches!(&**cause, InstallError::MemberMismatch { path, .. } if path == MANIFEST)),
        "{error}"
    );
    assert_eq!(sandbox.active(), "1.1.0");
}

#[test]
fn status_reports_an_active_release_that_cannot_be_used() {
    let invalid = |sandbox: &Sandbox| {
        let status = sandbox.store.status(TARGET).unwrap();
        assert!(
            matches!(status.active, ActiveState::Invalid(_)),
            "{:?}",
            status.active
        );
    };
    let sandbox = Sandbox::installed();
    fs::remove_file(sandbox.release("1.0.0").join(IMAGE)).unwrap();
    invalid(&sandbox);

    let sandbox = Sandbox::installed();
    fs::write(sandbox.release("1.0.0").join(IMAGE), b"short").unwrap();
    invalid(&sandbox);

    let sandbox = Sandbox::installed();
    fs::write(sandbox.release("1.0.0").join(MANIFEST), b"{}").unwrap();
    invalid(&sandbox);

    let sandbox = Sandbox::installed();
    fs::remove_dir_all(sandbox.release("1.0.0")).unwrap();
    invalid(&sandbox);
    // Installing the release again repairs the store.
    assert_eq!(
        sandbox
            .install_archive(&Fixture::new("1.1.0").archive())
            .unwrap()
            .outcome,
        Outcome::Installed
    );
}

#[test]
fn a_damaged_pointer_is_refused() {
    let sandbox = Sandbox::installed();
    let pointer = sandbox.pointer();
    let mut escaping = pointer.clone();
    escaping["version"] = json!("1.0.0/../../x");
    let mut unknown = pointer.clone();
    unknown["schema"] = json!("fission-kb/current/2");
    for text in ["", "{", &escaping.to_string(), &unknown.to_string()] {
        fs::write(sandbox.target().join("current.json"), text).unwrap();
        let status = sandbox.store.status(TARGET).unwrap();
        assert!(matches!(status.active, ActiveState::Invalid(_)), "{text}");
        for error in [
            sandbox.store.verify(TARGET, None).unwrap_err(),
            sandbox.store.rollback(TARGET).unwrap_err(),
            sandbox.install("1.1.0").unwrap_err(),
        ] {
            assert!(matches!(error, InstallError::Pointer(_)), "{text}: {error}");
        }
    }
}

// ---- Interruption -----------------------------------------------------------

#[test]
fn a_failure_at_any_step_leaves_the_previous_release_active() {
    for step in STEPS {
        for fresh in [false, true] {
            let sandbox = if fresh {
                Sandbox::new()
            } else {
                Sandbox::installed()
            };
            let version = if fresh { "1.0.0" } else { "1.1.0" };
            let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new(version).archive());
            let mut reached = false;
            let error = sandbox
                .store
                .install_observed(&request(&path, &sha256), &mut |found| {
                    if found == step {
                        reached = true;
                        return Err(std::io::Error::other("injected"));
                    }
                    Ok(())
                })
                .unwrap_err();
            assert!(reached, "{step:?} never happened");
            assert!(error.to_string().contains("injected"), "{step:?}: {error}");
            assert!(!sandbox.target().join("staging").exists(), "{step:?}");
            if fresh {
                let status = sandbox.store.status(TARGET).unwrap();
                assert_eq!(status.active, ActiveState::Missing, "{step:?}");
            } else {
                assert_eq!(sandbox.active(), "1.0.0", "{step:?}");
                assert_eq!(sandbox.previous(), None, "{step:?}");
            }

            // The same install then works.
            sandbox.store.install(&request(&path, &sha256)).unwrap();
            assert_eq!(sandbox.active(), version, "{step:?}");
        }
    }
}

/// A process that is killed cannot clean up. The test runs itself as a child
/// that aborts at one step, then looks at what the child left.
#[test]
fn a_crash_at_any_step_leaves_the_previous_release_active() {
    const NAME: &str = "a_crash_at_any_step_leaves_the_previous_release_active";
    let variable = |name: &str| std::env::var(format!("FISSION_KB_TEST_{name}")).ok();
    if let Some(step) = variable("CRASH_STEP") {
        let store = Store::new(variable("STORE").unwrap());
        let path = PathBuf::from(variable("ARCHIVE").unwrap());
        let sha256 = variable("SHA256").unwrap();
        let result = store.install_observed(&request(&path, &sha256), &mut |found| {
            if format!("{found:?}") == step {
                eprintln!("aborting at {step}");
                std::process::abort();
            }
            Ok(())
        });
        panic!("the install was not aborted: {result:?}");
    }

    for step in STEPS {
        let sandbox = Sandbox::installed();
        let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new("1.1.0").archive());
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("FISSION_KB_TEST_CRASH_STEP", format!("{step:?}"))
            .env(
                "FISSION_KB_TEST_STORE",
                sandbox.directory.path().join("store"),
            )
            .env("FISSION_KB_TEST_ARCHIVE", &path)
            .env("FISSION_KB_TEST_SHA256", &sha256)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{step:?}");
        assert!(
            stderr.contains(&format!("aborting at {step:?}")),
            "{step:?}: {stderr}"
        );

        assert_eq!(sandbox.active(), "1.0.0", "{step:?}");
        // The lock died with the process, and what it left is replaced.
        sandbox.store.install(&request(&path, &sha256)).unwrap();
        assert_eq!(sandbox.active(), "1.1.0", "{step:?}");
        assert_eq!(sandbox.previous().as_deref(), Some("1.0.0"), "{step:?}");
        assert!(!sandbox.target().join("staging").exists(), "{step:?}");
    }
}

#[test]
fn a_second_writer_is_refused_while_an_install_holds_the_store() {
    let sandbox = Sandbox::installed();
    let other = Store::new(sandbox.directory.path().join("store"));
    let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new("1.1.0").archive());
    let mut refusals = Vec::new();
    sandbox
        .store
        .install_observed(&request(&path, &sha256), &mut |step| {
            if step == Step::Extracted {
                refusals.push(other.install(&request(&path, &sha256)).unwrap_err());
                refusals.push(other.activate(TARGET, "1.0.0").unwrap_err());
                refusals.push(other.rollback(TARGET).unwrap_err());
                // Reading needs no lock, and sees the active release.
                assert_eq!(other.verify(TARGET, None).unwrap().version, "1.0.0");
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(refusals.len(), 3);
    for error in refusals {
        assert!(matches!(error, InstallError::Locked), "{error}");
    }
    assert_eq!(sandbox.active(), "1.1.0");
}

#[test]
fn concurrent_installs_leave_a_consistent_store() {
    let sandbox = Sandbox::new();
    let releases: Vec<(PathBuf, String)> = ["1.0.0", "1.1.0"]
        .iter()
        .map(|version| sandbox.download(version, &Fixture::new(version).archive()))
        .collect();
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (path, sha256) = &releases[thread % 2];
            let store = &sandbox.store;
            scope.spawn(move || {
                for _ in 0..3 {
                    match store.install(&request(path, sha256)) {
                        Ok(_) | Err(InstallError::Locked) => {}
                        Err(error) => panic!("{error}"),
                    }
                }
            });
        }
    });
    let active = sandbox.active();
    let status = sandbox.store.status(TARGET).unwrap();
    for version in status.installed {
        sandbox.store.verify(TARGET, Some(&version)).unwrap();
    }
    assert_ne!(sandbox.previous().as_deref(), Some(active.as_str()));
}

// ---- Tampering, layer by layer ----------------------------------------------

/// The archive is checked and then read again to be unpacked. A file that
/// changes in between is refused.
#[test]
fn an_archive_changed_after_its_check_is_refused() {
    let sandbox = Sandbox::installed();
    let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new("1.1.0").archive());
    let other = Fixture::new("1.2.0").archive();
    let error = sandbox
        .store
        .install_observed(&request(&path, &sha256), &mut |step| {
            if step == Step::ArchiveVerified {
                fs::write(&path, &other)?;
            }
            Ok(())
        })
        .unwrap_err();
    assert!(
        matches!(&error, InstallError::ArchiveDigest { actual, .. }
            if *actual == sha256_hex(&other)),
        "{error}"
    );
    assert_unchanged(&sandbox);
}

/// The decoder is only given bytes that match the pin, even when the file
/// changes after its check: a hostile frame has to be refused unread.
#[test]
fn the_decoder_never_reads_bytes_that_miss_the_pin() {
    for other in [wide_window_frame(), b"not a zstd frame".to_vec()] {
        let sandbox = Sandbox::installed();
        let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new("1.1.0").archive());
        let error = sandbox
            .store
            .install_observed(&request(&path, &sha256), &mut |step| {
                if step == Step::ArchiveVerified {
                    fs::write(&path, &other)?;
                }
                Ok(())
            })
            .unwrap_err();
        assert!(
            matches!(&error, InstallError::ArchiveDigest { actual, .. }
                if *actual == sha256_hex(&other)),
            "{error}"
        );
        assert_unchanged(&sandbox);
    }
}

/// The copy of the archive that the installer decodes is not part of the
/// release.
#[test]
fn a_release_directory_holds_only_its_members_and_record() {
    let sandbox = Sandbox::installed();
    let release = sandbox.release("1.0.0");
    let files: Vec<PathBuf> = tree(&release).into_keys().collect();
    let mut expected: Vec<PathBuf> = [MANIFEST, IMAGE, NOTICE, SUMS, "installed.json"]
        .iter()
        .map(|name| {
            name.split('/')
                .fold(release.clone(), |path, part| path.join(part))
        })
        .collect();
    expected.sort();
    assert_eq!(files, expected);
}

/// A release that `current.json` does not name is checked against what was
/// recorded when it was installed.
#[test]
fn a_release_with_a_damaged_record_is_not_activated() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    sandbox.install("1.2.0").unwrap();
    let record = sandbox.release("1.0.0").join("installed.json");
    let recorded: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let mut other_digest = recorded.clone();
    other_digest["manifest_sha256"] = json!("0".repeat(64));
    let mut other_version = recorded;
    other_version["version"] = json!("1.1.0");

    for change in [
        None,
        Some("{".to_owned()),
        Some(other_digest.to_string()),
        Some(other_version.to_string()),
    ] {
        match &change {
            Some(text) => fs::write(&record, text).unwrap(),
            None => fs::remove_file(&record).unwrap(),
        }
        let error = sandbox.store.activate(TARGET, "1.0.0").unwrap_err();
        assert!(
            matches!(&error, InstallError::Corrupt { version, .. } if version == "1.0.0"),
            "{change:?}: {error}"
        );
        assert_eq!(sandbox.active(), "1.2.0", "{change:?}");
    }
}

#[cfg(unix)]
#[test]
fn an_installed_member_replaced_by_a_link_is_refused() {
    let sandbox = Sandbox::installed();
    let notice = sandbox.release("1.0.0").join(NOTICE);
    let copy = sandbox.directory.path().join("copy");
    fs::rename(&notice, &copy).unwrap();
    std::os::unix::fs::symlink(&copy, &notice).unwrap();
    let error = sandbox.store.verify(TARGET, None).unwrap_err();
    assert!(
        matches!(&error, InstallError::Corrupt { cause, .. }
            if matches!(&**cause, InstallError::MemberMismatch { path, .. } if path == NOTICE)),
        "{error}"
    );
}

/// A link on the way to a member leads out of the release as surely as a
/// linked member does.
#[cfg(unix)]
#[test]
fn an_installed_directory_replaced_by_a_link_is_refused() {
    let corrupt = |error: InstallError| {
        assert!(
            matches!(&error, InstallError::Corrupt { version, cause }
                if version == "1.0.0" && matches!(**cause, InstallError::MemberMismatch { .. })),
            "{error}"
        );
    };
    // The release directory itself, and the one that holds the image.
    for linked in [None, Some("signatures")] {
        let sandbox = Sandbox::installed();
        let mut directory = sandbox.release("1.0.0");
        if let Some(name) = linked {
            directory.push(name);
        }
        let moved = sandbox.directory.path().join("moved");
        fs::rename(&directory, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &directory).unwrap();

        // As the active release.
        let status = sandbox.store.status(TARGET).unwrap();
        assert!(
            matches!(status.active, ActiveState::Invalid(_)),
            "{linked:?}: {:?}",
            status.active
        );
        corrupt(sandbox.store.verify(TARGET, None).unwrap_err());
        corrupt(sandbox.install("1.0.0").unwrap_err());

        // As the previous one.
        sandbox.install("1.1.0").unwrap();
        corrupt(sandbox.store.rollback(TARGET).unwrap_err());
        corrupt(sandbox.store.activate(TARGET, "1.0.0").unwrap_err());
        assert_eq!(sandbox.active(), "1.1.0", "{linked:?}");
    }
}

/// Reading needs no lock, so an activation can come between the files that
/// `status` reads. What it lists still has to hold the release it calls
/// active. The pointer is a named pipe here, so that the reader waits at it.
#[cfg(unix)]
#[test]
fn status_lists_a_release_that_is_activated_while_it_reads() {
    let sandbox = Sandbox::installed();
    sandbox.install("1.1.0").unwrap();
    // Take 1.1.0 away again, keeping its directory and its pointer.
    let current = sandbox.target().join("current.json");
    let pointer = fs::read(&current).unwrap();
    let aside = sandbox.directory.path().join("aside");
    fs::rename(sandbox.release("1.1.0"), &aside).unwrap();
    fs::remove_file(&current).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&current).status();
    assert!(made.unwrap().success());

    let status = std::thread::scope(|scope| {
        let reader = scope.spawn(|| sandbox.store.status(TARGET).unwrap());
        // This opens once `status` is reading the pointer.
        let mut pipe = fs::OpenOptions::new().write(true).open(&current).unwrap();
        // Now 1.1.0 is published and made active.
        fs::rename(&aside, sandbox.release("1.1.0")).unwrap();
        std::io::Write::write_all(&mut pipe, &pointer).unwrap();
        drop(pipe);
        reader.join().unwrap()
    });
    assert!(
        matches!(&status.active, ActiveState::Installed(release) if release.version == "1.1.0"),
        "{:?}",
        status.active
    );
    assert_eq!(status.installed, ["1.0.0", "1.1.0"]);
}

/// A consumer prints these, for example as `status --json`.
#[test]
fn status_and_reports_serialize() {
    let sandbox = Sandbox::new();
    let status = serde_json::to_value(sandbox.store.status(TARGET).unwrap()).unwrap();
    assert_eq!(
        status,
        json!({"target": TARGET, "active": {"state": "missing"},
               "previous": null, "installed": []})
    );

    let report = serde_json::to_value(sandbox.install("1.0.0").unwrap()).unwrap();
    assert_eq!(report["outcome"], "installed");
    assert_eq!(report["release"]["version"], "1.0.0");
    let status = serde_json::to_value(sandbox.store.status(TARGET).unwrap()).unwrap();
    assert_eq!(status["active"]["state"], "installed");
    assert_eq!(status["active"]["detail"], report["release"]);

    fs::write(sandbox.target().join("current.json"), "{").unwrap();
    let status = serde_json::to_value(sandbox.store.status(TARGET).unwrap()).unwrap();
    assert_eq!(status["active"]["state"], "invalid");
}

#[test]
fn an_archive_that_differs_from_the_pinned_digest_is_refused() {
    let sandbox = Sandbox::installed();
    let archive = Fixture::new("1.1.0").archive();
    let (path, sha256) = sandbox.download("next.tar.zst", &archive);
    let mut changed = archive.clone();
    changed[archive.len() / 2] ^= 1;
    fs::write(&path, &changed).unwrap();
    let error = sandbox.store.install(&request(&path, &sha256)).unwrap_err();
    assert!(
        matches!(&error, InstallError::ArchiveDigest { expected, actual }
            if *expected == sha256 && *actual == sha256_hex(&changed)),
        "{error}"
    );
    assert_unchanged(&sandbox);

    // The pin of the active release does not admit another file.
    let active = sandbox.pointer()["archive_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let error = sandbox.store.install(&request(&path, &active)).unwrap_err();
    assert!(
        matches!(error, InstallError::ArchiveDigest { .. }),
        "{error}"
    );
}

#[test]
fn a_release_that_differs_from_the_pin_is_refused() {
    let sandbox = Sandbox::installed();
    let fixture = Fixture::new("1.1.0");
    let root = fixture.manifest["image"]["root_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let (path, sha256) = sandbox.download("next.tar.zst", &fixture.archive());
    let other_root = "0".repeat(64);
    for (field, pin) in [
        (
            "target",
            InstallRequest {
                target: "windows-x86_64",
                ..request(&path, &sha256)
            },
        ),
        (
            "version",
            InstallRequest {
                version: Some("1.2.0"),
                ..request(&path, &sha256)
            },
        ),
        (
            "image_root_sha256",
            InstallRequest {
                image_root_sha256: Some(&other_root),
                ..request(&path, &sha256)
            },
        ),
    ] {
        let error = sandbox.store.install(&pin).unwrap_err();
        assert!(
            matches!(&error, InstallError::PinMismatch { field: found, .. } if *found == field),
            "{field}: {error}"
        );
        assert_unchanged(&sandbox);
    }

    let pinned = InstallRequest {
        version: Some("1.1.0"),
        image_root_sha256: Some(&root),
        ..request(&path, &sha256)
    };
    sandbox.store.install(&pinned).unwrap();
    // A wrong pin is refused for the active release, too.
    let error = sandbox
        .store
        .install(&InstallRequest {
            image_root_sha256: Some(&other_root),
            ..pinned
        })
        .unwrap_err();
    assert!(matches!(error, InstallError::PinMismatch { .. }), "{error}");
}

#[test]
fn a_request_with_a_malformed_value_is_refused() {
    let sandbox = Sandbox::new();
    let (path, sha256) = sandbox.download("next.tar.zst", &Fixture::new("1.0.0").archive());
    let upper = sha256.to_uppercase();
    for pin in [
        request(&path, &upper),
        request(&path, "abc"),
        InstallRequest {
            target: "../linux-x86_64",
            ..request(&path, &sha256)
        },
        InstallRequest {
            version: Some("1.0"),
            ..request(&path, &sha256)
        },
        InstallRequest {
            image_root_sha256: Some("root"),
            ..request(&path, &sha256)
        },
    ] {
        let error = sandbox.store.install(&pin).unwrap_err();
        assert!(matches!(error, InstallError::InvalidRequest(_)), "{error}");
    }
    assert!(!sandbox.directory.path().join("store").exists());
}

#[test]
fn a_tampered_manifest_is_refused() {
    let manifest = |change: fn(&mut Value)| match refused_release(|f| change(&mut f.manifest)) {
        InstallError::Manifest(error) => error,
        other => panic!("{other}"),
    };
    let error = manifest(|m| m["schema"] = json!("fission-kb/release-manifest/2"));
    assert!(
        matches!(error, ManifestError::UnsupportedSchema { .. }),
        "{error}"
    );
    let error = manifest(|m| m["manifest_sha256"] = json!("0".repeat(64)));
    assert!(matches!(error, ManifestError::Shape(_)), "{error}");
    let error = manifest(|m| {
        m["domains"].as_object_mut().unwrap().remove("runtime");
    });
    assert!(matches!(error, ManifestError::MissingDomain(_)), "{error}");
    let error = manifest(|m| m["artifacts"][0]["path"] = json!("../NOTICE"));
    assert!(matches!(error, ManifestError::UnsafePath(_)), "{error}");
    let error = manifest(|m| m["image"]["format_version"] = json!(2));
    assert!(matches!(error, ManifestError::Invalid { .. }), "{error}");

    for text in ["not JSON", "{\"schema\": 1, \"schema\": 2}"] {
        let error = refused_entries(|entries| entries[0] = file(MANIFEST, text.as_bytes()));
        assert!(
            matches!(&error, InstallError::Manifest(ManifestError::Json(_))),
            "{error}"
        );
    }
}

#[test]
fn an_image_other_than_the_manifest_describes_is_refused() {
    let root =
        |error: &InstallError| matches!(error, InstallError::Image(Fpk3Error::RootMismatch { .. }));
    let error = refused_release(|f| f.manifest["image"]["root_sha256"] = json!("0".repeat(64)));
    assert!(root(&error), "{error}");

    // Another valid image, described truthfully but for its root.
    let error = refused_release(|f| {
        *f.member(IMAGE) = image(false).to_vec();
        f.describe();
    });
    assert!(root(&error), "{error}");

    // A page that no lazy open would read, with every file digest updated.
    let error = refused_release(|f| {
        let image = f.member(IMAGE);
        let at = image.len() - 1;
        image[at] ^= 1;
        f.describe();
    });
    assert!(
        matches!(
            error,
            InstallError::Image(Fpk3Error::PageDigestMismatch { .. })
        ),
        "{error}"
    );

    let error = refused_release(|f| {
        *f.member(IMAGE) = vec![7; 4096];
        f.describe();
        f.manifest["image"]["root_sha256"] = json!(sha256_hex(&[7; 128]));
    });
    assert!(matches!(error, InstallError::Image(_)), "{error}");
}

#[test]
fn an_image_that_fails_the_smoke_query_is_refused() {
    for change in [
        (|m: &mut Value| m["domains"]["function"]["record_count"] = json!(1)) as fn(&mut Value),
        |m| m["domains"]["semantic"]["record_count"] = json!(0),
        |m| m["generation"]["manifest_sha256"] = json!("0".repeat(64)),
        |m| m["generation"]["id"] = json!("phase1/other"),
    ] {
        let error = refused_release(|f| change(&mut f.manifest));
        assert!(matches!(error, InstallError::SmokeQuery(_)), "{error}");
    }
}

#[test]
fn changed_members_are_refused() {
    let mismatch = |error: InstallError, member: &str| {
        assert!(
            matches!(&error, InstallError::MemberMismatch { path, .. } if path == member),
            "{member}: {error}"
        );
    };
    // Bytes that the manifest does not describe.
    for member in [IMAGE, NOTICE, SUMS] {
        let error = refused_release(|f| {
            let data = f.member(member);
            let at = data.len() / 2;
            data[at] ^= 1;
        });
        mismatch(error, member);
        let error = refused_release(|f| f.member(member).push(0));
        mismatch(error, member);
    }
    // A wrong size alone.
    let error = refused_release(|f| {
        let bytes = f.manifest["artifacts"][0]["bytes"].as_u64().unwrap();
        f.manifest["artifacts"][0]["bytes"] = json!(bytes + 1);
    });
    mismatch(error, NOTICE);
    // Checksums that disagree with the manifest, listed truthfully.
    let error = refused_release(|f| {
        let sums = String::from_utf8(f.member(SUMS).clone()).unwrap();
        let first = sums.split_inclusive('\n').next().unwrap().to_owned();
        for text in [first.clone(), format!("{sums}{first}"), "0  x\n".to_owned()] {
            *f.member(SUMS) = text.into_bytes();
        }
        let data = f.member(SUMS).clone();
        f.manifest["artifacts"][1]["bytes"] = json!(data.len());
        f.manifest["artifacts"][1]["sha256"] = json!(sha256_hex(&data));
    });
    mismatch(error, SUMS);
    for lines in [1, 3] {
        let error = refused_release(|f| {
            let sums = String::from_utf8(f.member(SUMS).clone()).unwrap();
            let changed: String = sums.split_inclusive('\n').cycle().take(lines).collect();
            f.manifest["artifacts"][1]["bytes"] = json!(changed.len());
            f.manifest["artifacts"][1]["sha256"] = json!(sha256_hex(changed.as_bytes()));
            *f.member(SUMS) = changed.into_bytes();
        });
        mismatch(error, SUMS);
    }
}

#[test]
fn unlisted_and_missing_members_are_refused() {
    let error = refused_entries(|entries| entries.push(file("README", b"extra")));
    assert!(
        matches!(&error, InstallError::UnlistedMember(path) if path == "README"),
        "{error}"
    );
    for (index, member) in [MANIFEST, IMAGE, NOTICE, SUMS].iter().enumerate() {
        let error = refused_entries(|entries| {
            entries.remove(index);
        });
        assert!(
            matches!(&error, InstallError::MissingMember(path) if path == member),
            "{member}: {error}"
        );
    }
}

#[test]
fn member_paths_that_escape_are_refused() {
    let absolute = std::env::temp_dir().join(format!("fission-kb-escape-{}", std::process::id()));
    let absolute = absolute.to_string_lossy().into_owned();
    for name in [
        "../escape",
        "../../escape",
        "signatures/../../escape",
        "/escape",
        &absolute,
        "..\\escape",
        "C:\\escape",
        "signatures//escape",
        "./escape",
        "escape.",
        "nul",
    ] {
        // An absolute temporary path can be longer than the name field.
        if name.len() > 100 {
            continue;
        }
        let sandbox = Sandbox::installed();
        let mut entries = Fixture::new("1.1.0").entries();
        entries.insert(0, file(name, b"escape"));
        let (path, sha256) = sandbox.download("next.tar.zst", &compress(&tar_of(&entries)));
        let error = sandbox.store.install(&request(&path, &sha256)).unwrap_err();
        assert!(
            matches!(&error, InstallError::UnsafePath(found) if found == name),
            "{name:?}: {error}"
        );
        assert_unchanged(&sandbox);
        assert!(!Path::new(&absolute).exists());
        for found in tree(sandbox.directory.path()).keys() {
            let file_name = found.file_name().unwrap().to_string_lossy();
            assert!(!file_name.contains("escape"), "{name:?}: {found:?}");
        }
    }
}

#[test]
fn links_and_other_entry_types_are_refused() {
    for (kind, link) in [
        (EntryType::Symlink, "/etc/passwd"),
        (EntryType::Link, MANIFEST),
        (EntryType::Directory, ""),
        (EntryType::Fifo, ""),
        (EntryType::Char, ""),
        (EntryType::Block, ""),
        (EntryType::Continuous, ""),
        (EntryType::GNUSparse, ""),
        (EntryType::GNULongName, ""),
        (EntryType::GNULongLink, ""),
        (EntryType::XHeader, ""),
        (EntryType::XGlobalHeader, ""),
    ] {
        let error = refused_entries(|entries| entries[2] = entry(NOTICE, kind, link, 0, b""));
        assert!(
            matches!(&error, InstallError::Archive(message) if message.contains("regular file")),
            "{kind:?}: {error}"
        );
    }
}

#[test]
fn oversized_archives_are_refused() {
    let archive = Fixture::new("1.1.0").archive();
    let image_bytes = image(true).len() as u64;
    for (what, limits) in [
        (
            "archive",
            Limits {
                max_archive_bytes: archive.len() as u64 - 1,
                ..Limits::default()
            },
        ),
        (
            "unpacked data",
            Limits {
                max_unpacked_bytes: image_bytes,
                ..Limits::default()
            },
        ),
        (
            "member",
            Limits {
                max_member_bytes: image_bytes - 1,
                ..Limits::default()
            },
        ),
        (
            "manifest",
            Limits {
                max_manifest_bytes: 100,
                ..Limits::default()
            },
        ),
        (
            "member count",
            Limits {
                max_members: 3,
                ..Limits::default()
            },
        ),
    ] {
        let error = refused_by(&archive, limits);
        assert!(
            matches!(&error, InstallError::TooLarge { what: found, .. } if *found == what),
            "{what}: {error}"
        );
    }
}

/// A frame with one raw block that holds an empty tar file. `header` is what
/// is between the magic number and the block.
fn empty_tar_frame(header: &[u8]) -> Vec<u8> {
    let data = vec![0; 1024];
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd];
    frame.extend_from_slice(header);
    let block = (u32::try_from(data.len()).unwrap() << 3) | 1;
    frame.extend_from_slice(&block.to_le_bytes()[..3]);
    frame.extend_from_slice(&data);
    frame
}

/// A frame whose window is 128 MiB, above what the installer allocates.
fn wide_window_frame() -> Vec<u8> {
    empty_tar_frame(&[0x00, 17 << 3])
}

#[test]
fn malformed_archives_are_refused() {
    let release = Fixture::new("1.1.0");
    let archive = release.archive();
    let tar = release.tar();
    let mut after_the_end = tar.clone();
    after_the_end.extend_from_slice(&[1; 512]);
    let mut bad_checksum = tar.clone();
    bad_checksum[0] ^= 1;
    let mut duplicated = release.entries();
    duplicated.push(file(NOTICE, b"again"));
    let mut colliding = release.entries();
    colliding.push(file("notice", b"again"));
    let mut cut = release.entries();
    cut.truncate(2);
    let mut short = cut.concat();
    short.extend(entry(NOTICE, EntryType::Regular, "", 100_000, b"short"));
    for (message, bytes) in [
        ("zstd", tar.clone()),
        ("zstd", b"\x1f\x8b\x08\x00gzip".to_vec()),
        ("zstd", Vec::new()),
        ("", archive[..archive.len() / 2].to_vec()),
        ("after the zstd frame", [archive.clone(), vec![0]].concat()),
        (
            "after the zstd frame",
            [archive.clone(), archive.clone()].concat(),
        ),
        ("after the end of the tar", compress(&after_the_end)),
        ("tar", compress(&bad_checksum)),
        ("twice", compress(&tar_of(&duplicated))),
        ("twice", compress(&tar_of(&colliding))),
        ("truncated", compress(&short)),
        ("window", wide_window_frame()),
    ] {
        let error = refused(&bytes);
        assert!(
            matches!(&error, InstallError::Archive(found) if found.contains(message)),
            "{message}: {error}"
        );
    }
}

/// Releases are compressed by the reference implementation, so its frames,
/// with checksums and high compression levels, have to decode.
#[test]
fn an_archive_compressed_by_libzstd_installs() {
    let tar = Fixture::new("1.0.0").tar();
    for level in [1, 3, 19] {
        let archive = encode(&tar, level, true);
        // Compressed blocks, not stored ones. The image's payloads are deflated
        // already, so the ratio is modest.
        assert!(
            archive.len() < tar.len() * 3 / 4,
            "level {level}: {} of {}",
            archive.len(),
            tar.len()
        );
        let sandbox = Sandbox::new();
        sandbox.install_archive(&archive).unwrap();
        assert_eq!(sandbox.active(), "1.0.0");
    }
}

/// The window a frame asks for is allocated, so it is limited to 64 MiB, the
/// most that compression levels up to 21 use.
#[test]
fn a_window_above_64_mib_is_refused() {
    // 72 MiB: 64 MiB and one eighth.
    let above = empty_tar_frame(&[0x00, (16 << 3) | 1]);
    // A single segment, whose window is its content: 90 MiB.
    let mut header = vec![0xa0];
    header.extend_from_slice(&(90_u32 << 20).to_le_bytes());
    let single_segment = empty_tar_frame(&header);

    let tar = Fixture::new("1.1.0").tar();
    let with_window = |log| {
        let mut encoder = zstd::Encoder::new(Vec::new(), 3).unwrap();
        encoder.window_log(log).unwrap();
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    };

    for archive in [above, single_segment, with_window(27)] {
        let error = refused(&archive);
        assert!(
            matches!(&error, InstallError::Archive(message) if message.contains("window")),
            "{error}"
        );
    }
    let sandbox = Sandbox::installed();
    sandbox.install_archive(&with_window(26)).unwrap();
    assert_eq!(sandbox.active(), "1.1.0");
}

/// An archive is one whole frame of the standard format.
#[test]
fn anything_but_one_whole_frame_is_refused() {
    let release = Fixture::new("1.1.0");
    let tar = release.tar();
    let archive = release.archive();
    let checked = encode(&tar, 1, true);
    let mut wrong_checksum = checked.clone();
    *wrong_checksum.last_mut().unwrap() ^= 1;
    // Every member in one frame, the end of the tar file in another.
    let (members, end) = tar.split_at(tar.len() - 1024);
    // A frame that a decoder passes over.
    let skippable = [&[0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0][..], b"skip"].concat();
    // The magic number of the format of zstd 0.7.
    let legacy = [&[0x27, 0xb5, 0x2f, 0xfd][..], &archive[4..]].concat();
    for (message, bytes) in [
        (
            "after the zstd frame",
            [compress(members), compress(end)].concat(),
        ),
        (
            "after the zstd frame",
            [archive.clone(), skippable.clone()].concat(),
        ),
        ("not a zstd frame", [skippable, archive.clone()].concat()),
        ("not a zstd frame", legacy),
        ("zstd", archive[..5].to_vec()),
        ("zstd", archive[..archive.len() - 1].to_vec()),
        // All the data is there, the checksum is not whole.
        ("zstd", checked[..checked.len() - 1].to_vec()),
        ("checksum", wrong_checksum),
    ] {
        let error = refused(&bytes);
        assert!(
            matches!(&error, InstallError::Archive(found) if found.contains(message)),
            "{message}: {error}"
        );
    }
}

// ---- Rehearsal of a release -------------------------------------------------

/// `archive` as the release `version`: the same members under another name.
fn renamed(archive: &[u8], version: &str) -> Vec<u8> {
    let tar = zstd::decode_all(archive).unwrap();
    let mut entries = Vec::new();
    for entry in tar::Archive::new(tar.as_slice()).entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if path == MANIFEST {
            let mut manifest: Value = serde_json::from_slice(&data).unwrap();
            manifest["version"] = json!(version);
            manifest["tag"] = json!(format!("fkb-{version}"));
            data = serde_json::to_vec(&manifest).unwrap();
        }
        entries.push(file(&path, &data));
    }
    compress(&tar_of(&entries))
}

/// Install `archive`, install it again as the next patch release, and move
/// between the two. `image_root` is what the build read from its image.
fn rehearse(archive: &[u8], image_root: Option<&str>) {
    let sandbox = Sandbox::new();
    let (path, sha256) = sandbox.download("built.tar.zst", archive);
    let built = InstallRequest {
        image_root_sha256: image_root,
        ..request(&path, &sha256)
    };
    let report = sandbox.store.install(&built).unwrap();
    assert_eq!(report.outcome, Outcome::Installed);
    let first = report.release.version;
    assert_eq!(sandbox.active(), first);

    let (series, patch) = first.rsplit_once('.').unwrap();
    let second = format!("{series}.{}", patch.parse::<u64>().unwrap() + 1);
    let report = sandbox.install_archive(&renamed(archive, &second)).unwrap();
    assert_eq!(report.outcome, Outcome::Installed);
    assert_eq!(sandbox.active(), second);
    assert_eq!(sandbox.previous().as_ref(), Some(&first));

    assert_eq!(sandbox.store.rollback(TARGET).unwrap().version, first);
    assert_eq!(sandbox.active(), first);
    let activated = sandbox.store.activate(TARGET, &second).unwrap();
    assert_eq!(activated.version, second);
    assert_eq!(sandbox.active(), second);
    assert_eq!(sandbox.store.rollback(TARGET).unwrap().version, first);
    assert_eq!(sandbox.active(), first);
}

#[test]
fn the_rehearsal_passes_a_release_made_here() {
    let fixture = Fixture::new("1.0.0");
    let root = fixture.manifest["image"]["root_sha256"].as_str().unwrap();
    rehearse(&fixture.archive(), Some(root));
}

#[test]
#[should_panic(expected = "PinMismatch")]
fn the_rehearsal_refuses_another_image_than_the_build_read() {
    rehearse(&Fixture::new("1.0.0").archive(), Some(&"0".repeat(64)));
}

/// What `fkb-release.yml` runs on the archive that it has just built.
#[test]
#[ignore = "needs a built release archive in FKB_RELEASE_ARCHIVE"]
fn a_built_release_installs_activates_and_rolls_back() {
    let path = std::env::var_os("FKB_RELEASE_ARCHIVE").expect("FKB_RELEASE_ARCHIVE is not set");
    let root = std::env::var("FKB_RELEASE_ROOT").ok();
    rehearse(&fs::read(path).unwrap(), root.as_deref());
}
