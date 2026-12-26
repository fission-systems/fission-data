//! Fetching the pinned source archives, against a scripted network.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::sources::{fetch_sources, Request, Transport};

const URL: &str = "https://example.invalid/releases/pinned-1.0.tar.gz";
const NAME: &str = "pinned-1.0.tar.gz";
const PINNED: &[u8] = b"the pinned archive bytes";

/// What the next request gets.
enum Response {
    Body(&'static [u8]),
    /// The connection ends before the announced length.
    CutOff(&'static [u8]),
    Refused,
}

/// Reads `data` and then fails as a closed connection does.
struct CutOff(io::Cursor<&'static [u8]>);

impl Read for CutOff {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Peer disconnected",
            )),
            count => Ok(count),
        }
    }
}

#[derive(Default)]
struct Script {
    responses: VecDeque<Response>,
    requests: Vec<String>,
    pauses: Vec<u64>,
}

impl Transport for Script {
    fn open(&mut self, url: &str) -> io::Result<Box<dyn Read>> {
        self.requests.push(url.to_owned());
        match self.responses.pop_front().expect("an unexpected request") {
            Response::Body(data) => Ok(Box::new(io::Cursor::new(data))),
            Response::CutOff(data) => Ok(Box::new(CutOff(io::Cursor::new(data)))),
            Response::Refused => Err(io::Error::other("connection refused")),
        }
    }

    fn pause(&mut self, duration: Duration) {
        self.pauses.push(duration.as_secs());
    }
}

struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        fixture.sources(&source("pinned", "source-archive", URL));
        fixture
    }

    fn sources(&self, text: &str) {
        let catalog = self.directory.path().join("catalog");
        fs::create_dir_all(&catalog).unwrap();
        fs::write(
            catalog.join("sources.toml"),
            format!("schema_version = 1\n\n{text}"),
        )
        .unwrap();
    }

    fn path(&self, relative: &str) -> PathBuf {
        // The resolved form, which is what messages show.
        self.directory.path().canonicalize().unwrap().join(relative)
    }

    fn fetch(
        &self,
        cache: Option<&Path>,
        kinds: &[&str],
        script: &mut Script,
    ) -> (Result<()>, Vec<String>) {
        let kinds: Vec<String> = kinds.iter().map(|&kind| kind.to_owned()).collect();
        let dest = self.path("inputs");
        let mut lines = Vec::new();
        let outcome = fetch_sources(
            &Request {
                root: self.directory.path(),
                dest: &dest,
                cache,
                kinds: &kinds,
            },
            script,
            &mut |line| lines.push(line),
        );
        (outcome, lines)
    }

    fn run(&self, responses: impl IntoIterator<Item = Response>) -> (Script, Result<()>) {
        let mut script = Script {
            responses: responses.into_iter().collect(),
            ..Script::default()
        };
        let (outcome, _) = self.fetch(None, &[], &mut script);
        assert!(script.responses.is_empty(), "a request was not made");
        (script, outcome)
    }

    /// The names below the destination and its cache.
    fn files(&self) -> Vec<String> {
        let mut found = Vec::new();
        for directory in ["inputs", "inputs/.cache"] {
            let Ok(entries) = fs::read_dir(self.path(directory)) else {
                continue;
            };
            for entry in entries {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    let name = entry.file_name().into_string().unwrap();
                    found.push(format!("{directory}/{name}"));
                }
            }
        }
        found.sort();
        found
    }
}

fn source(id: &str, kind: &str, url: &str) -> String {
    format!(
        "[[source]]\nid = \"{id}\"\nkind = \"{kind}\"\narchive_url = \"{url}\"\n\
         archive_sha256 = \"{}\"\narchive_bytes = {}\n",
        sha256_hex(PINNED),
        PINNED.len()
    )
}

fn message(outcome: Result<()>) -> String {
    outcome.unwrap_err().message
}

#[test]
fn an_archive_is_downloaded_verified_and_then_served_from_the_cache() {
    let fixture = Fixture::new();
    let mut script = Script {
        responses: [Response::Body(PINNED)].into(),
        ..Script::default()
    };
    let done = format!(
        "ok: 1 source archive(s) fetched and verified in {}",
        fixture.path("inputs").display()
    );

    let (outcome, lines) = fixture.fetch(None, &[], &mut script);
    outcome.unwrap();
    assert_eq!(
        lines,
        [
            format!("downloading {NAME} ({} bytes)", PINNED.len()),
            format!("fetched {NAME}"),
            done.clone(),
        ]
    );
    assert_eq!(script.requests, [URL]);
    assert_eq!(
        fixture.files(),
        [format!("inputs/.cache/{NAME}"), format!("inputs/{NAME}")]
    );
    assert_eq!(fs::read(fixture.path("inputs").join(NAME)).unwrap(), PINNED);

    // No response is left: a request would fail the test.
    let (outcome, lines) = fixture.fetch(None, &[], &mut script);
    outcome.unwrap();
    assert_eq!(
        lines,
        [format!("cached {NAME}"), format!("fetched {NAME}"), done]
    );
}

#[test]
fn a_cached_file_that_does_not_match_is_downloaded_again() {
    let fixture = Fixture::new();
    fixture.run([Response::Body(PINNED)]).1.unwrap();
    let cached = fixture.path("inputs/.cache").join(NAME);
    for damaged in [&b"short"[..], b"the pinned archive bytez"] {
        fs::write(&cached, damaged).unwrap();
        fixture.run([Response::Body(PINNED)]).1.unwrap();
        assert_eq!(fs::read(&cached).unwrap(), PINNED);
    }
}

#[test]
fn a_tampered_download_is_rejected_and_not_kept() {
    let fixture = Fixture::new();
    let (script, outcome) = fixture.run([Response::Body(b"the pinned archive bytez")]);

    assert_eq!(
        message(outcome),
        format!(
            "{NAME}: sha256 {}, expected {}",
            sha256_hex(b"the pinned archive bytez"),
            sha256_hex(PINNED)
        )
    );
    // Wrong bytes of the right length are not a network failure.
    assert_eq!(script.pauses, Vec::<u64>::new());
    assert_eq!(fixture.files(), Vec::<String>::new());
}

#[test]
fn a_download_that_is_too_long_is_rejected() {
    let fixture = Fixture::new();
    let (_, outcome) = fixture.run([Response::Body(b"the pinned archive bytes and more")]);
    assert_eq!(message(outcome), format!("{NAME}: 33 bytes, expected 24"));
    assert_eq!(fixture.files(), Vec::<String>::new());
}

#[test]
fn a_truncated_download_is_tried_again() {
    for first in [
        Response::Body(b"the pinned"),
        Response::CutOff(b"the pinned"),
    ] {
        let fixture = Fixture::new();
        let (script, outcome) = fixture.run([first, Response::Body(PINNED)]);
        outcome.unwrap();
        assert_eq!(script.pauses, [2]);
    }

    let fixture = Fixture::new();
    let (script, outcome) =
        fixture.run(std::iter::repeat_with(|| Response::CutOff(b"the pinned")).take(4));
    assert_eq!(message(outcome), format!("{NAME}: 10 bytes, expected 24"));
    assert_eq!(script.pauses, [2, 4, 8]);
    assert_eq!(fixture.files(), Vec::<String>::new());
}

#[test]
fn a_failing_connection_is_tried_four_times() {
    let fixture = Fixture::new();
    let (script, outcome) = fixture.run(std::iter::repeat_with(|| Response::Refused).take(4));
    assert_eq!(
        message(outcome),
        format!("failed to download {URL}: connection refused")
    );
    assert_eq!(script.pauses, [2, 4, 8]);
    assert_eq!(fixture.files(), Vec::<String>::new());
}

#[test]
fn sources_are_selected_by_kind() {
    let fixture = Fixture::new();
    fixture.sources(
        &(source("tool", "git", "https://example.invalid/tool.git")
            + &source("pinned", "source-archive", URL)),
    );
    let mut script = Script {
        responses: [Response::Body(PINNED)].into(),
        ..Script::default()
    };
    let (outcome, lines) = fixture.fetch(None, &["source-archive"], &mut script);
    outcome.unwrap();
    assert!(lines
        .last()
        .unwrap()
        .starts_with("ok: 1 source archive(s) "));

    let (outcome, _) = fixture.fetch(None, &[], &mut Script::default());
    assert_eq!(message(outcome), "unknown source kind 'git'");

    let (outcome, lines) = fixture.fetch(None, &["absent"], &mut Script::default());
    outcome.unwrap();
    assert!(lines[0].starts_with("ok: 0 source archive(s) "));
}

#[test]
fn an_address_must_end_in_a_file_name() {
    let fixture = Fixture::new();
    for url in [
        "https://example.invalid/releases/",
        "https://example.invalid/releases/..",
        "https://example.invalid/releases/.",
        "https://example.invalid/a\\\\b",
    ] {
        fixture.sources(&source("pinned", "source-archive", url));
        let (outcome, _) = fixture.fetch(None, &[], &mut Script::default());
        let message = message(outcome);
        assert!(
            message.starts_with(
                "catalog/sources.toml: pinned: archive_url does not end in a file name: "
            ),
            "{message}"
        );
    }
}

#[test]
fn the_cache_must_not_be_the_destination() {
    let fixture = Fixture::new();
    let mut script = Script {
        responses: [Response::Body(PINNED)].into(),
        ..Script::default()
    };
    let dest = fixture.path("inputs");

    let (outcome, _) = fixture.fetch(Some(&dest), &[], &mut script);

    let target = dest.join(NAME);
    assert_eq!(
        message(outcome),
        format!("{0} and {0} are the same file", target.display())
    );
    assert_eq!(fs::read(target).unwrap(), PINNED);
}

/// A file outside the destination that no fetch may touch, and the two names
/// an unfinished archive gets.
fn victim_and_unfinished_names(fixture: &Fixture) -> (PathBuf, [PathBuf; 2]) {
    fs::create_dir_all(fixture.path("inputs/.cache")).unwrap();
    let victim = fixture.path("victim");
    fs::write(&victim, b"victim").unwrap();
    let unfinished = ["inputs/.cache", "inputs"]
        .map(|directory| fixture.path(directory).join(format!("{NAME}.part")));
    (victim, unfinished)
}

#[cfg(unix)]
#[test]
fn a_link_left_at_an_unfinished_name_is_not_written_through() {
    for received in [PINNED, b"the pinned archive bytez"] {
        let fixture = Fixture::new();
        let (victim, unfinished) = victim_and_unfinished_names(&fixture);
        for name in &unfinished {
            std::os::unix::fs::symlink(&victim, name).unwrap();
        }

        let (_, outcome) = fixture.run([Response::Body(received)]);

        assert_eq!(outcome.is_ok(), received == PINNED);
        assert_eq!(fs::read(&victim).unwrap(), b"victim");
        for name in [fixture.path("inputs/.cache"), fixture.path("inputs")] {
            if let Ok(metadata) = fs::symlink_metadata(name.join(NAME)) {
                assert!(metadata.is_file(), "a link was published");
            }
        }
    }
}

#[test]
fn a_hard_link_at_an_unfinished_name_does_not_damage_what_it_links_to() {
    let fixture = Fixture::new();
    let (_, [_, unfinished]) = victim_and_unfinished_names(&fixture);
    let cached = fixture.path("inputs/.cache").join(NAME);
    fs::write(&cached, PINNED).unwrap();
    fs::hard_link(&cached, &unfinished).unwrap();

    fixture.run([]).1.unwrap();

    assert_eq!(fs::read(&cached).unwrap(), PINNED);
    assert_eq!(fs::read(fixture.path("inputs").join(NAME)).unwrap(), PINNED);
}

#[test]
fn files_left_by_an_interrupted_run_are_replaced() {
    let fixture = Fixture::new();
    let (_, unfinished) = victim_and_unfinished_names(&fixture);
    for name in &unfinished {
        fs::write(name, b"left over").unwrap();
    }

    fixture.run([Response::Body(PINNED)]).1.unwrap();

    assert_eq!(
        fixture.files(),
        [format!("inputs/.cache/{NAME}"), format!("inputs/{NAME}")]
    );
}
