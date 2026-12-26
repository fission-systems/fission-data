//! `cargo xtask fetch-sources` over real connections to a local server.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;

use fission_data::fpk::sha256_hex;

const NAME: &str = "pinned-1.0.tar.gz";
const PINNED: &[u8] = b"the pinned archive bytes";

/// Answers one connection with each of `responses` and reports the request
/// heads it saw.
fn serve(responses: Vec<Vec<u8>>) -> (u16, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            sender.send(head).unwrap();
            stream.write_all(&response).unwrap();
        }
    });
    (port, receiver)
}

/// A response that announces `length` bytes and sends `body`.
fn response(status: &str, length: usize, body: &[u8]) -> Vec<u8> {
    let mut response =
        format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(body);
    response
}

fn ok(body: &[u8]) -> Vec<u8> {
    response("200 OK", body.len(), body)
}

fn repository(port: u16) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("catalog")).unwrap();
    fs::write(
        directory.path().join("catalog/sources.toml"),
        format!(
            "schema_version = 1\n\n[[source]]\nid = \"pinned\"\nkind = \"source-archive\"\n\
             archive_url = \"http://127.0.0.1:{port}/releases/{NAME}\"\n\
             archive_sha256 = \"{}\"\narchive_bytes = {}\n",
            sha256_hex(PINNED),
            PINNED.len()
        ),
    )
    .unwrap();
    directory
}

fn fetch(root: &Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args(["fetch-sources", "--source-kind", "source-archive", "--root"])
        .arg(root)
        .arg("--dest")
        .arg(root.join("inputs"));
    // A proxy of the environment must not take requests to this machine.
    for name in ["http_proxy", "https_proxy", "all_proxy"] {
        command.env_remove(name).env_remove(name.to_uppercase());
    }
    command.output().unwrap()
}

fn text(data: &[u8]) -> &str {
    std::str::from_utf8(data).unwrap()
}

#[test]
fn an_archive_is_fetched_over_http_and_then_from_the_cache() {
    let (port, requests) = serve(vec![ok(PINNED)]);
    let repo = repository(port);
    let root = repo.path().canonicalize().unwrap();
    let done = format!(
        "ok: 1 source archive(s) fetched and verified in {}\n",
        root.join("inputs").display()
    );

    let output = fetch(&root);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!(
            "downloading {NAME} ({} bytes)\nfetched {NAME}\n{done}",
            PINNED.len()
        )
    );
    assert_eq!(fs::read(root.join("inputs").join(NAME)).unwrap(), PINNED);
    let head = requests.recv().unwrap().to_ascii_lowercase();
    assert!(
        head.starts_with(&format!("get /releases/{NAME} http/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nuser-agent: fission-data-fetch/1\r\n"),
        "{head}"
    );
    // The body is stored as sent, so no encoding is asked for.
    assert!(!head.contains("gzip"), "{head}");

    let output = fetch(&root);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("cached {NAME}\nfetched {NAME}\n{done}")
    );
}

#[test]
fn wrong_bytes_fail_the_command() {
    let (port, _requests) = serve(vec![ok(b"the pinned archive bytez")]);
    let repo = repository(port);

    let output = fetch(repo.path());

    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).starts_with(&format!("error: {NAME}: sha256 ")),
        "{}",
        text(&output.stderr)
    );
    assert!(!repo.path().join("inputs").join(NAME).exists());
}

#[test]
fn a_connection_closed_early_is_tried_again() {
    let cut_off = response("200 OK", PINNED.len(), b"the pinned");
    let (port, requests) = serve(vec![cut_off, ok(PINNED)]);
    let repo = repository(port);

    let output = fetch(repo.path());

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(requests.iter().count(), 2);
    assert_eq!(
        fs::read(repo.path().join("inputs").join(NAME)).unwrap(),
        PINNED
    );
}
