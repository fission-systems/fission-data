//! Source archives are untrusted input: what is read or unpacked from them.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use fission_data::archive::{read_files, unpack, Limits};
use flate2::write::GzEncoder;
use flate2::Compression;
use tar::EntryType;

/// One member of a test archive.
struct Member<'a> {
    name: &'a str,
    kind: EntryType,
    data: &'a [u8],
    link: &'a str,
    mode: u32,
    mtime: u64,
}

fn file<'a>(name: &'a str, data: &'a [u8]) -> Member<'a> {
    Member {
        name,
        kind: EntryType::Regular,
        data,
        link: "",
        mode: 0o644,
        mtime: 1_000_000,
    }
}

fn member(name: &str, kind: EntryType) -> Member<'_> {
    Member {
        name,
        kind,
        data: b"",
        link: "",
        mode: 0o755,
        mtime: 1_000_000,
    }
}

fn link<'a>(name: &'a str, kind: EntryType, target: &'a str) -> Member<'a> {
    Member {
        link: target,
        ..member(name, kind)
    }
}

/// An uncompressed tar of `members`. Names are stored as given, also those
/// that the `tar` crate would refuse to write.
fn tar_of(members: &[Member]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for entry in members {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry.kind);
        header.set_size(entry.data.len() as u64);
        header.set_mode(entry.mode);
        header.set_mtime(entry.mtime);
        header.as_old_mut().name[..entry.name.len()].copy_from_slice(entry.name.as_bytes());
        header.as_old_mut().linkname[..entry.link.len()].copy_from_slice(entry.link.as_bytes());
        header.set_cksum();
        archive.append(&header, entry.data).unwrap();
    }
    archive.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn archive(members: &[Member]) -> Vec<u8> {
    gzip(&tar_of(members))
}

fn listing(directory: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return found;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            found.extend(
                listing(&entry.path())
                    .into_iter()
                    .map(|below| format!("{name}/{below}")),
            );
        }
        found.push(name);
    }
    found.sort();
    found
}

/// Why `data` cannot be unpacked; asserts that nothing was written.
fn rejection(data: &[u8], limits: Limits) -> String {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("out");
    let error = unpack(data, "root-1.0", &destination, limits).unwrap_err();
    assert_eq!(listing(directory.path()), Vec::<String>::new(), "{error}");
    error.message
}

#[test]
fn files_are_unpacked_with_their_mode_and_time() {
    let data = archive(&[
        member("root-1.0/", EntryType::Directory),
        Member {
            mode: 0o4755,
            ..file("root-1.0/configure", b"#!/bin/sh\n")
        },
        file("root-1.0/sub/a.c", b"int a;\n"),
        member("root-1.0/empty/", EntryType::Directory),
    ]);
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("out");

    let root = unpack(&data, "root-1.0", &destination, Limits::default()).unwrap();

    assert_eq!(root, destination.join("root-1.0"));
    assert_eq!(listing(&root), ["configure", "empty", "sub", "sub/a.c"]);
    assert_eq!(fs::read(root.join("sub/a.c")).unwrap(), b"int a;\n");
    let configure = fs::metadata(root.join("configure")).unwrap();
    assert_eq!(
        configure.modified().unwrap(),
        UNIX_EPOCH + Duration::from_secs(1_000_000)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // The set-user-ID bit of the archive is dropped.
        assert_eq!(configure.permissions().mode() & 0o7777, 0o755);
    }
}

#[test]
fn unsafe_members_are_rejected_before_anything_is_written() {
    let good = || file("root-1.0/good", b"g");
    for (bad, message) in [
        (
            file("/etc/passwd", b"x"),
            "unsafe archive member '/etc/passwd'",
        ),
        (
            file("root-1.0/../../escape", b"x"),
            "unsafe archive member 'root-1.0/../../escape'",
        ),
        (file("..", b"x"), "unsafe archive member '..'"),
        (
            file("other/a", b"x"),
            "archive member 'other/a' is outside 'root-1.0'",
        ),
        (
            file("root-1.0x", b"x"),
            "archive member 'root-1.0x' is outside 'root-1.0'",
        ),
        (
            link("root-1.0/up", EntryType::Symlink, "../.."),
            "archive link not allowed: 'root-1.0/up'",
        ),
        (
            link("root-1.0/hard", EntryType::Link, "/etc/passwd"),
            "archive link not allowed: 'root-1.0/hard'",
        ),
        (
            member("root-1.0/pipe", EntryType::Fifo),
            "archive member of unsupported type: 'root-1.0/pipe'",
        ),
        (
            member("root-1.0/tty", EntryType::Char),
            "archive member of unsupported type: 'root-1.0/tty'",
        ),
    ] {
        let data = archive(&[good(), bad]);
        assert_eq!(rejection(&data, Limits::default()), message);
    }
}

#[test]
fn a_time_the_system_cannot_hold_is_rejected_before_anything_is_written() {
    let data = archive(&[
        file("root-1.0/good", b"g"),
        Member {
            mtime: u64::MAX,
            ..file("root-1.0/late", b"l")
        },
    ]);
    assert_eq!(
        rejection(&data, Limits::default()),
        "archive member 'root-1.0/late' has a modification time out of range"
    );
}

#[test]
fn a_name_used_for_a_file_and_a_directory_is_rejected_before_anything_is_written() {
    let taken = || file("root-1.0/a", b"a");
    for members in [
        [taken(), file("root-1.0/a/b", b"b")],
        [file("root-1.0/a/b", b"b"), taken()],
        [taken(), member("root-1.0/a/", EntryType::Directory)],
        [member("root-1.0/a/", EntryType::Directory), taken()],
        [taken(), file("root-1.0/./a//b", b"b")],
    ] {
        assert_eq!(
            rejection(&archive(&members), Limits::default()),
            "archive member 'root-1.0/a' is both a file and a directory"
        );
    }
    // The root directory itself is no exception.
    let data = archive(&[file("root-1.0", b"r"), file("root-1.0/a", b"a")]);
    assert_eq!(
        rejection(&data, Limits::default()),
        "archive member 'root-1.0' is both a file and a directory"
    );
    // The same file twice is what `tar` allows: the last one wins.
    let data = archive(&[taken(), file("root-1.0/a", b"b")]);
    let directory = tempfile::tempdir().unwrap();
    let root = unpack(&data, "root-1.0", directory.path(), Limits::default()).unwrap();
    assert_eq!(fs::read(root.join("a")).unwrap(), b"b");
}

#[test]
fn a_name_with_a_nul_byte_is_rejected_before_anything_is_written() {
    // Only an extended header can carry one.
    let data = archive(&[
        file("root-1.0/good", b"g"),
        Member {
            data: b"21 path=root-1.0/a\0b\n",
            ..member("PaxHeader", EntryType::XHeader)
        },
        file("root-1.0/plain", b"p"),
    ]);
    assert_eq!(
        rejection(&data, Limits::default()),
        "unsafe archive member 'root-1.0/a\\x00b'"
    );
}

#[test]
fn an_archive_without_the_root_directory_is_rejected() {
    for members in [vec![], vec![file("root-1.0", b"a file, not a directory")]] {
        assert_eq!(
            rejection(&archive(&members), Limits::default()),
            "extracted archive has no root 'root-1.0'"
        );
    }
}

#[test]
fn the_destination_must_be_empty() {
    let data = archive(&[file("root-1.0/a", b"a")]);
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("kept"), b"k").unwrap();

    let error = unpack(&data, "root-1.0", directory.path(), Limits::default()).unwrap_err();

    assert!(
        error.message.ends_with(": not an empty directory"),
        "{error}"
    );
    assert_eq!(listing(directory.path()), ["kept"]);
}

#[test]
fn size_limits_are_enforced() {
    let members = Limits {
        members: 2,
        ..Limits::default()
    };
    let data = archive(&[
        file("root-1.0/a", b"a"),
        file("root-1.0/b", b"b"),
        file("root-1.0/c", b"c"),
    ]);
    assert_eq!(rejection(&data, members), "archive has more than 2 members");
    assert_eq!(
        read_files(&data, "root-1.0/", members).unwrap_err().message,
        "archive has more than 2 members"
    );

    // Highly compressible content: a few kilobytes on disk.
    let large = vec![0; 1 << 20];
    let limits = Limits {
        bytes: 64 * 1024,
        ..Limits::default()
    };
    let message = "archive expands beyond 65536 bytes";
    for name in ["root-1.0/zeros", "elsewhere/zeros"] {
        let data = archive(&[file("root-1.0/a", b"a"), file(name, &large)]);
        // The bytes of members that are not kept count too.
        assert_eq!(
            read_files(&data, "root-1.0/", limits).unwrap_err().message,
            message
        );
    }
    let data = archive(&[file("root-1.0/zeros", &large)]);
    assert_eq!(rejection(&data, limits), message);
}

#[test]
fn truncated_archives_are_rejected() {
    let content = vec![b'x'; 4096];
    let members = [file("root-1.0/a", &content), file("root-1.0/b", &content)];
    let whole = tar_of(&members);
    let compressed = gzip(&whole);
    for data in [
        // The download stopped: the gzip stream ends early.
        compressed[..compressed.len() / 2].to_vec(),
        // A complete gzip stream around a tar that stops within a member.
        gzip(&whole[..512 + 100]),
        gzip(&whole[..512 + 4096 + 512 + 100]),
    ] {
        let message = rejection(&data, Limits::default());
        assert!(message.starts_with("broken source archive: "), "{message}");
        assert!(read_files(&data, "root-1.0/", Limits::default()).is_err());
    }
}

#[test]
fn global_extension_headers_are_passed_over() {
    let data = archive(&[
        Member {
            data: b"18 comment=abcdef\n",
            ..member("pax_global_header", EntryType::XGlobalHeader)
        },
        file("root-1.0/a", b"a"),
    ]);
    let directory = tempfile::tempdir().unwrap();

    let root = unpack(&data, "root-1.0", directory.path(), Limits::default()).unwrap();

    assert_eq!(listing(&root), ["a"]);
}

#[test]
fn reading_keeps_the_regular_files_below_the_root() {
    let data = archive(&[
        member("root-1.0/", EntryType::Directory),
        file("root-1.0/a.h", b"h"),
        file("root-1.0/sub/b.c", b"c"),
        link("root-1.0/link", EntryType::Symlink, "a.h"),
        file("outside/c", b"c"),
    ]);

    let files = read_files(&data, "root-1.0/", Limits::default()).unwrap();

    let names: Vec<&str> = files.keys().map(String::as_str).collect();
    assert_eq!(names, ["a.h", "sub/b.c"]);
    assert_eq!(files["sub/b.c"], b"c");
    for name in ["/a", "root-1.0/../a"] {
        assert_eq!(
            read_files(
                &archive(&[file(name, b"a")]),
                "root-1.0/",
                Limits::default()
            )
            .unwrap_err()
            .message,
            format!("unsafe archive member '{name}'")
        );
    }
}
