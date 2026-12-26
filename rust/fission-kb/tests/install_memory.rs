//! What the installer's decoder allocates does not follow what an archive says.
//! A test binary of its own, so that the peak it reads is its own.
#![cfg(all(feature = "install", any(unix, windows)))]

use std::fs;

use fission_kb::canonical::sha256_hex;
use fission_kb::install::{InstallError, InstallRequest, Limits, Store};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

/// The header of a block: whether it is the last one, its type and its size.
fn block_header(last: bool, kind: u32, size: usize) -> [u8; 3] {
    let size = u32::try_from(size).unwrap();
    let [first, second, third, _] = (u32::from(last) | (kind << 1) | (size << 3)).to_le_bytes();
    [first, second, third]
}

/// A frame with a window of 128 KiB: a raw block of 8 zeros, then a compressed
/// block of `sequences` sequences without literals, each of which copies 65539
/// bytes. A block may hold 128 KiB when decoded, so one sequence is allowed and
/// two are not; 16384 of them are 1 GiB in a block of 32 KiB.
fn expanding_frame(sequences: u16) -> Vec<u8> {
    // Magic number, no checksum or content size, window descriptor.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 7 << 3];
    frame.extend_from_slice(&block_header(false, 0, 8));
    frame.extend_from_slice(&[0; 8]);

    // No literals.
    let mut block = vec![0x00];
    let [high, low] = sequences.to_be_bytes();
    if sequences < 128 {
        block.push(low);
    } else {
        block.extend_from_slice(&[high + 128, low]);
    }
    // Every code is one repeated byte: literal length 0, offset code 0 (a
    // repeated offset) and match length code 52 (65539 and 16 more bits).
    block.extend_from_slice(&[0x54, 0, 0, 52]);
    // The 16 bits of each match length, then the mark of the end of the bits.
    block.resize(block.len() + 2 * usize::from(sequences), 0);
    block.push(0x01);

    frame.extend_from_slice(&block_header(true, 2, block.len()));
    frame.extend_from_slice(&block);
    frame
}

/// Install `archive`, pinned to its own digest, into an empty store.
fn refused(archive: &[u8]) -> InstallError {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("runtime.tar.zst");
    fs::write(&path, archive).unwrap();
    let store = Store::new(directory.path().join("store")).with_limits(Limits {
        max_unpacked_bytes: 8 * MIB,
        ..Limits::default()
    });
    let error = store
        .install(&InstallRequest {
            archive: &path,
            archive_sha256: &sha256_hex(archive),
            target: "linux-x86_64",
            version: None,
            image_root_sha256: None,
        })
        .unwrap_err();
    let status = store.status("linux-x86_64").unwrap();
    assert!(status.installed.is_empty());
    assert!(!directory.path().join("store/linux-x86_64/staging").exists());
    error
}

/// The peak size of this process's address space, which Linux tells.
fn peak_memory() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmPeak:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

/// RUSTSEC-2026-0344: a decoder that does not bound what a block expands to
/// holds all of it before the installer sees a byte.
#[test]
fn a_block_that_expands_without_bound_is_refused_in_bounded_memory() {
    // One copy fits in a block: the frame is well formed and gets past the
    // decoder, to be refused for what it holds.
    let error = refused(&expanding_frame(1));
    assert!(
        matches!(&error, InstallError::MissingMember(path) if path == "fission-kb.json"),
        "{error}"
    );

    let before = peak_memory();
    let error = refused(&expanding_frame(16 * 1024));
    assert!(
        matches!(&error, InstallError::Archive(message) if message.starts_with("zstd:")),
        "{error}"
    );
    if cfg!(target_os = "linux") {
        let grown = peak_memory().unwrap() - before.unwrap();
        assert!(grown < 256 * MIB, "the peak grew by {} MiB", grown / MIB);
    }
}
