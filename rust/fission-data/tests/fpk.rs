//! The FPK1 container format.

use fission_data::error::Kind;
use fission_data::fpk::{compress, inspect_bytes, pack_records, read_zlib_row_records, sha256_hex};

/// One stored (not compressed) record named `k`.
fn minimal_fpk(payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap().to_le_bytes();
    let mut index = 1_u32.to_le_bytes().to_vec();
    index.extend_from_slice(b"k");
    index.extend_from_slice(&72_u64.to_le_bytes());
    index.extend_from_slice(&length);
    index.extend_from_slice(&length);

    let mut data = b"FPK1".to_vec();
    data.extend_from_slice(&1_u16.to_le_bytes()); // kind
    data.extend_from_slice(&1_u16.to_le_bytes()); // codec: zlib and row
    for field in [1, 1, 72 + payload.len(), index.len()] {
        data.extend_from_slice(&u64::try_from(field).unwrap().to_le_bytes());
    }
    let digest = sha256_hex(payload);
    data.extend(
        (0..32).map(|byte| u8::from_str_radix(&digest[2 * byte..2 * byte + 2], 16).unwrap()),
    );
    assert_eq!(data.len(), 72);
    data.extend_from_slice(payload);
    data.extend_from_slice(&index);
    data
}

fn rejection(data: &[u8]) -> String {
    let error = inspect_bytes(data).unwrap_err();
    assert_eq!(error.kind, Kind::Fpk, "{error}");
    error.to_string()
}

#[test]
fn a_minimal_file_is_accepted() {
    let info = inspect_bytes(&minimal_fpk(b"hello")).unwrap();
    assert_eq!(info.record_count, 1);
    assert_eq!(info.block_count, 1);
    assert_eq!(info.payload_sha256, sha256_hex(b"hello"));
}

#[test]
fn a_tampered_payload_is_rejected() {
    let mut data = minimal_fpk(b"hello");
    data[72] ^= 0x01;
    assert!(rejection(&data).contains("payload"));
}

#[test]
fn a_bad_magic_is_rejected() {
    let mut data = b"FPK0".to_vec();
    data.resize(72, 0);
    assert!(rejection(&data).contains("magic"));
}

#[test]
fn packed_records_read_back_sorted_by_key() {
    let records = ["alpha|{\"n\":1}", "beta|{\"n\":2}", "alpha|{\"n\":3}"].map(str::to_owned);
    let image = pack_records(&records, 20);
    let info = inspect_bytes(&image).unwrap();
    assert_eq!(info.kind, 20);
    assert_eq!(info.record_count, 3);
    assert_eq!(
        read_zlib_row_records(&image).unwrap(),
        ["alpha|{\"n\":1}", "alpha|{\"n\":3}", "beta|{\"n\":2}"]
    );
}

/// The committed packs are what packing their own records produces, so the
/// compressor agrees byte for byte with the one that wrote them.
#[test]
fn committed_packs_are_reproduced() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/functions.fpk"
    );
    let committed = std::fs::read(path).unwrap();
    let records = read_zlib_row_records(&committed).unwrap();
    let kind = inspect_bytes(&committed).unwrap().kind;
    assert!(pack_records(&records, kind) == committed);
}

/// Committed packs were compressed by zlib at level 9. Other compressors,
/// including the zlib-ng family and the Rust ones, pick different matches, so
/// these digests (made with Python's `zlib.compress(data, 9)`) pin the output
/// on inputs larger and more varied than the committed data.
#[test]
fn compression_is_that_of_zlib_at_level_9() {
    for (length, alphabet, seed, expected) in [
        (
            0,
            256,
            1,
            "b171e283c6145acf2b923098dbbc40ffc39b4f1db0212928f9869747376c4ac8",
        ),
        (
            1,
            256,
            2,
            "2ed4a16e21455aac4bbc45a7b35d60f7d9557576e8a67a6217ceb94df279a831",
        ),
        (
            70_000,
            4,
            3,
            "a78869b28749ee5350023f04c022f7edfc5d9fd430607f606b16d3e849b9357e",
        ),
        (
            200_000,
            256,
            4,
            "691a33dc5ff86cffc0e838c8718fe90d2c35de0cf6e656438d3506d5f1191407",
        ),
        (
            300_000,
            16,
            5,
            "311237b1919373812ff1c81ad1fe49d039555d78e8bc3e9171eef63464a1f930",
        ),
        (
            120_000,
            2,
            6,
            "1ac078a079944270e0151c6b16d19e4dff11929545ed72927a03b1d31f902d16",
        ),
    ] {
        let mut state: u64 = seed;
        let data: Vec<u8> = (0..length)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                ((state >> 32) % alphabet) as u8
            })
            .collect();
        assert_eq!(
            sha256_hex(&compress(&data)),
            expected,
            "{length} bytes over {alphabet} symbols, seed {seed}"
        );
    }
}
