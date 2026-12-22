//! The FPK3 reader's verification contract (FPK3 spec, sections 8 and 17):
//! what open reads, when pages are verified, and how corruption surfaces.
#![cfg(feature = "writer")]

use std::path::PathBuf;
use std::sync::OnceLock;

use fission_kb::fpk3::deep::{validate_deep, Fpk3Error};
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions, ValidationState, VerificationMode};
use fission_kb::fpk3::writer::{write_generation, WriterOptions};
use fission_kb::resolver::{FunctionFingerprint, KnowledgeResolver};
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_kb::Error;

const META: u16 = 1;
const PAGE_DIGESTS: u16 = 2;
const STRINGS: u16 = 10;
const ENTITIES: u16 = 20;
const PAYLOADS: u16 = 50;
const COLD_RECORDS: u16 = 60;

fn zlib_generation() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

/// The zlib image at 4 KiB pages, built once, and its root.
fn image() -> &'static (Vec<u8>, [u8; 32]) {
    static IMAGE: OnceLock<(Vec<u8>, [u8; 32])> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let options = WriterOptions {
            page_size: 4096,
            cold_block_target: 4096,
            payload_block_target: 4096,
        };
        let written = write_generation(&zlib_generation(), &options).unwrap();
        let root = validate_deep(&written.bytes, &Default::default())
            .unwrap()
            .root_sha256;
        (written.bytes, root)
    })
}

fn segment(bytes: &[u8], segment_type: u16) -> (usize, usize, u64) {
    let report = validate_deep(bytes, &Default::default()).unwrap();
    let segment = report
        .segments
        .iter()
        .find(|segment| segment.segment_type == segment_type)
        .unwrap();
    (
        usize::try_from(segment.offset).unwrap(),
        usize::try_from(segment.stored_len).unwrap(),
        segment.page_count,
    )
}

fn pinned() -> OpenOptions {
    OpenOptions::with_expected_root(image().1)
}

fn context() -> ConsumerContext {
    ConsumerContext::new(
        "c",
        TargetContext {
            architecture: "x86_64".to_owned(),
            os: "linux".to_owned(),
            binary_format: "elf".to_owned(),
            endianness: "little".to_owned(),
            pointer_width: 64,
            data_model: "LP64".to_owned(),
            abi_ref: "abi:sysv-amd64".to_owned(),
        },
    )
}

fn temporary_file(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "fission-kb-fpk3-reader-{name}-{}.fpk3",
        std::process::id()
    ));
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn lazy_open_reads_only_meta_strings_and_the_payload_header() {
    let (bytes, _) = image();
    let report = validate_deep(bytes, &Default::default()).unwrap();
    // Corrupt every page that open has no reason to read. `PAGE_DIGESTS` is
    // checked as a whole against the header, so it stays intact.
    let mut corrupt = bytes.clone();
    let mut readable_pages = 0;
    for segment in &report.segments {
        let skip_pages = match segment.segment_type {
            META | STRINGS => {
                readable_pages += segment.page_count;
                segment.page_count
            }
            PAGE_DIGESTS => u64::MAX,
            PAYLOADS => {
                readable_pages += 1;
                1
            }
            _ => 0,
        };
        for page in skip_pages.min(segment.page_count)..segment.page_count {
            let at = usize::try_from(segment.offset + page * 4096).unwrap();
            corrupt[at] ^= 0xff;
        }
    }
    let reader = Fpk3Reader::from_bytes(corrupt, &pinned()).unwrap();
    assert_eq!(
        reader.validation_state(),
        ValidationState::ReleaseAuthenticated
    );
    assert!(reader.page_verifications() <= readable_pages);
    assert_eq!(reader.entity_count(), 1764);
    assert_eq!(reader.root_sha256(), image().1);
}

#[test]
fn a_root_other_than_the_pinned_one_is_rejected() {
    let (bytes, root) = image();
    let mut other = *root;
    other[0] ^= 1;
    let error =
        Fpk3Reader::from_bytes(bytes.clone(), &OpenOptions::with_expected_root(other)).unwrap_err();
    assert!(matches!(error, Fpk3Error::RootMismatch { .. }), "{error}");
}

#[test]
fn an_expected_root_that_is_not_a_digest_is_rejected_as_such() {
    let error = OpenOptions::with_expected_root_hex(&"A".repeat(64)).unwrap_err();
    assert!(
        matches!(error, Fpk3Error::InvalidExpectedRoot { .. }),
        "{error}"
    );
}

#[test]
fn readers_can_be_shared_between_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Fpk3Reader>();
    assert_send_sync::<KnowledgeResolver>();
}

#[test]
fn a_corrupt_hot_page_fails_the_queries_that_read_it_and_never_returns_its_bytes() {
    let (bytes, _) = image();
    let (offset, _, pages) = segment(bytes, ENTITIES);
    let mut corrupt = bytes.clone();
    for page in 0..usize::try_from(pages).unwrap() {
        corrupt[offset + page * 4096 + 1] ^= 0xff;
    }

    // `Lazy` opens without touching ENTITIES; the first query that reads one
    // of its pages gets a typed error instead of the page's bytes.
    let reader = Fpk3Reader::from_bytes(corrupt.clone(), &pinned()).unwrap();
    let resolver = KnowledgeResolver::from_fpk3(reader);
    let error = resolver.resolve_type("z_stream", &context()).unwrap_err();
    assert!(
        matches!(error, Error::Fpk3(Fpk3Error::PageDigestMismatch { .. })),
        "{error}"
    );

    // `Full` and an unpinned (`Deep`) open reject the image up front.
    let full = OpenOptions {
        mode: VerificationMode::Full,
        ..pinned()
    };
    for options in [full, OpenOptions::default()] {
        let error = Fpk3Reader::from_bytes(corrupt.clone(), &options).unwrap_err();
        assert!(
            matches!(error, Fpk3Error::PageDigestMismatch { .. }),
            "{error}"
        );
    }
}

#[test]
fn queries_never_read_cold_records() {
    let (bytes, _) = image();
    let (offset, len, _) = segment(bytes, COLD_RECORDS);
    let mut corrupt = bytes.clone();
    for byte in &mut corrupt[offset..offset + len] {
        *byte = !*byte;
    }
    let full = OpenOptions {
        mode: VerificationMode::Full,
        ..pinned()
    };
    assert!(Fpk3Reader::from_bytes(corrupt.clone(), &full).is_err());

    let resolver =
        KnowledgeResolver::from_fpk3(Fpk3Reader::from_bytes(corrupt, &pinned()).unwrap());
    let context = context();
    assert!(!resolver.resolve_aggregates(&context).unwrap().is_empty());
    assert!(resolver
        .resolve_semantics("deflateEnd", &context)
        .unwrap()
        .is_some());
    assert!(resolver
        .library_membership("crc32", &context)
        .unwrap()
        .is_some());
}

#[test]
fn function_and_type_queries_read_no_payloads() {
    let entities =
        std::fs::read_to_string(zlib_generation().join("generation-entities.jsonl")).unwrap();
    let code_sha256 = entities
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find_map(|record| Some(record["payload"]["code_sha256"].as_str()?.to_owned()))
        .unwrap();
    let fingerprint = FunctionFingerprint {
        code_sha256: Some(code_sha256),
        ..Default::default()
    };
    let (bytes, _) = image();
    let intact =
        KnowledgeResolver::from_fpk3(Fpk3Reader::from_bytes(bytes.clone(), &pinned()).unwrap());
    let expected = intact.identify_function(&fingerprint, &context()).unwrap();
    assert!(!expected.is_empty());
    let prototype = intact.resolve_prototype("deflateEnd", &context()).unwrap();
    assert!(!prototype.as_ref().unwrap().layouts.is_empty());
    let aggregates = intact.resolve_aggregates(&context()).unwrap();
    assert!(!aggregates.is_empty());

    // Open reads the first page, which holds the block count.
    let (offset, _, pages) = segment(bytes, PAYLOADS);
    let mut corrupt = bytes.clone();
    for page in 1..usize::try_from(pages).unwrap() {
        corrupt[offset + page * 4096] ^= 0xff;
    }
    let resolver =
        KnowledgeResolver::from_fpk3(Fpk3Reader::from_bytes(corrupt, &pinned()).unwrap());
    let found = resolver
        .identify_function(&fingerprint, &context())
        .unwrap();
    assert_eq!(format!("{found:?}"), format!("{expected:?}"));
    let found = resolver
        .resolve_prototype("deflateEnd", &context())
        .unwrap();
    assert_eq!(format!("{found:?}"), format!("{prototype:?}"));
    let found = resolver.resolve_aggregates(&context()).unwrap();
    assert_eq!(format!("{found:?}"), format!("{aggregates:?}"));
}

/// Without a page cache every read verifies its pages again, so the counter
/// shows how much a repeated query still reads.
#[test]
fn repeated_queries_do_not_search_from_scratch() {
    let path = temporary_file("repeated", &image().0);
    let options = OpenOptions {
        page_cache_bytes: 0,
        ..pinned()
    };
    let resolver = KnowledgeResolver::from_fpk3(Fpk3Reader::open_file(&path, &options).unwrap());
    let reader = resolver.fpk3().unwrap();
    let cost = |query: &dyn Fn()| {
        let before = reader.page_verifications();
        query();
        reader.page_verifications() - before
    };
    // A name the image does not have costs only the search for it.
    let missing = || {
        let found = resolver.resolve_prototype("no_such_name", &context());
        assert!(found.unwrap().is_none());
    };
    let (first, second) = (cost(&missing), cost(&missing));
    assert!(second * 3 < first, "{second} pages after {first}");
    std::fs::remove_file(path).unwrap();
}

/// Page digests computed by one `resolve_aggregates` call.
fn verifications_of_one_query(resolver: &KnowledgeResolver) -> u64 {
    let reader = resolver.fpk3().unwrap();
    let before = reader.page_verifications();
    resolver.resolve_aggregates(&context()).unwrap();
    reader.page_verifications() - before
}

#[test]
fn a_bytes_source_verifies_each_page_once() {
    let (bytes, _) = image();
    let resolver =
        KnowledgeResolver::from_fpk3(Fpk3Reader::from_bytes(bytes.clone(), &pinned()).unwrap());
    assert!(verifications_of_one_query(&resolver) > 0);
    assert_eq!(verifications_of_one_query(&resolver), 0);
}

#[test]
fn a_paged_file_verifies_evicted_pages_again() {
    let (bytes, _) = image();
    let path = temporary_file("paged", bytes);
    let open = |pages: usize| {
        let options = OpenOptions {
            page_cache_bytes: (pages * 4096) as u64,
            ..pinned()
        };
        KnowledgeResolver::from_fpk3(Fpk3Reader::open_file(&path, &options).unwrap())
    };

    // A cache that holds every page: the second run reads nothing from disk.
    let roomy = open(bytes.len() / 4096);
    let first = verifications_of_one_query(&roomy);
    assert!(first > 0);
    assert_eq!(verifications_of_one_query(&roomy), 0);

    // A one-page cache: every page the query needs is read and verified
    // again, at least as often as the first time.
    let tight = open(1);
    let cold = verifications_of_one_query(&tight);
    assert!(cold >= first);
    assert!(verifications_of_one_query(&tight) >= first);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_file_that_changed_length_is_rejected() {
    let (bytes, _) = image();
    let path = temporary_file("truncated", &bytes[..bytes.len() - 4096]);
    let error = Fpk3Reader::open_file(&path, &pinned()).unwrap_err();
    assert!(
        matches!(error, Fpk3Error::FileSizeMismatch { .. }),
        "{error}"
    );
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_cold_paged_file_reads_many_pages_per_disk_read() {
    let (bytes, _) = image();
    let path = temporary_file("cold", bytes);
    let reader = Fpk3Reader::open_file(&path, &pinned()).unwrap();
    assert!(reader.disk_reads() <= 3, "{} to open", reader.disk_reads());

    let resolver = KnowledgeResolver::from_fpk3(reader);
    resolver.resolve_aggregates(&context()).unwrap();
    let reader = resolver.fpk3().unwrap();
    let (pages, reads) = (reader.page_verifications(), reader.disk_reads());
    assert!(
        reads * 3 < pages,
        "{reads} disk reads for {pages} verified pages"
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn read_ahead_pages_are_verified_before_they_are_used() {
    // Corrupt all of ENTITIES. Whatever is read ahead of the queries, a page
    // of it must fail the query that uses it and no other.
    let (bytes, _) = image();
    let (offset, len, _) = segment(bytes, ENTITIES);
    let mut corrupt = bytes.clone();
    for byte in &mut corrupt[offset..offset + len] {
        *byte = !*byte;
    }
    let path = temporary_file("read-ahead", &corrupt);
    let resolver = KnowledgeResolver::open_fpk3(&path, &pinned()).unwrap();
    assert!(resolver
        .resolve_type("no such type", &context())
        .unwrap()
        .is_none());
    for _ in 0..2 {
        let error = resolver.resolve_type("z_stream", &context()).unwrap_err();
        assert!(
            matches!(error, Error::Fpk3(Fpk3Error::PageDigestMismatch { .. })),
            "{error}"
        );
    }
    std::fs::remove_file(path).unwrap();
}
