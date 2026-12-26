//! The measurements of byte identification over static libraries. The cases
//! of the Python script's tests (`test_relocation_masks.py`) are here under the
//! same names without the `test_` prefix. The expected reports of the whole measurements were
//! printed by the Python scripts they replaced, on the same hand-built files.

use std::fs;
use std::path::Path;

use fission_data::fpk::sha256_hex;
use fission_data::measure::{
    collisions, distribution, functions, hashes, members, relocation_masks, Corpus, Hashes, Masked,
};

const PC32: u64 = 2;
const ABS64: u64 = 1;
const PLT32: u64 = 4;

fn le(data: &mut Vec<u8>, value: u64, bytes: usize) {
    data.extend_from_slice(&value.to_le_bytes()[..bytes]);
}

/// An x86-64 object: `(name, code, start)` functions in one `.text` and
/// `(offset, type)` relocations.
fn elf_object(functions: &[(&str, &[u8], u64)], relocations: &[(u64, u64)]) -> Vec<u8> {
    let size = functions
        .iter()
        .map(|(_, code, start)| *start as usize + code.len())
        .max()
        .unwrap();
    let mut text = vec![0; size];
    let mut strings = vec![0];
    let mut symtab = vec![0; 24];
    for &(name, code, start) in functions {
        text[start as usize..start as usize + code.len()].copy_from_slice(code);
        le(&mut symtab, strings.len() as u64, 4);
        symtab.extend([0x12, 0]);
        le(&mut symtab, 1, 2);
        le(&mut symtab, start, 8);
        le(&mut symtab, code.len() as u64, 8);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    let mut rela = Vec::new();
    for &(offset, kind) in relocations {
        le(&mut rela, offset, 8);
        le(&mut rela, kind, 8);
        le(&mut rela, 0, 8);
    }
    // Type, flags, contents, link and info of .text, .rela.text, .symtab and
    // .strtab, which also holds the section names.
    let bodies: [(u64, u64, &[u8], u64, u64); 4] = [
        (1, 6, &text, 0, 0),
        (4, 0, &rela, 3, 1),
        (2, 0, &symtab, 4, 1),
        (3, 0, &strings, 0, 0),
    ];
    let mut data = vec![0; 64];
    let mut headers = vec![0; 64];
    for (kind, flags, body, link, info) in bodies {
        let entry = if kind == 4 || kind == 2 { 24 } else { 0 };
        for (value, width) in [
            (0, 4),
            (kind, 4),
            (flags, 8),
            (0, 8),
            (data.len() as u64, 8),
            (body.len() as u64, 8),
            (link, 4),
            (info, 4),
            (1, 8),
            (entry, 8),
        ] {
            le(&mut headers, value, width);
        }
        data.extend_from_slice(body);
    }
    let table = data.len() as u64;
    let count = headers.len() as u64 / 64;
    data.extend_from_slice(&headers);
    let mut header = b"\x7fELF\x02\x01\x01".to_vec();
    header.resize(16, 0);
    for (value, width) in [
        (1, 2),
        (62, 2),
        (1, 4),
        (0, 8),
        (0, 8),
        (table, 8),
        (0, 4),
        (64, 2),
        (0, 2),
        (0, 2),
        (64, 2),
        (count, 2),
        (4, 2),
    ] {
        le(&mut header, value, width);
    }
    data[..64].copy_from_slice(&header);
    data
}

/// Functions without names at `(start, size)`, filled with `nop`.
fn nops(functions: &[(u64, u64)], relocations: &[(u64, u64)]) -> Vec<u8> {
    let code: Vec<Vec<u8>> = functions
        .iter()
        .map(|&(_, size)| vec![0x90; size as usize])
        .collect();
    let named: Vec<(&str, &[u8], u64)> = functions
        .iter()
        .zip(&code)
        .map(|(&(start, _), code)| ("f", code.as_slice(), start))
        .collect();
    elf_object(&named, relocations)
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    let index = b"index".to_vec();
    for (number, body) in std::iter::once(&index).chain(members).enumerate() {
        let name = if number == 0 { "/" } else { "m.o/" };
        data.extend(format!("{name:<48}{:<10}`\n", body.len()).bytes());
        data.extend_from_slice(body);
        if body.len() % 2 == 1 {
            data.push(b'\n');
        }
    }
    data
}

fn shapes(corpus: &Corpus) -> Vec<(u64, Vec<(u64, u64)>)> {
    corpus
        .keys()
        .map(|function| (function.size, function.mask.clone()))
        .collect()
}

#[test]
fn masks_are_relative_to_the_function_and_merged() {
    let data = nops(
        &[(0, 16), (16, 16)],
        &[(1, PC32), (17, PLT32), (21, PC32), (26, PC32)],
    );
    let found = functions(&data).unwrap();
    assert_eq!(found.values().collect::<Vec<_>>(), [&[0x90; 16]; 2]);
    assert_eq!(
        shapes(&found),
        [(16, vec![(1, 5)]), (16, vec![(1, 9), (10, 14)])]
    );
}

#[test]
fn the_width_follows_the_relocation_type() {
    let found = functions(&nops(&[(0, 16)], &[(2, ABS64)])).unwrap();
    assert_eq!(shapes(&found), [(16, vec![(2, 10)])]);
}

#[test]
fn archive_members_skip_the_symbol_index() {
    let objects = [nops(&[(0, 3)], &[]), nops(&[(0, 8)], &[])];
    assert_eq!(members(&archive(&objects)).unwrap(), objects);
    assert!(members(b"!<thin>\n").unwrap().is_empty());
}

fn masked(size: u64, mask: &[(u64, u64)], digest: u8) -> Masked {
    Masked {
        size,
        mask: mask.to_vec(),
        digest: [digest; 32],
    }
}

#[test]
fn the_report_weighs_by_function_and_ignores_empty_masks() {
    let (a, b) = ([(1, 5)], [(2, 6)]);
    let corpus = Corpus::from_iter(
        [
            masked(8, &a, 1),
            masked(8, &b, 2),
            masked(8, &[], 3),
            masked(9, &[], 4),
        ]
        .map(|function| (function, Vec::new())),
    );
    let report = distribution(&corpus);
    assert_eq!(report.implementations, 4);
    assert_eq!(report.masks_max, 2);
    assert_eq!(report.masks_mean, f64::from(2 * 3) / 4.0);
    assert_eq!(report.candidates_mean, f64::from(3 * 3 + 1) / 4.0);
}

#[test]
fn a_sample_saves_the_hash_of_unlike_members() {
    let code = |first: u8| (first..first + 16).collect::<Vec<u8>>();
    let relocated = [(4, 8)];
    let corpus = Corpus::from_iter([
        (masked(16, &relocated, 1), code(0)),
        (masked(16, &[(8, 12)], 2), code(16)),
        (masked(16, &[], 3), code(32)),
    ]);
    // Both groups have a mask. A function matches its own member only.
    assert_eq!(
        hashes(&corpus, 3).unwrap(),
        Hashes {
            without_samples: 3.0,
            with_samples: 5.0 / 3.0
        }
    );
}

fn run_of(first: u8, length: u8) -> Vec<u8> {
    (0..length).map(|index| first.wrapping_add(index)).collect()
}

/// Archives of hand-built objects, among them one in a subdirectory, a member
/// that is no object, a file that is no archive and a `libz.a`.
fn corpus(directory: &Path) {
    let short = run_of(1, 8);
    let long = run_of(16, 40);
    let mut relinked = long.clone();
    relinked[4..8].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let other = run_of(100, 40);
    fs::create_dir(directory.join("nested")).unwrap();
    let write = |name: &str, data: Vec<u8>| fs::write(directory.join(name), data).unwrap();
    write(
        "one.a",
        archive(&[elf_object(
            &[
                ("alpha", &short, 0),
                ("gamma", &short, 8),
                ("tiny", &run_of(1, 4), 16),
            ],
            &[],
        )]),
    );
    write(
        "nested/two.a",
        archive(&[
            elf_object(
                &[("delta", &relinked, 0), ("other", &other, 40)],
                &[(4, PC32), (44, PC32)],
            ),
            elf_object(&[("beta", &long, 0)], &[(4, PC32)]),
        ]),
    );
    write(
        "nested/three.a",
        archive(&[elf_object(
            &[
                ("alpha", &short, 0),
                ("wide", &run_of(50, 16), 8),
                ("same", &run_of(200, 40), 24),
            ],
            &[(10, ABS64), (28, PC32)],
        )]),
    );
    write(
        "four.a",
        archive(&[
            elf_object(
                &[
                    ("m4", &run_of(10, 40), 0),
                    ("m8", &run_of(60, 40), 40),
                    ("m12", &run_of(110, 40), 80),
                    ("m16", &run_of(160, 40), 120),
                ],
                &[(4, PC32), (48, PC32), (92, PC32), (136, PC32)],
            ),
            b"not an object".to_vec(),
        ]),
    );
    write("readme.txt", b"not an archive\n".to_vec());
    write(
        "libz.a",
        archive(&[elf_object(&[("zlib_own", &short, 0)], &[])]),
    );
}

fn generation(directory: &Path) {
    let short = run_of(1, 8);
    let long = run_of(16, 40);
    let mut zeroed = long.clone();
    zeroed[4..8].fill(0);
    let digest = |data: &[u8]| sha256_hex(data);
    let entities = [
        r#"{"domain":"symbol","entity_id":"sym:a","payload":{"canonical_name":"alpha","mangled":"_alpha"}}"#.to_owned(),
        r#"{"domain":"symbol","entity_id":"sym:b","payload":{"mangled":"beta"}}"#.to_owned(),
        format!(
            r#"{{"dataset_ids":["x/O0","x/O2"],"domain":"function","entity_id":"fnimpl:a","payload":{{"code_sha256":"{0}","normalized_code_sha256":"{0}","relocations":[],"size":8,"symbol_ref":"sym:a"}}}}"#,
            digest(&short)
        ),
        format!(
            r#"{{"dataset_ids":["x/O2"],"domain":"function","entity_id":"fnimpl:b","payload":{{"code_sha256":"{}","normalized_code_sha256":"{}","relocations":[{{"offset":4,"width":4}}],"size":40,"symbol_ref":"sym:b"}}}}"#,
            digest(&long),
            digest(&zeroed)
        ),
        r#"{"domain":"type","entity_id":"type:c","payload":{}}"#.to_owned(),
    ];
    fs::write(
        directory.join("generation-entities.jsonl"),
        entities.map(|line| line + "\n").concat(),
    )
    .unwrap();
}

#[test]
fn the_collision_table_is_the_one_the_python_script_printed() {
    let archives = tempfile::tempdir().unwrap();
    corpus(archives.path());
    let known = tempfile::tempdir().unwrap();
    generation(known.path());

    let lines = collisions(
        known.path(),
        &[archives.path().to_path_buf()],
        &["libz.a".to_owned()],
    )
    .unwrap();

    assert_eq!(
        lines,
        [
            "4 archives, 12 functions, 2 implementations",
            "limits | false matches | one wrong name | names lost | implementations dropped",
            "(0, 0) | 2 | 2 | 0 | O0 0, O2 0",
            "(8, 8) | 2 | 2 | 0 | O0 0, O2 0",
            "(8, 24) | 2 | 2 | 0 | O0 0, O2 0",
            "(8, 32) | 2 | 2 | 0 | O0 0, O2 0",
            "(32, 32) | 1 | 1 | 1 | O0 1, O2 1",
        ]
    );
}

#[test]
fn collisions_need_an_archive() {
    let empty = tempfile::tempdir().unwrap();
    let known = tempfile::tempdir().unwrap();
    generation(known.path());
    let error = collisions(known.path(), &[empty.path().to_path_buf()], &[]).unwrap_err();
    assert_eq!(error.to_string(), "no *.a files");
}

/// A row of the report: the archives added, the distribution and the hashes.
fn row(values: [&str; 13]) -> String {
    let [archives, implementations, sizes, candidates_mean, candidates_max, masks_mean, p50, p90, p99, max, hashed, without, with] =
        values;
    format!(
        r#"    {{
      "archives": {archives},
      "implementations": {implementations},
      "sizes": {sizes},
      "candidates_mean": {candidates_mean},
      "candidates_max": {candidates_max},
      "masks_mean": {masks_mean},
      "masks_p50": {p50},
      "masks_p90": {p90},
      "masks_p99": {p99},
      "masks_max": {max},
      "hashed_bytes_mean": {hashed},
      "hashes": {{
        "without_samples": {without},
        "with_samples": {with}
      }}
    }}"#
    )
}

fn report(archives: u32, rows: &[String]) -> String {
    format!(
        "{{\n  \"archives\": {archives},\n  \"corpora\": [\n{}\n  ]\n}}",
        rows.join(",\n")
    )
}

/// The order of the archives and the looked-up functions follow Python's
/// `random` module, so the reports equal those of the script for a seed.
#[test]
fn the_mask_report_is_the_one_the_python_script_printed() {
    let archives = tempfile::tempdir().unwrap();
    corpus(archives.path());
    let all = [
        "10", "4", "5.2", "7", "2.9", "4", "4", "4", "4", "144.4", "3.9", "1.8",
    ];
    let with = |number: &'static str| {
        let mut values = [number; 13];
        values[1..].copy_from_slice(&all);
        row(values)
    };

    let found = relocation_masks(archives.path(), 1, &[3, 7]).unwrap();
    let first = row([
        "1",
        "3",
        "3",
        "1.0",
        "1",
        "0.6666666666666666",
        "1",
        "1",
        "1",
        "1",
        "40.0",
        "1.6666666666666667",
        "1.6666666666666667",
    ]);
    assert_eq!(found, report(5, &[first, with("4"), with("5")]));

    let found = relocation_masks(archives.path(), 5, &[1]).unwrap();
    let first = row([
        "1", "4", "1", "4.0", "4", "4.0", "4", "4", "4", "4", "200.0", "5.0", "2.0",
    ]);
    assert_eq!(found, report(5, &[first, with("5")]));
}
