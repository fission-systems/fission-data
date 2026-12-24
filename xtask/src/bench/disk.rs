//! On-disk size of a generation and of an FPK3 image, and copies of them that
//! the operating system has not cached.

use std::collections::BTreeMap;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::fs::File;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use fission_kb::fpk3::deep::DeepReport;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::Value;

use crate::bench::report::{Part, Size};

/// Whether [`uncached_copy`] can keep a copy out of the page cache.
pub const UNCACHED_SUPPORTED: bool = cfg!(any(target_os = "macos", target_os = "linux"));

/// The length of the gzip (level 9) form of `bytes`.
pub fn gzip_len(bytes: &[u8]) -> Result<u64, String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(bytes)
        .and_then(|()| encoder.finish())
        .map(|compressed| compressed.len() as u64)
        .map_err(|error| format!("gzip: {error}"))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))
}

/// The relative path a manifest names, which must stay below its directory.
fn member(value: &Value, what: &str) -> Result<PathBuf, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("a manifest names no {what}"))?;
    let path = PathBuf::from(text);
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!("{what} {text:?} leaves its directory"));
    }
    Ok(path)
}

/// The files a reader of the generation in `directory` opens, as paths below
/// it, each with the part of the size it belongs to.
pub fn generation_files(directory: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let manifest = read_json(&directory.join("generation.json"))?;
    let mut files = vec![("manifests".to_owned(), PathBuf::from("generation.json"))];
    for name in ["entities", "aliases"] {
        files.push((
            format!("generation/{name}"),
            member(&manifest["files"][name]["path"], name)?,
        ));
    }
    let shards = manifest["shards"]
        .as_array()
        .ok_or("generation.json has no shards")?;
    for shard in shards {
        let shard = member(&shard["locator"]["path"], "shard")?;
        let dataset_path = shard.join("dataset.json");
        let dataset = read_json(&directory.join(&dataset_path))?;
        files.push(("manifests".to_owned(), dataset_path));
        let domains = dataset["domains"]
            .as_object()
            .ok_or("dataset.json has no domains")?;
        let compatibility = ("compatibility".to_owned(), dataset["compatibility"].clone());
        let tables = domains
            .iter()
            .map(|(domain, table)| (domain.clone(), table.clone()))
            .chain((!compatibility.1.is_null()).then_some(compatibility));
        for (domain, table) in tables {
            for (format, key) in [("jsonl", "jsonl"), ("fpk2", "fpk")] {
                files.push((
                    format!("{domain}/{format}"),
                    shard.join(member(&table[key], key)?),
                ));
            }
        }
    }
    Ok(files)
}

/// Records of every table of a generation, summed over its shards.
fn record_counts(directory: &Path) -> Result<BTreeMap<String, u64>, String> {
    let manifest = read_json(&directory.join("generation.json"))?;
    let mut counts = BTreeMap::new();
    for shard in manifest["shards"]
        .as_array()
        .ok_or("generation.json has no shards")?
    {
        let shard = member(&shard["locator"]["path"], "shard")?;
        let dataset = read_json(&directory.join(shard).join("dataset.json"))?;
        let domains = dataset["domains"]
            .as_object()
            .ok_or("dataset.json has no domains")?;
        let compatibility = &dataset["compatibility"];
        let tables = domains
            .iter()
            .map(|(domain, table)| (domain.as_str(), table))
            .chain((!compatibility.is_null()).then_some(("compatibility", compatibility)));
        for (domain, table) in tables {
            let records = table["record_count"]
                .as_u64()
                .ok_or_else(|| format!("dataset.json: {domain} has no record_count"))?;
            *counts.entry(domain.to_owned()).or_insert(0) += records;
        }
    }
    Ok(counts)
}

/// Size of the files of a generation.
pub fn generation_size(directory: &Path) -> Result<Size, String> {
    let mut parts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (part, file) in generation_files(directory)? {
        let path = directory.join(file);
        let bytes = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let entry = parts.entry(part).or_default();
        entry.0 += bytes.len() as u64;
        entry.1 += gzip_len(&bytes)?;
    }
    let sum = |wanted: &dyn Fn(&str) -> bool| -> u64 {
        parts
            .iter()
            .filter(|(name, _)| wanted(name))
            .map(|(_, sizes)| sizes.0)
            .sum()
    };
    let raw_bytes = sum(&|_| true);
    let ratios = BTreeMap::from([
        (
            "fpk2_over_jsonl".to_owned(),
            sum(&|name| name.ends_with("/fpk2")) as f64
                / sum(&|name| name.ends_with("/jsonl")) as f64,
        ),
        (
            "generation_index_fraction".to_owned(),
            sum(&|name| name.starts_with("generation/")) as f64 / raw_bytes as f64,
        ),
    ]);
    Ok(Size {
        raw_bytes,
        gzip_bytes: parts.values().map(|sizes| sizes.1).sum(),
        parts: parts
            .into_iter()
            .map(|(name, (raw_bytes, gzip_bytes))| {
                let part = Part {
                    raw_bytes,
                    gzip_bytes: Some(gzip_bytes),
                };
                (name, part)
            })
            .collect(),
        ratios,
        records: record_counts(directory)?,
    })
}

/// Size of an image with its segments, as `Deep` validation reports them.
pub fn image_size(image: &[u8], report: &DeepReport) -> Result<Size, String> {
    let mut parts: BTreeMap<String, Part> = BTreeMap::new();
    for segment in &report.segments {
        let name = segment
            .name
            .clone()
            .unwrap_or_else(|| format!("type-{}", segment.segment_type));
        parts
            .entry(name)
            .or_insert(Part {
                raw_bytes: 0,
                gzip_bytes: None,
            })
            .raw_bytes += segment.stored_len;
    }
    let raw_bytes = image.len() as u64;
    let payloads = parts.get("PAYLOADS").map_or(0, |part| part.raw_bytes);
    let payload_fraction = payloads as f64 / raw_bytes as f64;
    Ok(Size {
        raw_bytes,
        gzip_bytes: gzip_len(image)?,
        parts,
        ratios: BTreeMap::from([
            ("payload_fraction".to_owned(), payload_fraction),
            // Everything that is not record payload: the tables, indexes and
            // digests a lookup reads, and padding.
            ("index_fraction".to_owned(), 1.0 - payload_fraction),
        ]),
        records: BTreeMap::new(),
    })
}

/// Copies the file so that reading the copy has to go to the disk. Neither
/// system call needs privileges, and the device's own cache stays as it is.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn uncached_copy(source: &Path, target: &Path) -> Result<(), String> {
    let at = |path: &Path| {
        let path = path.display().to_string();
        move |error: std::io::Error| format!("{path}: {error}")
    };
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(at(parent))?;
    }
    // A new file: writing over the old one could keep its cached pages.
    match std::fs::remove_file(target) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(at(target)(error)),
    }
    let mut reader = File::open(source).map_err(at(source))?;
    let mut writer = File::create(target).map_err(at(target))?;
    #[cfg(target_os = "macos")]
    for file in [&reader, &writer] {
        rustix::fs::fcntl_nocache(file, true).map_err(|error| at(target)(error.into()))?;
    }
    let mut chunk = vec![0; 1 << 20];
    loop {
        let read = reader.read(&mut chunk).map_err(at(source))?;
        if read == 0 {
            break;
        }
        writer.write_all(&chunk[..read]).map_err(at(target))?;
    }
    writer.sync_all().map_err(at(target))?;
    // On macOS `fsync` leaves data in the drive's queue, and the first reads
    // would wait for those writes.
    #[cfg(target_os = "macos")]
    rustix::fs::fcntl_fullfsync(&writer).map_err(|error| at(target)(error.into()))?;
    #[cfg(target_os = "linux")]
    rustix::fs::fadvise(&writer, 0, None, rustix::fs::Advice::DontNeed)
        .map_err(|error| at(target)(error.into()))?;
    Ok(())
}

/// See [`UNCACHED_SUPPORTED`].
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn uncached_copy(_source: &Path, _target: &Path) -> Result<(), String> {
    Err("uncached copies need macOS or Linux".to_owned())
}

#[cfg(test)]
mod tests {
    use fission_kb::fpk3::deep::SegmentSummary;

    use super::*;

    fn zlib() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
    }

    /// Bytes of every file below `directory`.
    fn bytes_below(directory: &Path) -> u64 {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    bytes_below(&path)
                } else {
                    path.metadata().unwrap().len()
                }
            })
            .sum()
    }

    #[test]
    fn compressed_sizes_are_deterministic_and_smaller_for_repetitive_data() {
        let text = vec![b'a'; 100_000];
        let compressed = gzip_len(&text).unwrap();
        assert!(compressed < 1000, "{compressed}");
        assert_eq!(gzip_len(&text).unwrap(), compressed);
    }

    #[test]
    fn a_generation_size_covers_every_committed_file() {
        // The committed directory holds exactly the files a reader opens.
        let size = generation_size(&zlib()).unwrap();
        assert_eq!(size.raw_bytes, bytes_below(&zlib()));
        assert!(size.gzip_bytes > 0 && size.gzip_bytes < size.raw_bytes);
        assert_eq!(
            size.raw_bytes,
            size.parts.values().map(|part| part.raw_bytes).sum::<u64>()
        );
        let entities = zlib().join("generation-entities.jsonl");
        assert_eq!(
            size.parts["generation/entities"].raw_bytes,
            entities.metadata().unwrap().len()
        );
        assert!(size.parts.contains_key("function/jsonl"));
        assert!(size.parts.contains_key("function/fpk2"));
        let fpk2_over_jsonl = size.ratios["fpk2_over_jsonl"];
        assert!(fpk2_over_jsonl > 0.0 && fpk2_over_jsonl < 1.0);
        assert!(size.ratios["generation_index_fraction"] > 0.0);
    }

    #[test]
    fn a_generation_size_counts_the_records_of_every_table() {
        let size = generation_size(&zlib()).unwrap();
        let mut lines = BTreeMap::new();
        for (part, file) in generation_files(&zlib()).unwrap() {
            if let Some(domain) = part.strip_suffix("/jsonl") {
                let text = std::fs::read_to_string(zlib().join(file)).unwrap();
                *lines.entry(domain.to_owned()).or_insert(0) += text.lines().count() as u64;
            }
        }
        assert!(lines["function"] > 0);
        assert_eq!(size.records, lines);
    }

    #[test]
    fn an_image_size_has_its_segments_and_the_share_of_the_payloads() {
        let segment = |name: &str, stored_len| SegmentSummary {
            segment_type: 0,
            name: Some(name.to_owned()),
            offset: 0,
            stored_len,
            row_count: 0,
            page_count: 0,
        };
        let report = DeepReport {
            root_sha256: [0; 32],
            page_size: 4096,
            file_size: 1000,
            entity_count: 1,
            page_count: 1,
            generation_id: "g".to_owned(),
            segments: vec![
                segment("PAYLOADS", 600),
                segment("ENTITIES", 200),
                segment("by-name", 50),
                segment("by-name", 50),
            ],
        };
        let size = image_size(&[7; 1000], &report).unwrap();
        assert_eq!(size.raw_bytes, 1000);
        assert!(size.gzip_bytes < 100);
        assert_eq!(size.parts["PAYLOADS"].raw_bytes, 600);
        assert_eq!(size.parts["by-name"].raw_bytes, 100);
        assert_eq!(size.ratios["payload_fraction"], 0.6);
        assert_eq!(size.ratios["index_fraction"], 0.4);
    }

    #[test]
    fn an_uncached_copy_has_the_same_bytes() {
        if !UNCACHED_SUPPORTED {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let bytes: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        std::fs::write(&source, &bytes).unwrap();
        let target = directory.path().join("below/target");
        uncached_copy(&source, &target).unwrap();
        uncached_copy(&source, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
    }
}
