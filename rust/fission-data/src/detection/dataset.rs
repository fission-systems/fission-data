//! The detection records and image, built from the rules and the fixtures
//! alone, so that they can be rebuilt byte for byte without a container.
//!
//! A compiler family record says nothing about a version: it is what a rule
//! points at. Every rule becomes a PatternDB record whose evidence names the
//! fixtures and what the rule did on them. [`build`] refuses a rule that
//! fails on a fixture, so no record exists for it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fission_kb::detection::{BinaryFormat, Rule, RuleSet, RuleTarget};
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::fpk3::writer::{write_generation as write_image, WriterOptions};
use fission_kb::resolver::KnowledgeResolver;

use crate::detection::cases::{self, Case};
use crate::detection::facts::Needles;
use crate::detection::fixtures::{self, Fixture};
use crate::detection::matrix::{self, target_name, Matrix, RuleCount};
use crate::detection::{report, rules, CASES, FIXTURES, RULES, SOURCES};
use crate::error::{Error, Result};
use crate::json::indented;
use crate::kb::checks::Executed;
use crate::kb::common::{from_json, invalid, sha256_hex, strings, text_at};
use crate::kb::generation::{self, Validators};
use crate::kb::identity::compiler_id;
use crate::kb::provenance::make_evidence;
use crate::kb::references::{validate_reference_closure, KnownIds};
use crate::kb::zlib::{by_entity, fpk2_table, jsonl_bytes, rulesets, table_entry, Sealer};
use crate::text::read_bytes;
use crate::toolchains::Pins;
use crate::value::{Map, Value};

pub const DATASET_ROOT: &str = "datasets/fkb/detection/1.0.0";
pub const DATASET_ID: &str = "detection/1.0.0";
/// The image that fission-kb embeds, and its root digest.
pub const IMAGE: &str = "rust/fission-kb/data/detection.fpk3";
pub const IMAGE_ROOT: &str = "rust/fission-kb/data/detection.root";
/// What the rules get wrong on the fixtures and what no fixture measures.
pub const REPORT: &str = "docs/DETECTION_REPORT.md";
const LICENSE: &str = "Apache-2.0";
/// The registered tool authority that attests the rules.
const AUTHORITY: &str = "fkb-detection-builder";
/// The page size of the image: the smallest the format has, since the image
/// is small and ships inside the library.
const PAGE_SIZE: u32 = 4096;
/// The tables of the dataset: domain, FPK2 kind and file name.
const TABLES: [(&str, u16, &str); 4] = [
    ("library", 24, "libraries"),
    ("compiler", 25, "compilers"),
    ("provenance", 26, "provenance"),
    ("pattern", 28, "patterns"),
];

/// The rulesets of the dataset: those of the zlib datasets, with the trust
/// policy that records the cap of ADR 0003.
fn dataset_rulesets() -> Result<Value> {
    let mut versions = rulesets();
    versions
        .as_map_mut()?
        .insert("trust_policy_version".to_owned(), Value::str("1.1.0"));
    Ok(versions)
}

/// The languages of the programs that a compiler family or library is in.
fn languages(name: &str) -> Result<&'static [&'static str]> {
    match name {
        "clang" | "gcc" => Ok(&["c", "cpp"]),
        "go" => Ok(&["go"]),
        "rustc" => Ok(&["rust"]),
        "mingw-w64" => Ok(&["c", "cpp"]),
        "glibc" => Ok(&["c", "cpp", "go", "rust"]),
        _ => Err(invalid(format!("no language is known for {name}"))),
    }
}

/// The one target that a binary format stands for.
fn target(format: BinaryFormat) -> Result<Value> {
    let (os, format, data_model, abi_ref) = match format {
        BinaryFormat::Elf => ("linux", "elf", "LP64", "abi:sysv-amd64"),
        BinaryFormat::Pe => ("windows", "pe", "LLP64", "abi:ms-x64"),
        BinaryFormat::MachO => return Err(invalid("Mach-O files are not supported")),
    };
    Ok(Value::table([
        ("architecture", Value::str("x86_64")),
        ("os", Value::str(os)),
        ("binary_format", Value::str(format)),
        ("endianness", Value::str("little")),
        ("pointer_width", Value::Int(64)),
        ("data_model", Value::str(data_model)),
        ("abi_ref", Value::str(abi_ref)),
    ]))
}

/// A record without evidence, trust and hashes.
fn envelope(
    domain: &str,
    record_kind: &str,
    entity_id: &str,
    languages: &[&str],
    targets: Vec<Value>,
    payload: Value,
) -> Result<Value> {
    let language = *languages
        .first()
        .ok_or_else(|| invalid(format!("{entity_id}: no language")))?;
    let applicability = Value::table([
        ("languages", strings(languages)),
        ("targets", Value::List(targets)),
    ]);
    Ok(Value::table([
        ("schema", Value::Str(format!("fission-kb/{domain}/2"))),
        ("domain", Value::str(domain)),
        ("record_kind", Value::str(record_kind)),
        ("entity_id", Value::str(entity_id)),
        ("record_id", Value::str(entity_id)),
        ("dataset_id", Value::str(DATASET_ID)),
        ("language", Value::str(language)),
        ("applicability", applicability),
        ("payload", payload),
    ]))
}

/// The evidence of the dataset and the records sealed with it.
#[derive(Default)]
struct Records {
    evidence: BTreeMap<String, Value>,
    pending: Vec<(Value, Vec<String>, Option<Executed>)>,
}

impl Records {
    fn evidence(&mut self, kind: &str, payload: &Value) -> Result<String> {
        let record = make_evidence(kind, payload)?;
        let id = text_at(&record, "id")?.to_owned();
        self.evidence.insert(id.clone(), record);
        Ok(id)
    }

    /// The evidence of the pin of a toolchain that built fixtures.
    fn pin(&mut self, pins: &Pins, id: &str, platform: &str) -> Result<String> {
        let toolchain = pins.toolchain(id)?;
        let entry = toolchain
            .platform(platform)
            .ok_or_else(|| invalid(format!("{id} is not pinned for {platform}")))?;
        let archives = entry
            .archives
            .iter()
            .map(|archive| {
                Value::table([
                    ("url", Value::str(archive.url.as_str())),
                    ("sha256", Value::str(archive.sha256.as_str())),
                    ("bytes", Value::Int(i128::from(archive.bytes))),
                ])
            })
            .collect();
        let pin = Value::table([
            ("toolchain_id", Value::str(toolchain.id.as_str())),
            ("platform", Value::str(platform)),
            ("compiler", Value::str(toolchain.family.as_str())),
            ("compiler_version", Value::str(toolchain.version.as_str())),
            (
                "image",
                Value::Str(crate::compilerdb::image_reference(
                    pins, toolchain, platform,
                )?),
            ),
            ("archives", Value::List(archives)),
            ("license", Value::str(toolchain.license.as_str())),
        ]);
        self.evidence("toolchain", &pin)
    }
}

/// The evidence that every record rests on: the hand-written files, their
/// licence and the captured fixtures.
fn shared_evidence(
    records: &mut Records,
    root: &Path,
    cases: &[Case],
    fixtures: &[Fixture<'_>],
) -> Result<Vec<String>> {
    let digest = |path: &str| -> Result<(String, Value)> {
        Ok((
            path.to_owned(),
            Value::Str(sha256_hex(&read_bytes(&root.join(path))?)),
        ))
    };
    let mut files = Map::new();
    for path in [RULES, CASES] {
        files.extend([digest(path)?]);
    }
    for source in cases.iter().flat_map(|case| &case.sources) {
        files.extend([digest(&format!("{SOURCES}/{source}"))?]);
    }
    let source = Value::table([
        ("repository", Value::str(env!("CARGO_PKG_REPOSITORY"))),
        ("files", Value::Dict(files)),
    ]);
    let license = Value::table([
        ("spdx", Value::str(LICENSE)),
        ("text_file", Value::str("LICENSE")),
        ("sha256", digest("LICENSE")?.1),
    ]);
    let captured = Value::table([
        ("directory", Value::str(FIXTURES)),
        (
            "files",
            Value::Dict(
                fixtures
                    .iter()
                    .map(|fixture| {
                        (
                            fixture.name.clone(),
                            Value::str(fixture.file_sha256.as_str()),
                        )
                    })
                    .collect(),
            ),
        ),
    ]);
    Ok(vec![
        records.evidence("source", &source)?,
        records.evidence("license", &license)?,
        records.evidence("detection-fixtures", &captured)?,
    ])
}

/// The toolchains of the named fixtures, each with the platform it ran on.
fn toolchains_of<'a>(
    fixtures: &'a [Fixture<'_>],
    names: &[String],
    family: Option<&str>,
) -> BTreeSet<(&'a str, &'a str)> {
    fixtures
        .iter()
        .filter(|fixture| names.contains(&fixture.name))
        .flat_map(|fixture| {
            fixture
                .toolchains
                .iter()
                .filter(move |toolchain| family.is_none_or(|family| toolchain.family == family))
                .map(|toolchain| (toolchain.id.as_str(), fixture.platform.as_str()))
        })
        .collect()
}

/// The compiler family records, one for each family that a rule names, by the
/// family.
fn add_compilers(
    records: &mut Records,
    pins: &Pins,
    rules: &RuleSet,
    matrix: &Matrix,
    fixtures: &[Fixture<'_>],
    shared: &[String],
) -> Result<BTreeMap<String, String>> {
    let mut families = BTreeMap::<&str, Vec<&Rule>>::new();
    for rule in rules.rules() {
        if let RuleTarget::Compiler(family) = rule.target() {
            families.entry(family).or_default().push(rule);
        }
    }
    let mut entity_ids = BTreeMap::new();
    for (family, of_family) in families {
        let descriptor = Value::table([("scope", Value::str("family"))]);
        let id = compiler_id(family, &descriptor)?;
        let positives = positives(matrix, &of_family);
        let mut evidence = shared.to_vec();
        for (toolchain, platform) in toolchains_of(fixtures, &positives, Some(family)) {
            evidence.push(records.pin(pins, toolchain, platform)?);
        }
        let payload = Value::table([("family", Value::str(family)), ("descriptor", descriptor)]);
        let record = envelope(
            "compiler",
            "compiler",
            &id,
            languages(family)?,
            targets(&of_family)?,
            payload,
        )?;
        records.pending.push((record, evidence, None));
        entity_ids.insert(family.to_owned(), id);
    }
    Ok(entity_ids)
}

/// The LibraryDB package records, one for each library that a rule names, by
/// the name. Their version is `any`: the one a binary states belongs to the
/// answer, not to the record.
fn add_libraries(
    records: &mut Records,
    pins: &Pins,
    rules: &RuleSet,
    matrix: &Matrix,
    fixtures: &[Fixture<'_>],
    shared: &[String],
) -> Result<BTreeMap<String, String>> {
    let mut libraries = BTreeMap::<&str, Vec<&Rule>>::new();
    for rule in rules.rules() {
        if let RuleTarget::Library(name) = rule.target() {
            libraries.entry(name).or_default().push(rule);
        }
    }
    let mut entity_ids = BTreeMap::new();
    for (name, of_library) in libraries {
        let id = format!("library:native:{name}:any");
        let positives = positives(matrix, &of_library);
        let mut evidence = shared.to_vec();
        for (toolchain, platform) in toolchains_of(fixtures, &positives, None) {
            evidence.push(records.pin(pins, toolchain, platform)?);
        }
        let payload = Value::table([("name", Value::str(name)), ("version", Value::str("any"))]);
        let record = envelope(
            "library",
            "package",
            &id,
            languages(name)?,
            targets(&of_library)?,
            payload,
        )?;
        records.pending.push((record, evidence, None));
        entity_ids.insert(name.to_owned(), id);
    }
    Ok(entity_ids)
}

/// The fixtures that the given rules have as positives.
fn positives(matrix: &Matrix, of_rules: &[&Rule]) -> Vec<String> {
    matrix
        .rules
        .iter()
        .filter(|count| of_rules.iter().any(|rule| rule.id() == count.id))
        .flat_map(|count| count.positives.clone())
        .collect()
}

/// The targets of the formats of the given rules.
fn targets(of_rules: &[&Rule]) -> Result<Vec<Value>> {
    let mut targets = Vec::new();
    for rule in of_rules {
        let target = target(rule.binary_format())?;
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    Ok(targets)
}

/// The entity ids of the records that rules point at, by family or library.
struct Pointed {
    compilers: BTreeMap<String, String>,
    libraries: BTreeMap<String, String>,
}

/// The PatternDB record of every rule.
#[allow(clippy::too_many_arguments)]
fn add_patterns(
    records: &mut Records,
    pins: &Pins,
    rules: &RuleSet,
    rules_sha256: &str,
    matrix: &Matrix,
    fixtures: &[Fixture<'_>],
    pointed: &Pointed,
    shared: &[String],
) -> Result<()> {
    for rule in rules.rules() {
        let name = target_name(rule.target());
        let target_ref = match rule.target() {
            RuleTarget::Compiler(family) => pointed.compilers.get(family),
            RuleTarget::Library(library) => pointed.libraries.get(library),
        }
        .ok_or_else(|| invalid(format!("rule {}: no record of {name}", rule.id())))?;
        let count: &RuleCount = matrix
            .rules
            .iter()
            .find(|count| count.id == rule.id())
            .ok_or_else(|| invalid(format!("rule {}: not measured", rule.id())))?;
        let measured = Value::table([
            ("rule", Value::str(rule.id())),
            ("positives", strings(&count.positives)),
            ("negatives", Value::Int(count.negatives.len() as i128)),
            ("false_positives", strings(&count.false_positives)),
            ("misses", strings(&count.misses)),
        ]);
        let mut evidence = shared.to_vec();
        evidence.push(records.evidence("detection-matrix", &measured)?);
        for (toolchain, platform) in toolchains_of(fixtures, &count.positives, None) {
            evidence.push(records.pin(pins, toolchain, platform)?);
        }
        let languages = languages(name)?;
        let id = format!("pattern:{}:binary-detection:{}", languages[0], rule.id());
        let record = envelope(
            "pattern",
            "rule",
            &id,
            languages,
            vec![target(rule.binary_format())?],
            from_json(rule.record_payload(target_ref)),
        )?;
        let executed = Executed {
            passed: count.false_positives.is_empty(),
            inputs: vec![(RULES.to_owned(), rules_sha256.to_owned())],
            detail: measured.clone(),
        };
        records.pending.push((record, evidence, Some(executed)));
    }
    Ok(())
}

/// The files of the dataset by name.
fn dataset(
    validators: &Validators,
    records: Records,
    toolchains: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut sealer = Sealer::with_evidence(records.evidence.into_values())?
        .attesting_as(AUTHORITY)
        .sealing_under(dataset_rulesets()?);
    let sealed = records
        .pending
        .into_iter()
        .map(|(record, evidence, executed)| {
            sealer.seal_checked(validators, record, &evidence, None, |_| Ok(executed))
        })
        .collect::<Result<Vec<_>>>()?;
    let known = KnownIds {
        evidence: sealer
            .provenance_rows()?
            .iter()
            .map(|row| text_at(row, "id").map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?,
        attestations: sealer
            .attestations()
            .map(|row| text_at(row, "id").map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?,
        ..KnownIds::default()
    };
    validate_reference_closure(&sealed, &known)?;

    let mut files = BTreeMap::new();
    let mut domains = Map::new();
    for (domain, kind, file) in TABLES {
        let rows = if domain == "provenance" {
            sealer.provenance_rows()?
        } else {
            let mut of_domain = Vec::new();
            for record in &sealed {
                if text_at(record, "domain")? == domain {
                    of_domain.push(record);
                }
            }
            by_entity(of_domain.into_iter())?
        };
        let jsonl = jsonl_bytes(&rows)?;
        let table = fpk2_table(validators, kind, &rows)?;
        domains.insert(
            domain.to_owned(),
            table_entry(
                kind,
                file,
                rows.len(),
                &sha256_hex(&jsonl),
                &sha256_hex(&table),
            ),
        );
        files.insert(format!("{file}.jsonl"), jsonl);
        files.insert(format!("{file}.fpk"), table);
    }
    let manifest = Value::table([
        ("schema", Value::str("fission-kb/detection-dataset/1")),
        ("dataset_id", Value::str(DATASET_ID)),
        ("toolchains", strings(toolchains)),
        ("rulesets", dataset_rulesets()?),
        ("domains", Value::Dict(domains)),
    ]);
    files.insert(
        "dataset.json".to_owned(),
        (indented(&manifest)? + "\n").into_bytes(),
    );
    Ok(files)
}

/// The image of the dataset and its root digest.
fn image(
    validators: &Validators,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, [u8; 32])> {
    let scratch = tempfile::tempdir()
        .map_err(|error| Error::value(format!("no temporary directory: {error}")))?;
    let shard = scratch.path().join("detection");
    std::fs::create_dir(&shard).map_err(|error| Error::os(&error, &shard))?;
    for (name, bytes) in files {
        let path = shard.join(name);
        std::fs::write(&path, bytes).map_err(|error| Error::os(&error, &path))?;
    }
    let shards = [validators.load_shard(&shard)?];
    let assembled = validators.assemble_generation(&shards, DATASET_ID, true)?;
    generation::write_generation(&assembled, scratch.path())?;
    let options = WriterOptions {
        page_size: PAGE_SIZE,
        ..WriterOptions::default()
    };
    let written = write_image(scratch.path(), &options)
        .map_err(|error| Error::value(format!("cannot write the image: {error}")))?;
    Ok((written.bytes, written.root_sha256))
}

/// The image could not be opened or queried.
fn image_failed(error: impl std::fmt::Display) -> Error {
    Error::value(format!("the image: {error}"))
}

/// That the records in the image answer for every fixture as the rules do.
fn check_image(
    image: &[u8],
    root: [u8; 32],
    matrix: &Matrix,
    fixtures: &[Fixture<'_>],
) -> Result<()> {
    let reader = Fpk3Reader::from_bytes(image.to_vec(), &OpenOptions::with_expected_root(root))
        .map_err(image_failed)?;
    let resolver = KnowledgeResolver::from_fpk3(reader);
    for (fixture, outcome) in fixtures.iter().zip(&matrix.outcomes) {
        let found: BTreeSet<_> = resolver
            .detect_binary(&fixture.facts.facts())
            .map_err(image_failed)?
            .into_iter()
            .map(|candidate| (candidate.rule_id, candidate.name, candidate.version))
            .collect();
        let wanted: BTreeSet<_> = outcome
            .matches
            .iter()
            .map(|matched| {
                (
                    matched.rule_id.clone(),
                    target_name(&matched.target).to_owned(),
                    matched.version.clone(),
                )
            })
            .collect();
        if found != wanted {
            return Err(invalid(format!(
                "{}: the image does not answer as the rules do: {found:?}, not {wanted:?}",
                fixture.name
            )));
        }
    }
    Ok(())
}

/// Everything that is built from the rules and the fixtures.
#[derive(Debug)]
pub struct Built {
    /// The files by their path in the repository.
    pub files: BTreeMap<String, Vec<u8>>,
    pub rules: Vec<RuleCount>,
}

/// Checks every fixture, runs every rule against every fixture, and builds
/// the dataset and the image. Fails on a missed positive or a matched
/// negative that is not a listed limit.
pub fn build(root: &Path) -> Result<Built> {
    let validators = Validators::load(root)?;
    let pins = Pins::load(root)?;
    let rules = rules(root)?;
    let cases = cases::load(root)?;
    let fixtures = fixtures::load(root, &pins, &Needles::of(&rules)?, &cases)?;
    let matrix = matrix::run(&rules, &fixtures)?;

    let mut records = Records::default();
    let shared = shared_evidence(&mut records, root, &cases, &fixtures)?;
    let pointed = Pointed {
        compilers: add_compilers(&mut records, &pins, &rules, &matrix, &fixtures, &shared)?,
        libraries: add_libraries(&mut records, &pins, &rules, &matrix, &fixtures, &shared)?,
    };
    let rules_sha256 = sha256_hex(&read_bytes(&root.join(RULES))?);
    add_patterns(
        &mut records,
        &pins,
        &rules,
        &rules_sha256,
        &matrix,
        &fixtures,
        &pointed,
        &shared,
    )?;
    let toolchains = fixtures
        .iter()
        .flat_map(|fixture| fixture.toolchains.iter().map(|built| built.id.clone()))
        .collect();
    let dataset = dataset(&validators, records, &toolchains)?;
    let (image, image_root) = image(&validators, &dataset)?;
    check_image(&image, image_root, &matrix, &fixtures)?;

    let mut files: BTreeMap<String, Vec<u8>> = dataset
        .into_iter()
        .map(|(name, bytes)| (format!("{DATASET_ROOT}/{name}"), bytes))
        .collect();
    let hex: String = image_root
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    files.insert(IMAGE.to_owned(), image);
    files.insert(IMAGE_ROOT.to_owned(), format!("{hex}\n").into_bytes());
    let not_covered = cases::not_covered(root)?;
    files.insert(
        REPORT.to_owned(),
        report::render(&matrix, &fixtures, &not_covered).into_bytes(),
    );
    Ok(Built {
        files,
        rules: matrix.rules,
    })
}

/// What differs between the committed files and their rebuild.
pub fn check(root: &Path) -> Result<Vec<String>> {
    let built = build(root)?;
    let mut differences = Vec::new();
    for (name, bytes) in &built.files {
        let path = root.join(name);
        match std::fs::read(&path) {
            Ok(committed) if committed == *bytes => {}
            Ok(_) => differences.push(format!(
                "{name} differs from the rebuild of the rules and fixtures"
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                differences.push(format!("{name} is missing"));
            }
            Err(error) => return Err(Error::os(&error, &path)),
        }
    }
    let directory = root.join(DATASET_ROOT);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => Some(entries),
        // Each of its files has been reported as missing above.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(Error::os(&error, &directory)),
    };
    for entry in entries.into_iter().flatten() {
        let entry = entry.map_err(|error| Error::os(&error, &directory))?;
        let name = format!("{DATASET_ROOT}/{}", entry.file_name().to_string_lossy());
        if !built.files.contains_key(&name) {
            differences.push(format!("{name} is not part of the rebuild"));
        }
    }
    differences.sort();
    Ok(differences)
}

/// Writes the dataset, the image and its root digest below `out_root`.
pub fn write(root: &Path, out_root: &Path) -> Result<String> {
    let built = build(root)?;
    for (name, bytes) in &built.files {
        let path = out_root.join(name);
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory).map_err(|error| Error::os(&error, directory))?;
        }
        std::fs::write(&path, bytes).map_err(|error| Error::os(&error, &path))?;
    }
    Ok(format!(
        "wrote {} files to {}",
        built.files.len(),
        out_root.display()
    ))
}
