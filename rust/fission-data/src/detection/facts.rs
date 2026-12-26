//! What detection reads from a binary, and what a fixture keeps of it.
//!
//! A fixture keeps only the printable strings that a condition of the rules
//! can match, in the sections that conditions name. [`Needles::sha256`] says
//! for which conditions they were kept.

use std::collections::{BTreeMap, BTreeSet};

use fission_kb::detection::{BinaryFacts, BinaryFormat, LinkerVersion, RuleSet};
use object::read::elf::{ElfFile64, FileHeader};
use object::read::{Object, ObjectSection};
use object::{elf, Architecture, Endianness};

use crate::error::{Error, Result};
use crate::kb::common::{invalid, sha256_hex, strings, text_at};
use crate::value::Value;

/// A string longer than this is cut around each match.
const WHOLE_STRING: usize = 1024;
/// Bytes of a long string that are kept before and after a match.
const BEFORE: usize = 256;
const AFTER: usize = 512;
/// Most strings of one section that are kept for one condition.
const PER_NEEDLE: usize = 8;

/// A named section and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// The facts of one binary, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binary {
    pub format: BinaryFormat,
    pub architecture: String,
    pub sections: Vec<Section>,
    pub required_versions: Vec<String>,
    pub rich_header: Option<bool>,
    pub linker_version: Option<LinkerVersion>,
}

/// One text a condition looks for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Needle {
    text: String,
    /// The whole string has to be the text.
    equals: bool,
}

/// The texts that the conditions of a rule file look for, by format and
/// section.
#[derive(Debug, Clone)]
pub struct Needles(BTreeMap<(&'static str, String), BTreeSet<Needle>>);

/// The name of a binary format as rules and fixtures write it.
fn format_name(format: BinaryFormat) -> Result<&'static str> {
    match format {
        BinaryFormat::Elf => Ok("elf"),
        BinaryFormat::Pe => Ok("pe"),
        BinaryFormat::MachO => Err(invalid("Mach-O files are not supported")),
    }
}

impl Needles {
    pub fn of(rules: &RuleSet) -> Result<Self> {
        let mut needles = BTreeMap::<_, BTreeSet<Needle>>::new();
        for rule in rules.rules() {
            let format = format_name(rule.binary_format())?;
            let payload = rule.record_payload("");
            for list in ["requires", "excludes"] {
                let conditions = payload[list].as_array().into_iter().flatten();
                for wanted in conditions.filter_map(|condition| condition.get("section_string")) {
                    let equals = wanted.get("equals").is_some();
                    let text = wanted[if equals { "equals" } else { "contains" }].as_str();
                    let (Some(section), Some(text)) = (wanted["section"].as_str(), text) else {
                        return Err(invalid(format!(
                            "rule {}: a section condition names no section or text",
                            rule.id()
                        )));
                    };
                    needles
                        .entry((format, section.to_owned()))
                        .or_default()
                        .insert(Needle {
                            text: text.to_owned(),
                            equals,
                        });
                }
            }
        }
        Ok(Self(needles))
    }

    /// The digest of the sections and texts that the conditions of `format`
    /// look for. A rule of another format does not change it.
    #[must_use]
    pub fn sha256(&self, format: BinaryFormat) -> String {
        let wanted = format_name(format).unwrap_or_default();
        let mut listed = String::new();
        for ((format, section), needles) in &self.0 {
            if *format != wanted {
                continue;
            }
            for needle in needles {
                let kind = if needle.equals { "equals" } else { "contains" };
                listed.push_str(&format!("{format}\t{section}\t{kind}\t{:?}\n", needle.text));
            }
        }
        sha256_hex(listed.as_bytes())
    }

    fn of_section(&self, format: &'static str, section: &str) -> Option<&BTreeSet<Needle>> {
        self.0.get(&(format, section.to_owned()))
    }
}

/// The printable strings of `bytes`, as the matcher reads them.
fn printable_strings(bytes: &[u8]) -> impl Iterator<Item = &str> {
    bytes
        .split(|byte| !(*byte == b'\t' || (b' '..=b'~').contains(byte)))
        .filter(|run| !run.is_empty())
        // Printable runs are ASCII, so this does not fail.
        .filter_map(|run| std::str::from_utf8(run).ok())
}

/// The strings of `bytes` that a needle matches, the long ones cut around it.
fn matching_strings<'a>(bytes: &'a [u8], needles: &BTreeSet<Needle>) -> Vec<&'a str> {
    let mut kept: Vec<&str> = Vec::new();
    let mut counts = BTreeMap::<&Needle, usize>::new();
    for run in printable_strings(bytes) {
        for needle in needles {
            let starts: Vec<usize> = if needle.equals {
                (run == needle.text).then_some(0).into_iter().collect()
            } else {
                run.match_indices(&needle.text).map(|(at, _)| at).collect()
            };
            for at in starts {
                let count = counts.entry(needle).or_default();
                if *count == PER_NEEDLE {
                    break;
                }
                let part = if run.len() <= WHOLE_STRING {
                    run
                } else {
                    let end = (at + needle.text.len() + AFTER).min(run.len());
                    &run[at.saturating_sub(BEFORE)..end]
                };
                if !kept.contains(&part) {
                    kept.push(part);
                    *count += 1;
                }
            }
        }
    }
    kept
}

/// Strings as the bytes of a section, each ended by a NUL.
fn joined<'a>(strings: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for string in strings {
        bytes.extend_from_slice(string.as_bytes());
        bytes.push(0);
    }
    bytes
}

fn architecture_name(architecture: Architecture) -> String {
    match architecture {
        Architecture::X86_64 => "x86_64".to_owned(),
        Architecture::I386 => "x86".to_owned(),
        Architecture::Aarch64 => "aarch64".to_owned(),
        Architecture::Arm => "arm".to_owned(),
        Architecture::Riscv64 => "riscv64".to_owned(),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

/// The symbol versions that an ELF file requires, in the order it lists them.
fn required_versions<Elf: FileHeader<Endian = Endianness>>(
    file: &object::read::elf::ElfFile<'_, Elf>,
) -> object::read::Result<Vec<String>> {
    let (endian, data) = (file.endian(), file.data());
    let sections = file.elf_section_table();
    let mut versions = Vec::new();
    let Some((mut libraries, link)) = sections.gnu_verneed(endian, data)? else {
        return Ok(versions);
    };
    let names = sections.strings(endian, data, link)?;
    while let Some((_, mut required)) = libraries.next()? {
        while let Some(version) = required.next()? {
            versions.push(String::from_utf8_lossy(version.name(endian, names)?).into_owned());
        }
    }
    Ok(versions)
}

fn sections<'data>(file: &impl Object<'data>) -> object::read::Result<Vec<Section>> {
    file.sections()
        .map(|section| {
            Ok(Section {
                name: section.name()?.to_owned(),
                bytes: section.data()?.to_vec(),
            })
        })
        .collect()
}

impl Binary {
    /// Reads a 64-bit ELF file.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let unreadable =
            |error: object::read::Error| invalid(format!("unreadable binary: {error}"));
        if !data.starts_with(&elf::ELFMAG) {
            return Err(invalid("not an ELF file"));
        }
        let file = ElfFile64::<Endianness>::parse(data).map_err(unreadable)?;
        Ok(Self {
            format: BinaryFormat::Elf,
            architecture: architecture_name(file.architecture()),
            sections: sections(&file).map_err(unreadable)?,
            required_versions: required_versions(&file).map_err(unreadable)?,
            rich_header: None,
            linker_version: None,
        })
    }

    /// The facts as the rules take them.
    #[must_use]
    pub fn facts(&self) -> BinaryFacts<'_> {
        let mut facts = BinaryFacts::new(self.format, &self.architecture);
        facts.sections = self
            .sections
            .iter()
            .map(|section| fission_kb::detection::Section {
                name: &section.name,
                bytes: &section.bytes,
            })
            .collect();
        facts.required_versions = self.required_versions.iter().map(String::as_str).collect();
        facts.rich_header = self.rich_header;
        facts.linker_version = self.linker_version;
        facts
    }

    /// These facts with only what a condition can match.
    #[must_use]
    pub fn pruned(&self, needles: &Needles) -> Self {
        let format = format_name(self.format).unwrap_or_default();
        let sections = self
            .sections
            .iter()
            .filter_map(|section| {
                let needles = needles.of_section(format, &section.name)?;
                Some(Section {
                    name: section.name.clone(),
                    bytes: joined(matching_strings(&section.bytes, needles)),
                })
            })
            .collect();
        Self {
            sections,
            ..self.clone()
        }
    }

    /// The `facts` of a fixture.
    pub fn to_value(&self) -> Result<Value> {
        let sections = self
            .sections
            .iter()
            .map(|section| {
                Value::table([
                    ("name", Value::str(section.name.as_str())),
                    (
                        "strings",
                        strings(printable_strings(&section.bytes).collect::<Vec<_>>()),
                    ),
                ])
            })
            .collect();
        let linker = self.linker_version.map_or(Value::None, |version| {
            Value::table([
                ("major", Value::Int(i128::from(version.major))),
                ("minor", Value::Int(i128::from(version.minor))),
            ])
        });
        Ok(Value::table([
            ("format", Value::str(format_name(self.format)?)),
            ("architecture", Value::str(self.architecture.as_str())),
            ("sections", Value::List(sections)),
            ("required_versions", strings(&self.required_versions)),
            (
                "rich_header",
                self.rich_header.map_or(Value::None, Value::Bool),
            ),
            ("linker_version", linker),
        ]))
    }

    /// The facts that a fixture records.
    pub fn from_value(value: &Value) -> Result<Self> {
        let format = match text_at(value, "format")? {
            "elf" => BinaryFormat::Elf,
            "pe" => BinaryFormat::Pe,
            other => return Err(invalid(format!("unknown binary format {other:?}"))),
        };
        let texts = |value: &Value| -> Result<Vec<String>> {
            value
                .items()?
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect()
        };
        let sections = value
            .at("sections")?
            .items()?
            .iter()
            .map(|section| {
                let strings = texts(section.at("strings")?)?;
                Ok(Section {
                    name: text_at(section, "name")?.to_owned(),
                    bytes: joined(strings.iter().map(String::as_str)),
                })
            })
            .collect::<Result<_>>()?;
        let rich_header = match value.at("rich_header")? {
            Value::None => None,
            Value::Bool(found) => Some(*found),
            _ => return Err(invalid("rich_header is not a boolean")),
        };
        let byte = |value: &Value, key: &str| -> Result<u8> {
            match value.at(key)? {
                Value::Int(number) => {
                    u8::try_from(*number).map_err(|_| Error::value("a linker version is too large"))
                }
                _ => Err(invalid("a linker version is not a number")),
            }
        };
        let linker_version = match value.at("linker_version")? {
            Value::None => None,
            version => Some(LinkerVersion {
                major: byte(version, "major")?,
                minor: byte(version, "minor")?,
            }),
        };
        Ok(Self {
            format,
            architecture: text_at(value, "architecture")?.to_owned(),
            sections,
            required_versions: texts(value.at("required_versions")?)?,
            rich_header,
            linker_version,
        })
    }
}
