//! Go binary metadata extraction: `pclntab`, `runtime.moduledata`, build
//! info and runtime type metadata.
//!
//! The parsers are read-only and deterministic. They decode facts from a
//! linked Go ELF image (including stripped images without a symbol table or
//! section headers); they do not assign provenance or trust, and they do not
//! fabricate records for packages or symbols that are not in the binary.

pub mod buildinfo;
pub mod image;
pub mod moduledata;
pub mod pclntab;
pub mod symbol;
pub mod types;

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::go::buildinfo::BuildInfo;
use crate::go::image::Image;
use crate::go::moduledata::ModuleData;
use crate::go::pclntab::{Function, Version};
use crate::go::types::{RuntimeType, TypeDetails, TypeKind, TypeTable};
use crate::value::{Map, Value};

pub use buildinfo::BuildInfo as GoBuildInfo;
pub use image::{Image as GoImage, Section, Segment};
pub use moduledata::{Layout, ModuleData as GoModuleData, Span};
pub use pclntab::{Location, PcHeader, PcRange, Pclntab};
pub use types::{
    InterfaceMethod, MapLayout, Method, RuntimeType as GoRuntimeType, StructField,
    TypeDetails as GoTypeDetails, TypeKind as GoTypeKind, TypeTable as GoTypeTable, UncommonType,
};

/// `major.minor[.patch]` parsed from a Go version string such as `go1.25.14`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GoVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: Option<u16>,
}

impl GoVersion {
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut index = 0usize;
        while index + 3 <= bytes.len() {
            if bytes[index] == b'g' && bytes[index + 1] == b'o' && bytes[index + 2].is_ascii_digit()
            {
                let start = index + 2;
                let mut at = start;
                let parse = |at: &mut usize| -> Option<u16> {
                    let begin = *at;
                    while *at < bytes.len() && bytes[*at].is_ascii_digit() {
                        *at += 1;
                    }
                    if *at == begin {
                        return None;
                    }
                    text[begin..*at].parse().ok()
                };
                let major = parse(&mut at)?;
                if bytes.get(at) != Some(&b'.') {
                    return None;
                }
                at += 1;
                let minor = parse(&mut at)?;
                let patch = if bytes.get(at) == Some(&b'.') {
                    at += 1;
                    parse(&mut at)
                } else {
                    None
                };
                return Some(Self {
                    major,
                    minor,
                    patch,
                });
            }
            index += 1;
        }
        None
    }
}

/// Coverage of one package observed in a binary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageReport {
    pub functions: usize,
    pub named_types: usize,
    pub structs: usize,
    pub interfaces: usize,
}

impl PackageReport {
    fn to_value(&self) -> Value {
        Value::table([
            ("functions", Value::Int(self.functions as i128)),
            ("named_types", Value::Int(self.named_types as i128)),
            ("structs", Value::Int(self.structs as i128)),
            ("interfaces", Value::Int(self.interfaces as i128)),
        ])
    }
}

/// A factual summary of what the parsers read from a Go image.
///
/// This report is an extraction report, not a knowledge record: it carries no
/// verification, provenance or trust fields, and packages absent from the
/// binary are not invented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionReport {
    pub architecture: String,
    pub pointer_size: u8,
    pub min_lc: u8,
    pub go_version: Option<String>,
    pub pclntab_version: String,
    pub stripped: bool,
    pub text_start: u64,
    pub functions: usize,
    pub file_strings: usize,
    pub nfiles_header: u64,
    pub types: usize,
    pub named_types: usize,
    pub structs: usize,
    pub interfaces: usize,
    pub concrete_methods: usize,
    pub interface_methods: usize,
    pub type_kinds: BTreeMap<String, usize>,
    pub packages: BTreeMap<String, PackageReport>,
    pub warnings: Vec<String>,
}

impl ExtractionReport {
    /// Sorted names from `expected` that the binary has no function or named
    /// type for, as dead-code elimination may leave them.
    pub fn missing_packages(&self, expected: &[String]) -> Vec<String> {
        let mut missing: Vec<String> = expected
            .iter()
            .filter(|package| !self.packages.contains_key(package.as_str()))
            .cloned()
            .collect();
        missing.sort();
        missing.dedup();
        missing
    }

    /// The report as a canonical-profile value for JSONL/report output.
    pub fn to_value(&self) -> Value {
        let packages = self
            .packages
            .iter()
            .map(|(name, report)| (name.clone(), report.to_value()))
            .collect::<Map>();
        let kinds = self
            .type_kinds
            .iter()
            .map(|(name, count)| (name.clone(), Value::Int(*count as i128)))
            .collect::<Map>();
        Value::table([
            ("architecture", Value::str(&self.architecture)),
            ("pointer_size", Value::Int(i128::from(self.pointer_size))),
            ("min_lc", Value::Int(i128::from(self.min_lc))),
            (
                "go_version",
                self.go_version.as_deref().map_or(Value::None, Value::str),
            ),
            ("pclntab_version", Value::str(&self.pclntab_version)),
            ("stripped", Value::Bool(self.stripped)),
            ("text_start", Value::Int(i128::from(self.text_start))),
            ("functions", Value::Int(self.functions as i128)),
            ("file_strings", Value::Int(self.file_strings as i128)),
            ("nfiles_header", Value::Int(i128::from(self.nfiles_header))),
            ("types", Value::Int(self.types as i128)),
            ("named_types", Value::Int(self.named_types as i128)),
            ("structs", Value::Int(self.structs as i128)),
            ("interfaces", Value::Int(self.interfaces as i128)),
            (
                "concrete_methods",
                Value::Int(self.concrete_methods as i128),
            ),
            (
                "interface_methods",
                Value::Int(self.interface_methods as i128),
            ),
            ("type_kinds", Value::Dict(kinds)),
            ("packages", Value::Dict(packages)),
            (
                "warnings",
                Value::List(self.warnings.iter().map(Value::str).collect()),
            ),
        ])
    }
}

/// A linked Go ELF image with its pclntab, moduledata and build info read.
#[derive(Debug)]
pub struct GoBinary<'a> {
    image: Image<'a>,
    build_info: Option<BuildInfo>,
    module: ModuleData,
    pclntab: Pclntab<'a>,
}

fn scan_pclntab_magic(image: &Image<'_>) -> Vec<u64> {
    const MAGICS: [u32; 4] = [
        pclntab::Version::Go120.magic(),
        pclntab::Version::Go118.magic(),
        pclntab::Version::Go116.magic(),
        0xffff_fffb,
    ];
    let mut found = Vec::new();
    for segment in image.segments() {
        let Ok(bytes) = image.slice(segment.vaddr, segment.file_size) else {
            continue;
        };
        for index in 0..bytes.len().saturating_sub(3) {
            let magic = u32::from_le_bytes([
                bytes[index],
                bytes[index + 1],
                bytes[index + 2],
                bytes[index + 3],
            ]);
            if MAGICS.contains(&magic) {
                let address = segment.vaddr + index as u64;
                if !found.contains(&address) {
                    found.push(address);
                }
            }
        }
    }
    found
}

impl<'a> GoBinary<'a> {
    /// Parses a linked Go ELF64 little-endian image. A stripped image may
    /// have neither `.symtab` nor section headers.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let image = Image::parse(data)?;
        let build_info = buildinfo::find(&image);
        let mut candidates = Vec::new();
        if let Some(section) = image.section(".gopclntab") {
            if section.address != 0 {
                candidates.push(section.address);
            }
        }
        for address in scan_pclntab_magic(&image) {
            if !candidates.contains(&address) {
                candidates.push(address);
            }
        }
        if candidates.is_empty() {
            return Err(Error::value("no Go pclntab header was found in the image"));
        }
        let mut last_error = None;
        for address in candidates {
            let Ok(data_at) = image.slice_to_segment_end(address) else {
                continue;
            };
            let header = match pclntab::parse_header(data_at) {
                Ok(header) => header,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let module = match moduledata::find(&image, &header, address, build_info.as_ref()) {
                Ok(module) => module,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let pclntab = match Pclntab::parse(data_at, Some(module.text)) {
                Ok(pclntab) => pclntab,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            return Ok(Self {
                image,
                build_info,
                module,
                pclntab,
            });
        }
        Err(last_error
            .unwrap_or_else(|| Error::value("no valid Go metadata was found in the image")))
    }

    pub fn image(&self) -> &Image<'a> {
        &self.image
    }

    pub fn build_info(&self) -> Option<&BuildInfo> {
        self.build_info.as_ref()
    }

    pub fn moduledata(&self) -> &ModuleData {
        &self.module
    }

    pub fn pclntab(&self) -> &Pclntab<'a> {
        &self.pclntab
    }

    pub fn functions(&self) -> &[Function] {
        self.pclntab.functions()
    }

    /// The bytes of a function's text range, if the image maps them.
    pub fn function_bytes(&self, function: &Function) -> Result<&'a [u8]> {
        let length = function
            .end
            .checked_sub(function.entry)
            .ok_or_else(|| Error::value("function range is reversed"))?;
        self.image.slice(function.entry, length)
    }

    /// Bytes at a virtual address in the image.
    pub fn code_at(&self, address: u64, length: u64) -> Result<&'a [u8]> {
        self.image.slice(address, length)
    }

    fn version(&self) -> Option<GoVersion> {
        self.build_info
            .as_ref()
            .and_then(|info| GoVersion::parse(&info.go_version))
    }

    /// A parser over this image's runtime type metadata.
    pub fn type_table(&self) -> TypeTable<'_> {
        TypeTable::new(
            &self.image,
            &self.module,
            self.pclntab.ptr_size(),
            self.version().as_ref(),
            self.build_info.as_ref(),
        )
    }

    /// All linked runtime type descriptors.
    pub fn types(&self) -> Result<Vec<RuntimeType>> {
        self.type_table().types()
    }

    /// One runtime type descriptor by its virtual address.
    pub fn type_at(&self, address: u64) -> Result<RuntimeType> {
        self.type_table().type_at(address)
    }

    pub fn type_addresses(&self) -> Result<Vec<u64>> {
        self.type_table().type_addresses()
    }

    /// The factual extraction report for later record builders.
    pub fn report(&self) -> Result<ExtractionReport> {
        let functions = self.pclntab.functions();
        let types = self.types()?;
        let files = self.pclntab.files()?;
        let mut packages: BTreeMap<String, PackageReport> = BTreeMap::new();
        for function in functions {
            let package = symbol::symbol_package(&function.name);
            if package.is_empty() {
                continue;
            }
            packages.entry(package).or_default().functions += 1;
        }
        let mut named_types = 0usize;
        let mut structs = 0usize;
        let mut interfaces = 0usize;
        let mut concrete_methods = 0usize;
        let mut interface_methods = 0usize;
        let mut type_kinds = BTreeMap::new();
        for ty in &types {
            *type_kinds
                .entry(ty.kind.as_str().to_owned())
                .or_insert(0usize) += 1;
            if let Some(uncommon) = &ty.uncommon {
                concrete_methods += uncommon.methods.len();
            }
            match &ty.details {
                TypeDetails::Struct { .. } => structs += 1,
                TypeDetails::Interface { methods } => {
                    interfaces += 1;
                    interface_methods += methods.len();
                }
                _ => {}
            }
            if ty.named() {
                named_types += 1;
                if !ty.pkg_path.is_empty() {
                    let entry = packages.entry(ty.pkg_path.clone()).or_default();
                    entry.named_types += 1;
                    if ty.kind == TypeKind::Struct {
                        entry.structs += 1;
                    } else if ty.kind == TypeKind::Interface {
                        entry.interfaces += 1;
                    }
                }
            }
        }
        let mut warnings = Vec::new();
        if self.build_info.is_none() {
            warnings.push("no Go build info was found".to_owned());
        }
        if self.pclntab.header().header_text_start == 0 {
            warnings
                .push("pclntab textStart is zero; the text base came from moduledata".to_owned());
        }
        if self.pclntab.version() != Version::Go120 {
            warnings.push(format!(
                "pclntab version {} is older than go1.20",
                self.pclntab.version_name()
            ));
        }
        Ok(ExtractionReport {
            architecture: self.image.architecture().to_owned(),
            pointer_size: self.pclntab.ptr_size(),
            min_lc: self.pclntab.min_lc(),
            go_version: self.build_info.as_ref().map(|info| info.go_version.clone()),
            pclntab_version: self.pclntab.version_name().to_owned(),
            stripped: !self.image.has_symbol_table(),
            text_start: self.pclntab.text_start(),
            functions: functions.len(),
            file_strings: files.len(),
            nfiles_header: self.pclntab.nfiles(),
            types: types.len(),
            named_types,
            structs,
            interfaces,
            concrete_methods,
            interface_methods,
            type_kinds,
            packages,
            warnings,
        })
    }
}
