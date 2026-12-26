//! Go runtime type metadata decoding.
//!
//! The layouts follow `internal/abi/type.go` for the pinned Go lines
//! (1.23 through 1.27). Type descriptors live in the `moduledata.types`
//! range and their names are encoded `abi.Name` records whose offsets are
//! relative to `moduledata.types`.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::go::buildinfo::BuildInfo;
use crate::go::image::Image;
use crate::go::moduledata::{ModuleData, Span};
use crate::go::GoVersion;

const TFLAG_UNCOMMON: u8 = 1 << 0;
const TFLAG_EXTRA_STAR: u8 = 1 << 1;
const TFLAG_NAMED: u8 = 1 << 2;
const TFLAG_DIRECT_IFACE: u8 = 1 << 5;

/// The `abi.Kind` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeKind {
    Invalid,
    Bool,
    Int,
    Int8,
    Int16,
    Int32,
    Int64,
    Uint,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Uintptr,
    Float32,
    Float64,
    Complex64,
    Complex128,
    Array,
    Chan,
    Func,
    Interface,
    Map,
    Pointer,
    Slice,
    String,
    Struct,
    UnsafePointer,
    Unknown(u8),
}

impl TypeKind {
    pub fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Invalid,
            1 => Self::Bool,
            2 => Self::Int,
            3 => Self::Int8,
            4 => Self::Int16,
            5 => Self::Int32,
            6 => Self::Int64,
            7 => Self::Uint,
            8 => Self::Uint8,
            9 => Self::Uint16,
            10 => Self::Uint32,
            11 => Self::Uint64,
            12 => Self::Uintptr,
            13 => Self::Float32,
            14 => Self::Float64,
            15 => Self::Complex64,
            16 => Self::Complex128,
            17 => Self::Array,
            18 => Self::Chan,
            19 => Self::Func,
            20 => Self::Interface,
            21 => Self::Map,
            22 => Self::Pointer,
            23 => Self::Slice,
            24 => Self::String,
            25 => Self::Struct,
            26 => Self::UnsafePointer,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Int8 => "int8",
            Self::Int16 => "int16",
            Self::Int32 => "int32",
            Self::Int64 => "int64",
            Self::Uint => "uint",
            Self::Uint8 => "uint8",
            Self::Uint16 => "uint16",
            Self::Uint32 => "uint32",
            Self::Uint64 => "uint64",
            Self::Uintptr => "uintptr",
            Self::Float32 => "float32",
            Self::Float64 => "float64",
            Self::Complex64 => "complex64",
            Self::Complex128 => "complex128",
            Self::Array => "array",
            Self::Chan => "chan",
            Self::Func => "func",
            Self::Interface => "interface",
            Self::Map => "map",
            Self::Pointer => "ptr",
            Self::Slice => "slice",
            Self::String => "string",
            Self::Struct => "struct",
            Self::UnsafePointer => "unsafe.Pointer",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Invalid => 0,
            Self::Bool => 1,
            Self::Int => 2,
            Self::Int8 => 3,
            Self::Int16 => 4,
            Self::Int32 => 5,
            Self::Int64 => 6,
            Self::Uint => 7,
            Self::Uint8 => 8,
            Self::Uint16 => 9,
            Self::Uint32 => 10,
            Self::Uint64 => 11,
            Self::Uintptr => 12,
            Self::Float32 => 13,
            Self::Float64 => 14,
            Self::Complex64 => 15,
            Self::Complex128 => 16,
            Self::Array => 17,
            Self::Chan => 18,
            Self::Func => 19,
            Self::Interface => 20,
            Self::Map => 21,
            Self::Pointer => 22,
            Self::Slice => 23,
            Self::String => 24,
            Self::Struct => 25,
            Self::UnsafePointer => 26,
            Self::Unknown(other) => other,
        }
    }
}

/// Which map descriptor layout the toolchain emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapLayout {
    /// Pre-1.24 `OldMapType`, or `GOEXPERIMENT=noswissmap`.
    Old,
    /// Go 1.24-1.26 `SwissMapType`.
    Swiss,
    /// Go 1.27 unified `MapType`.
    Unified127,
}

impl MapLayout {
    fn descriptor_size(self) -> u64 {
        match self {
            Self::Old => 88,
            Self::Swiss => 112,
            Self::Unified127 => 136,
        }
    }
}

/// A struct field decoded from `abi.StructField`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructField {
    pub name: String,
    pub tag: Option<String>,
    pub pkg_path: Option<String>,
    pub exported: bool,
    pub embedded: bool,
    pub type_address: u64,
    pub offset: u64,
}

/// An interface method decoded from `abi.Imethod`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceMethod {
    pub name: String,
    pub type_address: u64,
}

/// A concrete method decoded from `abi.Method`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method {
    pub name: String,
    pub type_address: Option<u64>,
    pub ifn_off: i32,
    pub tfn_off: i32,
    pub ifn_address: Option<u64>,
    pub tfn_address: Option<u64>,
}

/// `abi.UncommonType` and its methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncommonType {
    pub pkg_path: String,
    pub method_count: u16,
    pub exported_count: u16,
    pub methods_offset: u32,
    pub methods: Vec<Method>,
}

/// The kind-specific part of a type descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDetails {
    Primitive,
    Array {
        elem: u64,
        slice: Option<u64>,
        len: u64,
    },
    Chan {
        elem: u64,
        direction: i32,
    },
    Func {
        in_count: u16,
        out_count: u16,
        variadic: bool,
        inputs: Vec<u64>,
        outputs: Vec<u64>,
    },
    Interface {
        methods: Vec<InterfaceMethod>,
    },
    Map {
        key: u64,
        elem: u64,
    },
    Pointer {
        elem: u64,
    },
    Slice {
        elem: u64,
    },
    Struct {
        fields: Vec<StructField>,
    },
}

/// One decoded runtime type descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeType {
    pub address: u64,
    pub size: u64,
    pub ptr_bytes: u64,
    pub hash: u32,
    pub tflag: u8,
    pub align: u8,
    pub field_align: u8,
    pub kind: TypeKind,
    pub raw_kind: u8,
    pub direct_iface: bool,
    pub equal: u64,
    pub gc_data: u64,
    pub name_offset: i32,
    pub ptr_to_this: Option<u64>,
    pub type_string: String,
    pub declared_name: Option<String>,
    pub pkg_path: String,
    pub uncommon: Option<UncommonType>,
    pub details: TypeDetails,
}

impl RuntimeType {
    pub fn kind_name(&self) -> &'static str {
        self.kind.as_str()
    }

    /// Whether the type was given a source-level name.
    pub fn named(&self) -> bool {
        self.tflag & TFLAG_NAMED != 0
    }
}

#[derive(Debug, Clone)]
struct NameData {
    name: String,
    tag: Option<String>,
    pkg_path: Option<String>,
    exported: bool,
    embedded: bool,
}

fn map_layout(version: Option<&GoVersion>, info: Option<&BuildInfo>) -> MapLayout {
    let experiment = info.and_then(|info| info.setting("GOEXPERIMENT"));
    let has = |name: &str| {
        experiment.is_some_and(|value| value.split(',').any(|part| part.trim() == name))
    };
    if let Some(version) = version {
        if version.minor >= 27 {
            return MapLayout::Unified127;
        }
        if version.minor >= 24 {
            return if has("noswissmap") {
                MapLayout::Old
            } else {
                MapLayout::Swiss
            };
        }
        return if has("swissmap") {
            MapLayout::Swiss
        } else {
            MapLayout::Old
        };
    }
    if has("noswissmap") {
        MapLayout::Old
    } else {
        MapLayout::Swiss
    }
}

/** The type metadata parser over one loaded module. */
pub struct TypeTable<'a> {
    image: &'a Image<'a>,
    types: u64,
    etypes: u64,
    text: u64,
    ptr_size: u8,
    map_layout: MapLayout,
    typelinks: Option<Span>,
    typedesclen: Option<u64>,
}

impl<'a> TypeTable<'a> {
    pub fn new(
        image: &'a Image<'a>,
        module: &ModuleData,
        ptr_size: u8,
        version: Option<&GoVersion>,
        info: Option<&BuildInfo>,
    ) -> Self {
        Self {
            image,
            types: module.types,
            etypes: module.etypes,
            text: module.text,
            ptr_size,
            map_layout: map_layout(version, info),
            typelinks: module.typelinks,
            typedesclen: module.typedesclen,
        }
    }

    pub fn map_layout(&self) -> MapLayout {
        self.map_layout
    }

    pub fn types(&self) -> Result<Vec<RuntimeType>> {
        let addresses = self.type_addresses()?;
        addresses
            .into_iter()
            .map(|address| self.type_at(address))
            .collect()
    }

    /// The addresses of the type descriptors linked for reflection.
    pub fn type_addresses(&self) -> Result<Vec<u64>> {
        if let Some(length) = self.typedesclen {
            let end = self
                .types
                .checked_add(length)
                .ok_or_else(|| Error::value("type descriptor region overflows"))?;
            let mut position = self
                .types
                .checked_add(u64::from(self.ptr_size))
                .ok_or_else(|| Error::value("type descriptor address overflows"))?;
            let mut addresses = Vec::new();
            let mut seen = 0usize;
            let limit = usize::try_from(length / 48).unwrap_or(0).saturating_add(2);
            while position < end {
                if seen >= limit {
                    return Err(Error::value("type descriptor scan does not advance"));
                }
                seen += 1;
                let aligned = align_up(position, u64::from(self.ptr_size))
                    .ok_or_else(|| Error::value("type descriptor alignment overflows"))?;
                if aligned >= end {
                    return Err(Error::value("type descriptor starts outside typedesclen"));
                }
                let parsed = self.type_at(aligned)?;
                let size = self.descriptor_size(&parsed)?;
                if size == 0 {
                    return Err(Error::value("type descriptor has zero size"));
                }
                addresses.push(aligned);
                position = aligned
                    .checked_add(size)
                    .ok_or_else(|| Error::value("type descriptor size overflows"))?;
                if position > end {
                    return Err(Error::value("type descriptor extends past typedesclen"));
                }
            }
            Ok(addresses)
        } else if let Some(span) = self.typelinks {
            let bytes = span
                .len
                .checked_mul(4)
                .ok_or_else(|| Error::value("typelinks length overflows"))?;
            let links = self
                .image
                .slice(span.address, bytes)
                .map_err(|_| Error::value("typelinks are outside the image"))?;
            let mut addresses = Vec::new();
            let mut seen_offsets = BTreeSet::new();
            for index in 0..usize::try_from(span.len)
                .map_err(|_| Error::value("typelinks length is out of range"))?
            {
                let offset = i32::from_le_bytes(
                    links[index * 4..index * 4 + 4]
                        .try_into()
                        .map_err(|_| Error::value("truncated typelink"))?,
                );
                if offset < 0 {
                    return Err(Error::value("negative typelink offset"));
                }
                let offset = u64::try_from(offset)
                    .map_err(|_| Error::value("typelink offset is out of range"))?;
                if !seen_offsets.insert(offset) {
                    return Err(Error::value("duplicate typelink offset"));
                }
                let address = self
                    .types
                    .checked_add(offset)
                    .ok_or_else(|| Error::value("typelink address overflows"))?;
                self.check_type_address(address)?;
                addresses.push(address);
            }
            Ok(addresses)
        } else {
            Err(Error::value(
                "moduledata does not locate any runtime type descriptors",
            ))
        }
    }

    fn check_type_address(&self, address: u64) -> Result<()> {
        let end = address
            .checked_add(48)
            .ok_or_else(|| Error::value("type descriptor address overflows"))?;
        if address < self.types || end > self.etypes {
            return Err(Error::value("type descriptor is outside types..etypes"));
        }
        Ok(())
    }

    fn type_region(&self) -> Result<&'a [u8]> {
        let length = self
            .etypes
            .checked_sub(self.types)
            .ok_or_else(|| Error::value("type range is reversed"))?;
        self.image
            .slice(self.types, length)
            .map_err(|_| Error::value("type range is outside the image"))
    }

    fn relative(&self, address: u64) -> Result<usize> {
        if address < self.types || address >= self.etypes {
            return Err(Error::value(
                "type metadata address is outside types..etypes",
            ));
        }
        usize::try_from(address - self.types)
            .map_err(|_| Error::value("type metadata offset is out of range"))
    }

    fn read_name_uvarint(region: &[u8], position: &mut usize, what: &str) -> Result<usize> {
        let mut value: u64 = 0;
        for index in 0..10 {
            let byte = *region
                .get(*position)
                .ok_or_else(|| Error::value(format!("truncated {what}")))?;
            *position += 1;
            if index == 9 && byte > 1 {
                return Err(Error::value(format!("{what} overflows")));
            }
            value |= u64::from(byte & 0x7f) << (7 * index);
            if byte & 0x80 == 0 {
                return usize::try_from(value)
                    .map_err(|_| Error::value(format!("{what} is out of range")));
            }
        }
        Err(Error::value(format!("{what} varint is too long")))
    }

    fn decode_name_at(&self, address: u64) -> Result<NameData> {
        let region = self.type_region()?;
        let mut position = self.relative(address)?;
        let flags = *region
            .get(position)
            .ok_or_else(|| Error::value("truncated type name flags"))?;
        position += 1;
        let length = Self::read_name_uvarint(region, &mut position, "type name length")?;
        let end = position
            .checked_add(length)
            .ok_or_else(|| Error::value("type name length overflows"))?;
        let bytes = region
            .get(position..end)
            .ok_or_else(|| Error::value("type name is outside types..etypes"))?;
        let name = std::str::from_utf8(bytes)
            .map_err(|_| Error::value("type name is not UTF-8"))?
            .to_owned();
        position = end;
        let tag = if flags & (1 << 1) != 0 {
            let length = Self::read_name_uvarint(region, &mut position, "type tag length")?;
            let end = position
                .checked_add(length)
                .ok_or_else(|| Error::value("type tag length overflows"))?;
            let bytes = region
                .get(position..end)
                .ok_or_else(|| Error::value("type tag is outside types..etypes"))?;
            let tag = std::str::from_utf8(bytes)
                .map_err(|_| Error::value("type tag is not UTF-8"))?
                .to_owned();
            position = end;
            Some(tag)
        } else {
            None
        };
        let pkg_path = if flags & (1 << 2) != 0 {
            let bytes = region
                .get(
                    position
                        ..position
                            .checked_add(4)
                            .ok_or_else(|| Error::value("pkg path offset overflows"))?,
                )
                .ok_or_else(|| Error::value("truncated pkg path offset in type name"))?;
            let offset = i32::from_le_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::value("short pkg path offset"))?,
            );
            Some(self.name_string_from_offset(offset, "pkg path")?)
        } else {
            None
        };
        Ok(NameData {
            name,
            tag,
            pkg_path,
            exported: flags & 1 != 0,
            embedded: flags & (1 << 3) != 0,
        })
    }

    fn name_string_from_offset(&self, offset: i32, what: &str) -> Result<String> {
        if offset <= 0 {
            return Err(Error::value(format!("{what} name offset is not positive")));
        }
        let address = self
            .types
            .checked_add(
                u64::try_from(offset).map_err(|_| Error::value("name offset is negative"))?,
            )
            .ok_or_else(|| Error::value("type name address overflows"))?;
        let region = self.type_region()?;
        let mut position = self.relative(address)?;
        let _flags = *region
            .get(position)
            .ok_or_else(|| Error::value(format!("truncated {what} name flags")))?;
        position += 1;
        let length = Self::read_name_uvarint(region, &mut position, what)?;
        let end = position
            .checked_add(length)
            .ok_or_else(|| Error::value(format!("{what} length overflows")))?;
        let bytes = region
            .get(position..end)
            .ok_or_else(|| Error::value(format!("{what} is outside types..etypes")))?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Error::value(format!("{what} is not UTF-8")))
    }

    fn resolve_type_offset(&self, offset: i32) -> Result<Option<u64>> {
        if offset == 0 || offset == -1 {
            return Ok(None);
        }
        if offset < 0 {
            return Err(Error::value("negative type offset"));
        }
        let address = self
            .types
            .checked_add(
                u64::try_from(offset).map_err(|_| Error::value("type offset is negative"))?,
            )
            .ok_or_else(|| Error::value("type offset address overflows"))?;
        self.check_type_address(address)?;
        Ok(Some(address))
    }

    fn read_type_pointer(&self, address: u64, what: &str) -> Result<u64> {
        let pointer = self.image.read_u64(address)?;
        if pointer == 0 {
            return Err(Error::value(format!("{what} is null")));
        }
        self.check_type_address(pointer)?;
        Ok(pointer)
    }

    fn read_optional_type_pointer(&self, address: u64, _what: &str) -> Result<Option<u64>> {
        let pointer = self.image.read_u64(address)?;
        if pointer == 0 {
            return Ok(None);
        }
        self.check_type_address(pointer)?;
        Ok(Some(pointer))
    }

    fn text_address(&self, offset: i32, what: &str) -> Result<Option<u64>> {
        if offset == -1 {
            return Ok(None);
        }
        if offset < 0 {
            return Err(Error::value(format!("negative {what} text offset")));
        }
        let address = self
            .text
            .checked_add(
                u64::try_from(offset).map_err(|_| Error::value("text offset is negative"))?,
            )
            .ok_or_else(|| Error::value(format!("{what} address overflows")))?;
        if !self.image.is_mapped(address, 1) {
            return Err(Error::value(format!("{what} address is not mapped")));
        }
        Ok(Some(address))
    }

    fn decode_uncommon(&self, address: u64) -> Result<UncommonType> {
        let end = address
            .checked_add(16)
            .ok_or_else(|| Error::value("uncommon type address overflows"))?;
        if address < self.types || end > self.etypes {
            return Err(Error::value("uncommon type is outside types..etypes"));
        }
        let pkg_off = self.image.read_i32(address)?;
        let method_count = self.image.read_u16(address + 4)?;
        let exported_count = self.image.read_u16(address + 6)?;
        if exported_count > method_count {
            return Err(Error::value(
                "uncommon exported method count exceeds method count",
            ));
        }
        let methods_offset = self.image.read_u32(address + 8)?;
        let pkg_path = if pkg_off == 0 {
            String::new()
        } else {
            self.name_string_from_offset(pkg_off, "uncommon package path")?
        };
        let methods_address = address
            .checked_add(u64::from(methods_offset))
            .ok_or_else(|| Error::value("uncommon methods offset overflows"))?;
        let methods_bytes = u64::from(method_count)
            .checked_mul(16)
            .ok_or_else(|| Error::value("uncommon methods size overflows"))?;
        if method_count > 0 && !self.image.is_mapped(methods_address, methods_bytes) {
            return Err(Error::value("uncommon methods are outside the image"));
        }
        let region_size = self.etypes - self.types;
        if methods_bytes > region_size {
            return Err(Error::value("uncommon methods exceed the type range"));
        }
        let mut methods = Vec::with_capacity(usize::from(method_count));
        for index in 0..usize::from(method_count) {
            let item = methods_address + (index as u64) * 16;
            let name_off = self.image.read_i32(item)?;
            let mtyp_off = self.image.read_i32(item + 4)?;
            let ifn_off = self.image.read_i32(item + 8)?;
            let tfn_off = self.image.read_i32(item + 12)?;
            let name = self.name_string_from_offset(name_off, "method name")?;
            let type_address = self.resolve_type_offset(mtyp_off)?;
            let ifn_address = self.text_address(ifn_off, "method interface entry")?;
            let tfn_address = self.text_address(tfn_off, "method text entry")?;
            methods.push(Method {
                name,
                type_address,
                ifn_off,
                tfn_off,
                ifn_address,
                tfn_address,
            });
        }
        Ok(UncommonType {
            pkg_path,
            method_count,
            exported_count,
            methods_offset,
            methods,
        })
    }

    fn declared_name_from_string(type_string: &str, named: bool) -> Option<String> {
        if !named {
            return None;
        }
        let bytes = type_string.as_bytes();
        let mut index = bytes.len();
        let mut brackets = 0i32;
        while index > 0 {
            index -= 1;
            match bytes[index] {
                b']' => brackets += 1,
                b'[' => brackets -= 1,
                b'.' if brackets == 0 => {
                    return Some(type_string[index + 1..].to_owned());
                }
                _ => {}
            }
        }
        Some(type_string.to_owned())
    }

    /// Parses one type descriptor at `address`.
    pub fn type_at(&self, address: u64) -> Result<RuntimeType> {
        self.check_type_address(address)?;
        let size = self.image.read_u64(address)?;
        let ptr_bytes = self.image.read_u64(address + 8)?;
        let hash = self.image.read_u32(address + 16)?;
        let tflag = self.image.read_u8(address + 20)?;
        let align = self.image.read_u8(address + 21)?;
        let field_align = self.image.read_u8(address + 22)?;
        let raw_kind = self.image.read_u8(address + 23)?;
        let kind_byte = raw_kind & 0x1f;
        let kind = TypeKind::from_u8(kind_byte);
        if kind == TypeKind::Invalid || matches!(kind, TypeKind::Unknown(_)) {
            return Err(Error::value(format!(
                "invalid runtime type kind {raw_kind:#x}"
            )));
        }
        if align == 0 || field_align == 0 {
            return Err(Error::value("runtime type has zero alignment"));
        }
        let equal = self.image.read_u64(address + 24)?;
        let gc_data = self.image.read_u64(address + 32)?;
        let name_offset = self.image.read_i32(address + 40)?;
        let ptr_to_this_offset = self.image.read_i32(address + 44)?;
        if name_offset == 0 {
            return Err(Error::value("runtime type has no name offset"));
        }
        let name_data = self.decode_name_at(
            self.types
                .checked_add(
                    u64::try_from(name_offset)
                        .map_err(|_| Error::value("runtime type name offset is negative"))?,
                )
                .ok_or_else(|| Error::value("runtime type name address overflows"))?,
        )?;
        let mut type_string = name_data.name;
        if tflag & TFLAG_EXTRA_STAR != 0 {
            if !type_string.starts_with('*') {
                return Err(Error::value(
                    "runtime type has an extra star without a star prefix",
                ));
            }
            type_string = type_string[1..].to_owned();
        }
        let ptr_to_this = self.resolve_type_offset(ptr_to_this_offset)?;

        let mut declared_pkg_path: Option<String> = None;
        let (details, base_size) = match kind {
            TypeKind::Struct => {
                let pkg_pointer = self.image.read_u64(address + 48)?;
                if pkg_pointer != 0 {
                    declared_pkg_path = Some(self.decode_name_at(pkg_pointer)?.name);
                }
                let fields_address = self.image.read_u64(address + 56)?;
                let fields_len = self.image.read_u64(address + 64)?;
                let fields_cap = self.image.read_u64(address + 72)?;
                if fields_cap < fields_len {
                    return Err(Error::value("struct fields capacity is less than length"));
                }
                let region_size = self.etypes - self.types;
                if fields_len > region_size / 24
                    || fields_len
                        .checked_mul(24)
                        .is_none_or(|bytes| bytes > region_size)
                {
                    return Err(Error::value("struct field count is too large"));
                }
                if fields_len > 0 && !self.image.is_mapped(fields_address, fields_len * 24) {
                    return Err(Error::value("struct fields are outside the image"));
                }
                let mut fields = Vec::with_capacity(usize::try_from(fields_len).unwrap_or(0));
                for index in 0..fields_len {
                    let item = fields_address + index * 24;
                    let name_pointer = self.image.read_u64(item)?;
                    if name_pointer == 0 {
                        return Err(Error::value("struct field has a null name"));
                    }
                    let type_address = self.read_type_pointer(item + 8, "struct field type")?;
                    let offset = self.image.read_u64(item + 16)?;
                    let name = self.decode_name_at(name_pointer)?;
                    fields.push(StructField {
                        name: name.name,
                        tag: name.tag,
                        pkg_path: name.pkg_path,
                        exported: name.exported,
                        embedded: name.embedded,
                        type_address,
                        offset,
                    });
                }
                (TypeDetails::Struct { fields }, 80u64)
            }
            TypeKind::Interface => {
                let pkg_pointer = self.image.read_u64(address + 48)?;
                if pkg_pointer != 0 {
                    declared_pkg_path = Some(self.decode_name_at(pkg_pointer)?.name);
                }
                let methods_address = self.image.read_u64(address + 56)?;
                let methods_len = self.image.read_u64(address + 64)?;
                let methods_cap = self.image.read_u64(address + 72)?;
                if methods_cap < methods_len {
                    return Err(Error::value(
                        "interface methods capacity is less than length",
                    ));
                }
                let region_size = self.etypes - self.types;
                if methods_len > region_size / 8
                    || methods_len
                        .checked_mul(8)
                        .is_none_or(|bytes| bytes > region_size)
                {
                    return Err(Error::value("interface method count is too large"));
                }
                if methods_len > 0 && !self.image.is_mapped(methods_address, methods_len * 8) {
                    return Err(Error::value("interface methods are outside the image"));
                }
                let mut methods = Vec::with_capacity(usize::try_from(methods_len).unwrap_or(0));
                for index in 0..methods_len {
                    let item = methods_address + index * 8;
                    let name_off = self.image.read_i32(item)?;
                    let type_off = self.image.read_i32(item + 4)?;
                    let name = self.name_string_from_offset(name_off, "interface method name")?;
                    let type_address = self
                        .resolve_type_offset(type_off)?
                        .ok_or_else(|| Error::value("interface method has no type"))?;
                    methods.push(InterfaceMethod { name, type_address });
                }
                (TypeDetails::Interface { methods }, 80u64)
            }
            TypeKind::Func => {
                let in_count = self.image.read_u16(address + 48)?;
                let out_word = self.image.read_u16(address + 50)?;
                let variadic = out_word & 0x8000 != 0;
                let out_count = out_word & 0x7fff;
                let count = u64::from(in_count) + u64::from(out_count);
                let uncommon_present = tflag & TFLAG_UNCOMMON != 0;
                let parameters = address
                    .checked_add(56 + if uncommon_present { 16 } else { 0 })
                    .ok_or_else(|| Error::value("function type parameters address overflows"))?;
                let region_size = self.etypes - self.types;
                if count > region_size / 8
                    || count.checked_mul(8).is_none_or(|bytes| bytes > region_size)
                {
                    return Err(Error::value("function type parameter count is too large"));
                }
                if count > 0 && !self.image.is_mapped(parameters, count * 8) {
                    return Err(Error::value(
                        "function type parameters are outside the image",
                    ));
                }
                let mut inputs = Vec::with_capacity(usize::from(in_count));
                for index in 0..u64::from(in_count) {
                    let address = self.image.read_u64(parameters + index * 8)?;
                    if address == 0 {
                        return Err(Error::value("function type has a null parameter"));
                    }
                    self.check_type_address(address)?;
                    inputs.push(address);
                }
                let mut outputs = Vec::with_capacity(usize::from(out_count));
                for index in 0..u64::from(out_count) {
                    let address = self
                        .image
                        .read_u64(parameters + (u64::from(in_count) + index) * 8)?;
                    if address == 0 {
                        return Err(Error::value("function type has a null result"));
                    }
                    self.check_type_address(address)?;
                    outputs.push(address);
                }
                (
                    TypeDetails::Func {
                        in_count,
                        out_count,
                        variadic,
                        inputs,
                        outputs,
                    },
                    56u64,
                )
            }
            TypeKind::Array => {
                let elem = self.read_type_pointer(address + 48, "array element type")?;
                let slice = self.read_optional_type_pointer(address + 56, "array slice type")?;
                let len = self.image.read_u64(address + 64)?;
                (TypeDetails::Array { elem, slice, len }, 72u64)
            }
            TypeKind::Chan => {
                let elem = self.read_type_pointer(address + 48, "channel element type")?;
                let direction_value = self.image.read_u64(address + 56)?;
                let direction = i32::try_from(direction_value)
                    .map_err(|_| Error::value("channel direction is out of range"))?;
                (TypeDetails::Chan { elem, direction }, 64u64)
            }
            TypeKind::Map => {
                let key = self.read_type_pointer(address + 48, "map key type")?;
                let elem = self.read_type_pointer(address + 56, "map element type")?;
                (
                    TypeDetails::Map { key, elem },
                    self.map_layout.descriptor_size(),
                )
            }
            TypeKind::Pointer => {
                let elem = self.read_type_pointer(address + 48, "pointer element type")?;
                (TypeDetails::Pointer { elem }, 56u64)
            }
            TypeKind::Slice => {
                let elem = self.read_type_pointer(address + 48, "slice element type")?;
                (TypeDetails::Slice { elem }, 56u64)
            }
            TypeKind::String | TypeKind::UnsafePointer => (TypeDetails::Primitive, 48u64),
            TypeKind::Bool
            | TypeKind::Int
            | TypeKind::Int8
            | TypeKind::Int16
            | TypeKind::Int32
            | TypeKind::Int64
            | TypeKind::Uint
            | TypeKind::Uint8
            | TypeKind::Uint16
            | TypeKind::Uint32
            | TypeKind::Uint64
            | TypeKind::Uintptr
            | TypeKind::Float32
            | TypeKind::Float64
            | TypeKind::Complex64
            | TypeKind::Complex128 => (TypeDetails::Primitive, 48u64),
            TypeKind::Invalid | TypeKind::Unknown(_) => unreachable!(),
        };

        let uncommon = if tflag & TFLAG_UNCOMMON != 0 {
            let uncommon_address = address
                .checked_add(base_size)
                .ok_or_else(|| Error::value("uncommon type address overflows"))?;
            Some(self.decode_uncommon(uncommon_address)?)
        } else {
            None
        };
        let pkg_path = uncommon
            .as_ref()
            .map(|uncommon| uncommon.pkg_path.clone())
            .or(declared_pkg_path)
            .unwrap_or_default();
        let direct_iface = raw_kind & 0x20 != 0 || tflag & TFLAG_DIRECT_IFACE != 0;
        let declared_name = Self::declared_name_from_string(&type_string, tflag & TFLAG_NAMED != 0);
        Ok(RuntimeType {
            address,
            size,
            ptr_bytes,
            hash,
            tflag,
            align,
            field_align,
            kind,
            raw_kind,
            direct_iface,
            equal,
            gc_data,
            name_offset,
            ptr_to_this,
            type_string,
            declared_name,
            pkg_path,
            uncommon,
            details,
        })
    }

    fn descriptor_size(&self, ty: &RuntimeType) -> Result<u64> {
        let base = match ty.kind {
            TypeKind::Struct => 80,
            TypeKind::Interface => 80,
            TypeKind::Func => 56,
            TypeKind::Map => self.map_layout.descriptor_size(),
            TypeKind::Array => 72,
            TypeKind::Chan => 64,
            TypeKind::Pointer | TypeKind::Slice => 56,
            TypeKind::Invalid | TypeKind::Unknown(_) => {
                return Err(Error::value("invalid type kind"))
            }
            _ => 48,
        };
        let mut total = base;
        if let Some(uncommon) = &ty.uncommon {
            total = total
                .checked_add(16)
                .ok_or_else(|| Error::value("type descriptor size overflows"))?;
            let methods = u64::try_from(uncommon.methods.len())
                .map_err(|_| Error::value("method count is out of range"))?
                .checked_mul(16)
                .ok_or_else(|| Error::value("type methods size overflows"))?;
            total = total
                .checked_add(methods)
                .ok_or_else(|| Error::value("type descriptor size overflows"))?;
        }
        total = match &ty.details {
            TypeDetails::Struct { fields } => total
                .checked_add(
                    u64::try_from(fields.len())
                        .map_err(|_| Error::value("field count is out of range"))?
                        .checked_mul(24)
                        .ok_or_else(|| Error::value("struct fields size overflows"))?,
                )
                .ok_or_else(|| Error::value("type descriptor size overflows"))?,
            TypeDetails::Interface { methods } => total
                .checked_add(
                    u64::try_from(methods.len())
                        .map_err(|_| Error::value("interface method count is out of range"))?
                        .checked_mul(8)
                        .ok_or_else(|| Error::value("interface methods size overflows"))?,
                )
                .ok_or_else(|| Error::value("type descriptor size overflows"))?,
            TypeDetails::Func {
                inputs, outputs, ..
            } => total
                .checked_add(
                    u64::try_from(inputs.len() + outputs.len())
                        .map_err(|_| Error::value("parameter count is out of range"))?
                        .checked_mul(8)
                        .ok_or_else(|| Error::value("function type parameters size overflows"))?,
                )
                .ok_or_else(|| Error::value("type descriptor size overflows"))?,
            _ => total,
        };
        Ok(total)
    }
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return Some(value);
    }
    let mask = alignment - 1;
    value.checked_add(mask).map(|value| value & !mask)
}
