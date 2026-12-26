//! Synthetic Go ELF fixtures and negative tests for the pclntab, moduledata
//! and runtime type metadata parsers, plus an optional live comparison with
//! `go tool` when a Go toolchain is available.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fission_data::go::pclntab::Pclntab;
use fission_data::go::symbol::{symbol_base_name, symbol_package, symbol_receiver};
use fission_data::go::types::{MapLayout, TypeDetails, TypeKind};
use fission_data::go::{GoBinary, GoVersion};

const TEXT_BASE: u64 = 0x401000;
const TEXT_SIZE: usize = 0x1000;
const TEXT_OFFSET: u64 = 0x1000;
const RO_VADDR: u64 = 0x4e0000;
const RO_SIZE: usize = 0x4000;
const RO_OFFSET: u64 = 0x2000;
const RW_VADDR: u64 = 0x560000;
const RW_SIZE: usize = 0x2000;
const RW_OFFSET: u64 = 0x6000;
const TYPES_OFFSET: usize = 0x1000;
const MODULEDATA_OFFSET: usize = 0x1000;
const TYPES_BASE: u64 = RO_VADDR + TYPES_OFFSET as u64;
const MODULEDATA_ADDR: u64 = RW_VADDR + MODULEDATA_OFFSET as u64;
const MODULEDATA_SIZE: usize = 384;
const SHOFF: u64 = 0x8000;
const SHSTR_OFF: u64 = 0x8400;

// ---------------------------------------------------------------------------
// Pclntab fixture builder
// ---------------------------------------------------------------------------

fn push_uvarint32(out: &mut Vec<u8>, value: u32) {
    let mut value = value;
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn zigzag(delta: i64) -> u32 {
    let encoded = if delta >= 0 {
        (delta as u64) * 2
    } else {
        ((-delta) as u64) * 2 - 1
    };
    u32::try_from(encoded).expect("zigzag fits u32")
}

fn add_pc_table(pctab: &mut Vec<u8>, records: &[(i32, u32)]) -> u32 {
    let offset = u32::try_from(pctab.len()).unwrap();
    let mut previous = -1i64;
    for &(value, pc_delta) in records {
        let delta = i64::from(value) - previous;
        push_uvarint32(pctab, zigzag(delta));
        push_uvarint32(pctab, pc_delta);
        previous = i64::from(value);
    }
    pctab.push(0);
    offset
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn write_u32_at(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64_at(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_u16_at(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

#[allow(dead_code)]
struct PclnLayout {
    funcname_offset: usize,
    cu_offset: usize,
    filetab_offset: usize,
    pctab_offset: usize,
    pcln_offset: usize,
    pcsp: [u32; 2],
    pcfile: [u32; 2],
    pcln: [u32; 2],
}

struct BuiltPclntab {
    data: Vec<u8>,
    layout: PclnLayout,
}

fn build_pclntab(text_field: u64) -> BuiltPclntab {
    let name0 = "example.com/demo.main";
    let name1 = "example.com/demo.add";
    let mut funcnametab = Vec::new();
    funcnametab.extend_from_slice(name0.as_bytes());
    funcnametab.push(0);
    let name1_offset = funcnametab.len() as u32;
    funcnametab.extend_from_slice(name1.as_bytes());
    funcnametab.push(0);

    let mut cutab = Vec::new();
    cutab.extend_from_slice(&0u32.to_le_bytes());
    cutab.extend_from_slice(&13u32.to_le_bytes());

    let file0 = "demo/main.go";
    let file1 = "demo/other.go";
    let mut filetab = Vec::new();
    filetab.extend_from_slice(file0.as_bytes());
    filetab.push(0);
    let file1_offset = filetab.len() as u32;
    assert_eq!(file1_offset, 13);
    filetab.extend_from_slice(file1.as_bytes());
    filetab.push(0);

    let mut pctab = vec![0u8];
    let pcsp0 = add_pc_table(&mut pctab, &[(8, 0x10), (16, 0x10)]);
    let pcsp1 = add_pc_table(&mut pctab, &[(0, 0x20)]);
    let pcfile0 = add_pc_table(&mut pctab, &[(0, 0x20)]);
    let pcfile1 = add_pc_table(&mut pctab, &[(0, 0x20)]);
    let pcln0 = add_pc_table(&mut pctab, &[(10, 0x10), (11, 0x10)]);
    let pcln1 = add_pc_table(&mut pctab, &[(20, 0x20)]);

    // Two functions: 24 bytes of ftab (two pairs plus the sentinel and
    // alignment padding), then func0 at 24 with one pcdata and one funcdata
    // word, then func1 at 80.
    let mut pcln = vec![0u8; 16];
    write_u32_at(&mut pcln, 0, 0);
    write_u32_at(&mut pcln, 4, 24);
    write_u32_at(&mut pcln, 8, 0x20);
    write_u32_at(&mut pcln, 12, 80);
    pcln.extend_from_slice(&0x40u32.to_le_bytes());
    pcln.extend_from_slice(&[0u8; 4]);
    assert_eq!(pcln.len(), 24);
    let func0 = pcln.len();
    assert_eq!(func0, 24);
    let mut record0 = vec![0u8; 44 + 8];
    write_u32_at(&mut record0, 0, 0);
    write_u32_at(&mut record0, 4, 0);
    write_u32_at(&mut record0, 8, 16);
    write_u32_at(&mut record0, 12, 0);
    write_u32_at(&mut record0, 16, pcsp0);
    write_u32_at(&mut record0, 20, pcfile0);
    write_u32_at(&mut record0, 24, pcln0);
    write_u32_at(&mut record0, 28, 1);
    write_u32_at(&mut record0, 32, 0);
    write_u32_at(&mut record0, 36, 10);
    record0[40] = 0;
    record0[41] = 1;
    record0[42] = 0;
    record0[43] = 1;
    write_u32_at(&mut record0, 44, 0x1234_5678);
    write_u32_at(&mut record0, 48, 0xffff_ffff);
    pcln.extend_from_slice(&record0);
    pcln.resize(align_up(pcln.len(), 8), 0);
    let func1 = pcln.len();
    assert_eq!(func1, 80);
    let mut record1 = vec![0u8; 44];
    write_u32_at(&mut record1, 0, 0x20);
    write_u32_at(&mut record1, 4, name1_offset);
    write_u32_at(&mut record1, 8, 8);
    write_u32_at(&mut record1, 12, 4);
    write_u32_at(&mut record1, 16, pcsp1);
    write_u32_at(&mut record1, 20, pcfile1);
    write_u32_at(&mut record1, 24, pcln1);
    write_u32_at(&mut record1, 28, 0);
    write_u32_at(&mut record1, 32, 1);
    write_u32_at(&mut record1, 36, 20);
    record1[40] = 0;
    record1[41] = 0;
    record1[42] = 0;
    record1[43] = 0;
    pcln.extend_from_slice(&record1);

    let header_size = 72usize;
    let funcname_offset = header_size;
    let cu_offset = align_up(funcname_offset + funcnametab.len(), 8);
    let filetab_offset = align_up(cu_offset + cutab.len(), 8);
    let pctab_offset = align_up(filetab_offset + filetab.len(), 8);
    let pcln_offset = align_up(pctab_offset + pctab.len(), 8);
    let total = pcln_offset + pcln.len();
    let mut data = vec![0u8; total];
    write_u32_at(&mut data, 0, 0xffff_fff1);
    data[4] = 0;
    data[5] = 0;
    data[6] = 1;
    data[7] = 8;
    write_u64_at(&mut data, 8, 2);
    write_u64_at(&mut data, 16, 2);
    write_u64_at(&mut data, 24, text_field);
    write_u64_at(&mut data, 32, funcname_offset as u64);
    write_u64_at(&mut data, 40, cu_offset as u64);
    write_u64_at(&mut data, 48, filetab_offset as u64);
    write_u64_at(&mut data, 56, pctab_offset as u64);
    write_u64_at(&mut data, 64, pcln_offset as u64);
    data[funcname_offset..funcname_offset + funcnametab.len()].copy_from_slice(&funcnametab);
    data[cu_offset..cu_offset + cutab.len()].copy_from_slice(&cutab);
    data[filetab_offset..filetab_offset + filetab.len()].copy_from_slice(&filetab);
    data[pctab_offset..pctab_offset + pctab.len()].copy_from_slice(&pctab);
    data[pcln_offset..pcln_offset + pcln.len()].copy_from_slice(&pcln);
    BuiltPclntab {
        data,
        layout: PclnLayout {
            funcname_offset,
            cu_offset,
            filetab_offset,
            pctab_offset,
            pcln_offset,
            pcsp: [pcsp0, pcsp1],
            pcfile: [pcfile0, pcfile1],
            pcln: [pcln0, pcln1],
        },
    }
}

// ---------------------------------------------------------------------------
// Runtime type fixture builder
// ---------------------------------------------------------------------------

struct Arena {
    data: Vec<u8>,
}

impl Arena {
    fn new() -> Self {
        Self { data: Vec::new() }
    }

    fn alloc(&mut self, alignment: usize, size: usize) -> u64 {
        let offset = align_up(self.data.len(), alignment);
        self.data.resize(offset + size, 0);
        offset as u64
    }

    fn alloc_bytes(&mut self, bytes: &[u8]) -> u64 {
        let offset = self.alloc(1, bytes.len());
        self.put_bytes(offset, bytes);
        offset
    }

    fn put_bytes(&mut self, offset: u64, bytes: &[u8]) {
        let offset = offset as usize;
        self.data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn put_u64(&mut self, offset: u64, value: u64) {
        self.put_bytes(offset, &value.to_le_bytes());
    }

    fn put_u32(&mut self, offset: u64, value: u32) {
        self.put_bytes(offset, &value.to_le_bytes());
    }

    fn put_i32(&mut self, offset: u64, value: i32) {
        self.put_bytes(offset, &value.to_le_bytes());
    }

    fn put_u16(&mut self, offset: u64, value: u16) {
        self.put_bytes(offset, &value.to_le_bytes());
    }

    fn put_u8(&mut self, offset: u64, value: u8) {
        self.put_bytes(offset, &[value]);
    }
}

fn name_bytes(flags: u8, name: &str, tag: Option<&str>, pkg_path_off: Option<u64>) -> Vec<u8> {
    let mut out = vec![flags];
    push_uvarint32(&mut out, name.len() as u32);
    out.extend_from_slice(name.as_bytes());
    if let Some(tag) = tag {
        push_uvarint32(&mut out, tag.len() as u32);
        out.extend_from_slice(tag.as_bytes());
    }
    if let Some(offset) = pkg_path_off {
        out.extend_from_slice(&(offset as i32).to_le_bytes());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn write_type_base(
    arena: &mut Arena,
    offset: u64,
    size: u64,
    ptr_bytes: u64,
    hash: u32,
    tflag: u8,
    align: u8,
    field_align: u8,
    kind: u8,
    equal: u64,
    gc_data: u64,
    name_off: i32,
    ptr_to_this_off: i32,
) {
    arena.put_u64(offset, size);
    arena.put_u64(offset + 8, ptr_bytes);
    arena.put_u32(offset + 16, hash);
    arena.put_u8(offset + 20, tflag);
    arena.put_u8(offset + 21, align);
    arena.put_u8(offset + 22, field_align);
    arena.put_u8(offset + 23, kind);
    arena.put_u64(offset + 24, equal);
    arena.put_u64(offset + 32, gc_data);
    arena.put_i32(offset + 40, name_off);
    arena.put_i32(offset + 44, ptr_to_this_off);
}

struct BuiltTypes {
    blob: Vec<u8>,
    typelinks: Vec<i32>,
    descriptors_end: u64,
}

fn build_types(map_layout: MapLayout) -> BuiltTypes {
    let map_base = match map_layout {
        MapLayout::Old => 88u64,
        MapLayout::Swiss => 112u64,
        MapLayout::Unified127 => 136u64,
    };
    let mut arena = Arena::new();
    let pad = arena.alloc(8, 8);
    assert_eq!(pad, 0);
    let point = arena.alloc(8, 80 + 16 + 16 + 3 * 24);
    let int64 = arena.alloc(8, 48);
    let string_ty = arena.alloc(8, 48);
    let shape = arena.alloc(8, 80 + 8);
    let pointer = arena.alloc(8, 56);
    let slice = arena.alloc(8, 56);
    let array = arena.alloc(8, 72);
    let chan = arena.alloc(8, 64);
    let func = arena.alloc(8, 56 + 3 * 8);
    let map = arena.alloc(8, (map_base + 16 + 16) as usize);
    let myint = arena.alloc(8, 48 + 16 + 16);
    let star = arena.alloc(8, 48);
    let descriptors_end = arena.data.len() as u64;

    let pkg = arena.alloc_bytes(&name_bytes(0, "example.com/demo", None, None));
    let field_pkg = arena.alloc_bytes(&name_bytes(0, "field/pkg", None, None));
    let str_point = arena.alloc_bytes(&name_bytes(0, "example.com/demo.Point", None, None));
    let str_shape = arena.alloc_bytes(&name_bytes(0, "example.com/demo.Shape", None, None));
    let str_table = arena.alloc_bytes(&name_bytes(0, "example.com/demo.Table", None, None));
    let str_myint = arena.alloc_bytes(&name_bytes(0, "example.com/demo.MyInt", None, None));
    let str_star = arena.alloc_bytes(&name_bytes(0, "*example.com/demo.StarExample", None, None));
    let str_int64 = arena.alloc_bytes(&name_bytes(0, "int64", None, None));
    let str_string = arena.alloc_bytes(&name_bytes(0, "string", None, None));
    let str_ptr = arena.alloc_bytes(&name_bytes(0, "*example.com/demo.Point", None, None));
    let str_slice = arena.alloc_bytes(&name_bytes(0, "[]example.com/demo.Point", None, None));
    let str_array = arena.alloc_bytes(&name_bytes(0, "[3]int64", None, None));
    let str_chan = arena.alloc_bytes(&name_bytes(0, "chan int64", None, None));
    let str_func = arena.alloc_bytes(&name_bytes(
        0,
        "func(int64, int64, ...int64) int64",
        None,
        None,
    ));
    let method_area = arena.alloc_bytes(&name_bytes(0, "Area", None, None));
    let method_len = arena.alloc_bytes(&name_bytes(0, "Len", None, None));
    let method_string = arena.alloc_bytes(&name_bytes(0, "String", None, None));
    let field_x = arena.alloc_bytes(&name_bytes(1, "X", None, None));
    let field_y = arena.alloc_bytes(&name_bytes(0, "y", None, None));
    let field_name = arena.alloc_bytes(&name_bytes(
        1 | 2 | 4,
        "Name",
        Some("json:\"name\""),
        Some(field_pkg),
    ));

    let addr = |offset: u64| TYPES_BASE + offset;
    let point_fields = point + 80 + 16 + 16;
    let point_uncommon = point + 80;
    let point_methods = point_uncommon + 16;
    let shape_methods = shape + 80;
    let map_uncommon = map + map_base;
    let map_methods = map_uncommon + 16;
    let myint_uncommon = myint + 48;
    let myint_methods = myint_uncommon + 16;

    write_type_base(
        &mut arena,
        point,
        32,
        24,
        0x1111_0001,
        5,
        8,
        8,
        25,
        0,
        0,
        str_point as i32,
        pointer as i32,
    );
    arena.put_u64(point + 48, addr(pkg));
    arena.put_u64(point + 56, addr(point_fields));
    arena.put_u64(point + 64, 3);
    arena.put_u64(point + 72, 3);
    arena.put_i32(point_uncommon, pkg as i32);
    arena.put_u16(point_uncommon + 4, 1);
    arena.put_u16(point_uncommon + 6, 1);
    arena.put_u32(point_uncommon + 8, 16);
    arena.put_u32(point_uncommon + 12, 0);
    arena.put_i32(point_methods, method_area as i32);
    arena.put_i32(point_methods + 4, func as i32);
    arena.put_i32(point_methods + 8, 0x10);
    arena.put_i32(point_methods + 12, 0x18);
    for (index, (name, typ, field_offset)) in [
        (field_x, int64, 0u64),
        (field_y, int64, 8),
        (field_name, string_ty, 16),
    ]
    .into_iter()
    .enumerate()
    {
        let item = point_fields + (index as u64) * 24;
        arena.put_u64(item, addr(name));
        arena.put_u64(item + 8, addr(typ));
        arena.put_u64(item + 16, field_offset);
    }

    write_type_base(
        &mut arena,
        int64,
        8,
        0,
        2,
        0,
        8,
        8,
        6,
        0,
        0,
        str_int64 as i32,
        0,
    );
    write_type_base(
        &mut arena,
        string_ty,
        16,
        8,
        3,
        0,
        8,
        8,
        24,
        0,
        0,
        str_string as i32,
        0,
    );
    write_type_base(
        &mut arena,
        shape,
        16,
        16,
        4,
        4,
        8,
        8,
        20,
        0,
        0,
        str_shape as i32,
        0,
    );
    arena.put_u64(shape + 48, addr(pkg));
    arena.put_u64(shape + 56, addr(shape_methods));
    arena.put_u64(shape + 64, 1);
    arena.put_u64(shape + 72, 1);
    arena.put_i32(shape_methods, method_area as i32);
    arena.put_i32(shape_methods + 4, func as i32);

    write_type_base(
        &mut arena,
        pointer,
        8,
        8,
        5,
        0,
        8,
        8,
        22,
        0,
        0,
        str_ptr as i32,
        0,
    );
    arena.put_u64(pointer + 48, addr(point));
    write_type_base(
        &mut arena,
        slice,
        24,
        8,
        6,
        0,
        8,
        8,
        23,
        0,
        0,
        str_slice as i32,
        0,
    );
    arena.put_u64(slice + 48, addr(point));
    write_type_base(
        &mut arena,
        array,
        24,
        0,
        7,
        0,
        8,
        8,
        17,
        0,
        0,
        str_array as i32,
        0,
    );
    arena.put_u64(array + 48, addr(int64));
    arena.put_u64(array + 56, 0);
    arena.put_u64(array + 64, 3);
    write_type_base(
        &mut arena,
        chan,
        8,
        8,
        8,
        0,
        8,
        8,
        18,
        0,
        0,
        str_chan as i32,
        0,
    );
    arena.put_u64(chan + 48, addr(int64));
    arena.put_u64(chan + 56, 3);
    write_type_base(
        &mut arena,
        func,
        8,
        8,
        9,
        0,
        8,
        8,
        19,
        0,
        0,
        str_func as i32,
        0,
    );
    arena.put_u16(func + 48, 2);
    arena.put_u16(func + 50, 0x8001);
    arena.put_u64(func + 56, addr(int64));
    arena.put_u64(func + 64, addr(int64));
    arena.put_u64(func + 72, addr(int64));
    write_type_base(
        &mut arena,
        map,
        8,
        8,
        10,
        5,
        8,
        8,
        21,
        0,
        0,
        str_table as i32,
        0,
    );
    arena.put_u64(map + 48, addr(string_ty));
    arena.put_u64(map + 56, addr(int64));
    arena.put_i32(map_uncommon, pkg as i32);
    arena.put_u16(map_uncommon + 4, 1);
    arena.put_u16(map_uncommon + 6, 1);
    arena.put_u32(map_uncommon + 8, 16);
    arena.put_u32(map_uncommon + 12, 0);
    arena.put_i32(map_methods, method_len as i32);
    arena.put_i32(map_methods + 4, func as i32);
    arena.put_i32(map_methods + 8, -1);
    arena.put_i32(map_methods + 12, 0x20);
    write_type_base(
        &mut arena,
        myint,
        8,
        0,
        11,
        5,
        8,
        8,
        2,
        0,
        0,
        str_myint as i32,
        0,
    );
    arena.put_i32(myint_uncommon, pkg as i32);
    arena.put_u16(myint_uncommon + 4, 1);
    arena.put_u16(myint_uncommon + 6, 1);
    arena.put_u32(myint_uncommon + 8, 16);
    arena.put_u32(myint_uncommon + 12, 0);
    arena.put_i32(myint_methods, method_string as i32);
    arena.put_i32(myint_methods + 4, func as i32);
    arena.put_i32(myint_methods + 8, 0x30);
    arena.put_i32(myint_methods + 12, 0x34);
    write_type_base(
        &mut arena,
        star,
        4,
        0,
        12,
        6,
        4,
        4,
        2,
        0,
        0,
        str_star as i32,
        0,
    );

    let typelinks = vec![
        point as i32,
        int64 as i32,
        string_ty as i32,
        shape as i32,
        pointer as i32,
        slice as i32,
        array as i32,
        chan as i32,
        func as i32,
        map as i32,
        myint as i32,
        star as i32,
    ];
    BuiltTypes {
        blob: arena.data,
        typelinks,
        descriptors_end,
    }
}

// ---------------------------------------------------------------------------
// ELF fixture builder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixtureLayout {
    Go120,
    Go126,
    Go127,
}

struct FixtureOptions {
    layout: FixtureLayout,
    go_version: &'static str,
    sections: bool,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            layout: FixtureLayout::Go120,
            go_version: "go1.25.14",
            sections: true,
        }
    }
}

#[allow(dead_code)]
struct Synthetic {
    bytes: Vec<u8>,
    pcln_file_offset: usize,
    pcln_offsets: PclnLayout,
    pclntab_len: usize,
    moduledata_file_offset: usize,
    buildinfo_file_offset: usize,
    types_file_offset: usize,
    types_len: usize,
    typelinks_file_offset: usize,
    typelinks_len: usize,
}

fn build_buildinfo(go_version: &str) -> Vec<u8> {
    let module = format!(
        "path\texample.com/demo\nbuild\t-compiler=gc\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\n"
    );
    let framed = format!("0123456789abcdef{module}fedcba9876543210");
    let mut out = Vec::new();
    out.extend_from_slice(b"\xff Go buildinf:");
    out.push(8);
    out.push(2);
    out.resize(32, 0);
    push_uvarint32(&mut out, go_version.len() as u32);
    out.extend_from_slice(go_version.as_bytes());
    push_uvarint32(&mut out, framed.len() as u32);
    out.extend_from_slice(framed.as_bytes());
    out
}

fn build_fixture(options: &FixtureOptions) -> Synthetic {
    let version = GoVersion::parse(options.go_version).expect("fixture version");
    let map_layout = if version.minor >= 27 {
        MapLayout::Unified127
    } else if version.minor >= 24 {
        MapLayout::Swiss
    } else {
        MapLayout::Old
    };
    let text_field = if options.layout == FixtureLayout::Go120 {
        TEXT_BASE
    } else {
        0
    };
    let pclntab = build_pclntab(text_field);
    let types = build_types(map_layout);
    let buildinfo = build_buildinfo(options.go_version);

    let typelinks_rel = align_up(types.blob.len(), 8);
    let typelinks_addr = RO_VADDR + TYPES_OFFSET as u64 + typelinks_rel as u64;
    let mut typelinks_bytes = Vec::new();
    for offset in &types.typelinks {
        typelinks_bytes.extend_from_slice(&offset.to_le_bytes());
    }
    let mut ro = vec![0u8; RO_SIZE];
    ro[..pclntab.data.len()].copy_from_slice(&pclntab.data);
    ro[TYPES_OFFSET..TYPES_OFFSET + types.blob.len()].copy_from_slice(&types.blob);
    let typelinks_offset = TYPES_OFFSET + typelinks_rel;
    ro[typelinks_offset..typelinks_offset + typelinks_bytes.len()]
        .copy_from_slice(&typelinks_bytes);

    let mut rw = vec![0u8; RW_SIZE];
    rw[..buildinfo.len()].copy_from_slice(&buildinfo);
    let md = &mut rw[MODULEDATA_OFFSET..MODULEDATA_OFFSET + MODULEDATA_SIZE];
    let put = |slice: &mut [u8], offset: usize, value: u64| {
        write_u64_at(slice, offset, value);
    };
    let pcln_addr = RO_VADDR;
    let pclntab_span = |offset: usize| pcln_addr + offset as u64;
    put(md, 0, pcln_addr);
    put(md, 8, pclntab_span(pclntab.layout.funcname_offset));
    put(md, 16, pclntab.data.len() as u64);
    put(md, 24, pclntab.data.len() as u64);
    put(md, 32, pclntab_span(pclntab.layout.cu_offset));
    let cutab_len = if version.minor >= 26 { 2 } else { 8 };
    put(md, 40, cutab_len);
    put(md, 48, cutab_len);
    put(md, 56, pclntab_span(pclntab.layout.filetab_offset));
    let filetab_len = (pclntab.layout.pctab_offset - pclntab.layout.filetab_offset) as u64;
    put(md, 64, filetab_len);
    put(md, 72, filetab_len);
    put(md, 80, pclntab_span(pclntab.layout.pctab_offset));
    let pctab_len = (pclntab.layout.pcln_offset - pclntab.layout.pctab_offset) as u64;
    put(md, 88, pctab_len);
    put(md, 96, pctab_len);
    let pcln_addr_field = pclntab_span(pclntab.layout.pcln_offset);
    let pcln_len = (pclntab.data.len() - pclntab.layout.pcln_offset) as u64;
    put(md, 104, pcln_addr_field);
    put(md, 112, pcln_len);
    put(md, 120, pcln_len);
    put(md, 128, pcln_addr_field);
    put(md, 136, 3);
    put(md, 144, 3);
    put(md, 152, pcln_addr_field);
    put(md, 160, TEXT_BASE);
    put(md, 168, TEXT_BASE + 0x40);
    put(md, 176, TEXT_BASE);
    put(md, 184, TEXT_BASE + TEXT_SIZE as u64);
    put(md, 296, TYPES_BASE);
    match options.layout {
        FixtureLayout::Go120 => {
            put(md, 304, TYPES_BASE + types.blob.len() as u64);
            put(md, 312, RO_VADDR);
            put(md, 320, 0);
            put(md, 352, typelinks_addr);
            put(md, 360, types.typelinks.len() as u64);
        }
        FixtureLayout::Go126 => {
            put(md, 304, TYPES_BASE + types.blob.len() as u64);
            put(md, 312, RO_VADDR);
            put(md, 320, 0);
            put(md, 328, pcln_addr_field + pcln_len);
            put(md, 336, RO_VADDR + 0x2000);
            put(md, 344, 1);
            put(md, 352, 1);
            put(md, 360, typelinks_addr);
            put(md, 368, types.typelinks.len() as u64);
        }
        FixtureLayout::Go127 => {
            put(md, 304, types.descriptors_end);
            put(md, 312, TYPES_BASE + types.blob.len() as u64);
            put(md, 320, RO_VADDR + 0x2000);
            put(md, 328, 0);
            put(md, 336, RO_VADDR);
            put(md, 344, 0);
            put(md, 352, pcln_addr_field + pcln_len);
            put(md, 360, RO_VADDR + 0x2000);
            put(md, 368, 1);
            put(md, 376, 1);
        }
    }

    let text = vec![0x90u8; TEXT_SIZE];
    let file_size = 0x8000usize;
    let section_names = [
        "",
        ".text",
        ".gopclntab",
        ".rodata",
        ".go.buildinfo",
        ".noptrdata",
        ".shstrtab",
    ];
    let mut shstrtab = vec![0u8];
    let mut name_offsets = Vec::new();
    for name in section_names {
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    let total = if options.sections {
        let sections_end = SHOFF as usize + section_names.len() * 64;
        let shstr_at = SHSTR_OFF as usize;
        assert!(shstr_at >= sections_end);
        shstr_at + shstrtab.len()
    } else {
        file_size
    };
    let mut bytes = vec![0u8; total];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    write_u32_at(&mut bytes, 20, 1);
    write_u64_at(&mut bytes, 24, TEXT_BASE);
    write_u64_at(&mut bytes, 32, 64);
    write_u64_at(&mut bytes, 40, if options.sections { SHOFF } else { 0 });
    write_u16_at(&mut bytes, 52, 64);
    write_u16_at(&mut bytes, 54, 56);
    write_u16_at(&mut bytes, 56, 3);
    write_u16_at(&mut bytes, 58, if options.sections { 64 } else { 0 });
    write_u16_at(
        &mut bytes,
        60,
        if options.sections {
            section_names.len() as u16
        } else {
            0
        },
    );
    write_u16_at(
        &mut bytes,
        62,
        if options.sections {
            (section_names.len() - 1) as u16
        } else {
            0
        },
    );
    // Program headers.
    let mut write_program = |index: usize, flags: u32, offset: u64, vaddr: u64, size: u64| {
        let at = 64 + index * 56;
        write_u32_at(&mut bytes, at, 1);
        write_u32_at(&mut bytes, at + 4, flags);
        write_u64_at(&mut bytes, at + 8, offset);
        write_u64_at(&mut bytes, at + 16, vaddr);
        write_u64_at(&mut bytes, at + 24, vaddr);
        write_u64_at(&mut bytes, at + 32, size);
        write_u64_at(&mut bytes, at + 40, size);
        write_u64_at(&mut bytes, at + 48, 0x1000);
    };
    write_program(0, 5, TEXT_OFFSET, TEXT_BASE, TEXT_SIZE as u64);
    write_program(1, 4, RO_OFFSET, RO_VADDR, RO_SIZE as u64);
    write_program(2, 6, RW_OFFSET, RW_VADDR, RW_SIZE as u64);
    bytes[TEXT_OFFSET as usize..TEXT_OFFSET as usize + TEXT_SIZE].copy_from_slice(&text);
    bytes[RO_OFFSET as usize..RO_OFFSET as usize + RO_SIZE].copy_from_slice(&ro);
    bytes[RW_OFFSET as usize..RW_OFFSET as usize + RW_SIZE].copy_from_slice(&rw);

    if options.sections {
        bytes[SHSTR_OFF as usize..SHSTR_OFF as usize + shstrtab.len()].copy_from_slice(&shstrtab);
        let sections: [(usize, u32, u64, u64, u64); 6] = [
            (1, 1, 6, TEXT_BASE, TEXT_SIZE as u64),
            (2, 1, 2, RO_VADDR, pclntab.data.len() as u64),
            (
                3,
                1,
                2,
                TYPES_BASE,
                (typelinks_offset + typelinks_bytes.len() - TYPES_OFFSET) as u64,
            ),
            (4, 1, 3, RW_VADDR, buildinfo.len() as u64),
            (5, 1, 3, MODULEDATA_ADDR, MODULEDATA_SIZE as u64),
            (6, 3, 0, 0, shstrtab.len() as u64),
        ];
        let section_offsets = [
            TEXT_OFFSET,
            RO_OFFSET,
            RO_OFFSET + TYPES_OFFSET as u64,
            RW_OFFSET,
            RW_OFFSET + MODULEDATA_OFFSET as u64,
            SHSTR_OFF,
        ];
        for (index, ((name_index, kind, flags, address, size), offset)) in
            sections.iter().zip(section_offsets).enumerate()
        {
            let at = SHOFF as usize + (index + 1) * 64;
            write_u32_at(&mut bytes, at, name_offsets[*name_index]);
            write_u32_at(&mut bytes, at + 4, *kind);
            write_u64_at(&mut bytes, at + 8, *flags);
            write_u64_at(&mut bytes, at + 16, *address);
            write_u64_at(&mut bytes, at + 24, offset);
            write_u64_at(&mut bytes, at + 32, *size);
            write_u64_at(&mut bytes, at + 48, 1);
        }
    }

    Synthetic {
        bytes,
        pcln_file_offset: RO_OFFSET as usize,
        pcln_offsets: pclntab.layout,
        pclntab_len: pclntab.data.len(),
        moduledata_file_offset: RW_OFFSET as usize + MODULEDATA_OFFSET,
        buildinfo_file_offset: RW_OFFSET as usize,
        types_file_offset: RO_OFFSET as usize + TYPES_OFFSET,
        types_len: types.blob.len(),
        typelinks_file_offset: RO_OFFSET as usize + typelinks_offset,
        typelinks_len: typelinks_bytes.len(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn assert_common_fixture(binary: &GoBinary<'_>, layout: FixtureLayout) {
    let pclntab = binary.pclntab();
    assert_eq!(pclntab.version_name(), "go1.20");
    assert_eq!(pclntab.ptr_size(), 8);
    assert_eq!(pclntab.min_lc(), 1);
    assert_eq!(pclntab.nfunc(), 2);
    assert_eq!(pclntab.nfiles(), 2);
    assert_eq!(pclntab.text_start(), TEXT_BASE);
    let functions = binary.functions();
    assert_eq!(functions.len(), 2);
    assert_eq!(functions[0].name, "example.com/demo.main");
    assert_eq!(functions[0].entry, TEXT_BASE);
    assert_eq!(functions[0].end, TEXT_BASE + 0x20);
    assert_eq!(functions[0].args, 16);
    assert_eq!(functions[0].npcdata, 1);
    assert_eq!(functions[0].nfuncdata, 1);
    assert_eq!(functions[0].pcdata, vec![0x1234_5678]);
    assert_eq!(functions[0].funcdata, vec![0xffff_ffff]);
    assert_eq!(functions[1].name, "example.com/demo.add");
    assert_eq!(functions[1].entry, TEXT_BASE + 0x20);
    assert_eq!(functions[1].end, TEXT_BASE + 0x40);
    assert_eq!(functions[1].args, 8);
    assert_eq!(functions[1].defer_return, 4);

    let sp = pclntab.pc_sp(&functions[0]).unwrap();
    assert_eq!(
        sp,
        vec![
            fission_data::go::PcRange {
                start: TEXT_BASE,
                end: TEXT_BASE + 0x10,
                value: 8
            },
            fission_data::go::PcRange {
                start: TEXT_BASE + 0x10,
                end: TEXT_BASE + 0x20,
                value: 16
            }
        ]
    );
    let files = pclntab.pc_file(&functions[0]).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].value, 0);
    let lines = pclntab.pc_line(&functions[0]).unwrap();
    assert_eq!(lines[0].value, 10);
    assert_eq!(lines[1].value, 11);
    assert_eq!(
        pclntab
            .pc_value(&functions[0], functions[0].pcsp, TEXT_BASE + 0x10)
            .unwrap(),
        Some(16)
    );
    assert!(pclntab
        .pc_value(&functions[0], functions[0].pcsp, TEXT_BASE + 0x40)
        .unwrap()
        .is_none());
    let location = pclntab
        .location(&functions[0], TEXT_BASE + 0x10)
        .unwrap()
        .unwrap();
    assert_eq!(location.file, "demo/main.go");
    assert_eq!(location.line, Some(11));
    let location1 = pclntab
        .location(&functions[1], TEXT_BASE + 0x20)
        .unwrap()
        .unwrap();
    assert_eq!(location1.file, "demo/other.go");
    assert_eq!(location1.line, Some(20));
    assert_eq!(
        pclntab.files().unwrap(),
        vec!["demo/main.go", "demo/other.go"]
    );
    assert_eq!(
        pclntab.function_at(TEXT_BASE + 0x21).unwrap().name,
        "example.com/demo.add"
    );
    assert!(pclntab.function_at(TEXT_BASE + 0x40).is_none());
    assert_eq!(binary.function_bytes(&functions[0]).unwrap().len(), 0x20);

    let module = binary.moduledata();
    assert_eq!(module.text, TEXT_BASE);
    assert_eq!(module.min_pc, TEXT_BASE);
    assert_eq!(module.max_pc, TEXT_BASE + 0x40);
    assert_eq!(module.types, TYPES_BASE);
    assert!(module.etypes > module.types);
    match layout {
        FixtureLayout::Go127 => {
            assert!(module.typelinks.is_none());
            assert!(module.typedesclen.is_some());
        }
        _ => {
            assert!(module.typelinks.is_some());
            assert!(module.typedesclen.is_none());
        }
    }
    let info = binary.build_info().expect("build info");
    assert_eq!(info.path.as_deref(), Some("example.com/demo"));
    assert_eq!(info.setting("GOARCH"), Some("amd64"));

    let types = binary.types().unwrap();
    assert_eq!(types.len(), 12);
    let by_name: BTreeMap<&str, &fission_data::go::GoRuntimeType> = types
        .iter()
        .map(|ty| (ty.type_string.as_str(), ty))
        .collect();
    let point = by_name["example.com/demo.Point"];
    assert_eq!(point.kind, TypeKind::Struct);
    assert_eq!(point.size, 32);
    assert_eq!(point.align, 8);
    assert_eq!(point.declared_name.as_deref(), Some("Point"));
    assert_eq!(point.pkg_path, "example.com/demo");
    assert_eq!(
        point.ptr_to_this,
        Some(by_name["*example.com/demo.Point"].address)
    );
    let TypeDetails::Struct { fields } = &point.details else {
        panic!("expected struct details");
    };
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0].name, "X");
    assert_eq!(fields[0].offset, 0);
    assert!(fields[0].exported);
    assert_eq!(fields[1].name, "y");
    assert_eq!(fields[1].offset, 8);
    assert!(!fields[1].exported);
    assert_eq!(fields[2].name, "Name");
    assert_eq!(fields[2].offset, 16);
    assert_eq!(fields[2].tag.as_deref(), Some("json:\"name\""));
    assert_eq!(fields[2].pkg_path.as_deref(), Some("field/pkg"));
    let uncommon = point.uncommon.as_ref().unwrap();
    assert_eq!(uncommon.pkg_path, "example.com/demo");
    assert_eq!(uncommon.methods.len(), 1);
    assert_eq!(uncommon.methods[0].name, "Area");
    assert_eq!(uncommon.methods[0].ifn_address, Some(TEXT_BASE + 0x10));
    assert_eq!(uncommon.methods[0].tfn_address, Some(TEXT_BASE + 0x18));

    let shape = by_name["example.com/demo.Shape"];
    assert_eq!(shape.kind, TypeKind::Interface);
    assert_eq!(shape.pkg_path, "example.com/demo");
    let TypeDetails::Interface { methods } = &shape.details else {
        panic!("expected interface details");
    };
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].name, "Area");

    let table = by_name["example.com/demo.Table"];
    assert_eq!(table.kind, TypeKind::Map);
    let TypeDetails::Map { key, elem } = &table.details else {
        panic!("expected map details");
    };
    assert_eq!(*key, by_name["string"].address);
    assert_eq!(*elem, by_name["int64"].address);
    let map_uncommon = table.uncommon.as_ref().unwrap();
    assert_eq!(map_uncommon.methods[0].name, "Len");
    assert_eq!(map_uncommon.methods[0].ifn_address, None);
    assert_eq!(map_uncommon.methods[0].tfn_address, Some(TEXT_BASE + 0x20));

    let func_ty = by_name["func(int64, int64, ...int64) int64"];
    let TypeDetails::Func {
        in_count,
        out_count,
        variadic,
        inputs,
        outputs,
    } = &func_ty.details
    else {
        panic!("expected func details");
    };
    assert_eq!(*in_count, 2);
    assert_eq!(*out_count, 1);
    assert!(*variadic);
    assert_eq!(inputs.len(), 2);
    assert_eq!(outputs.len(), 1);

    let array = by_name["[3]int64"];
    let TypeDetails::Array { len, slice, .. } = &array.details else {
        panic!("expected array details");
    };
    assert_eq!(*len, 3);
    assert!(slice.is_none());
    let chan_ty = by_name["chan int64"];
    assert!(matches!(
        chan_ty.details,
        TypeDetails::Chan { direction: 3, .. }
    ));
    let star = by_name["example.com/demo.StarExample"];
    assert_eq!(star.declared_name.as_deref(), Some("StarExample"));
    assert_eq!(
        star.name_offset,
        by_name["example.com/demo.StarExample"].name_offset
    );
}

#[test]
fn synthetic_fixtures_parse_for_each_pinned_layout() {
    for (layout, version) in [
        (FixtureLayout::Go120, "go1.23.12"),
        (FixtureLayout::Go120, "go1.25.14"),
        (FixtureLayout::Go126, "go1.26.12"),
        (FixtureLayout::Go127, "go1.27.5"),
    ] {
        let synthetic = build_fixture(&FixtureOptions {
            layout,
            go_version: version,
            sections: true,
        });
        let binary = GoBinary::parse(&synthetic.bytes).expect("fixture parses");
        assert_eq!(binary.image().architecture(), "x86_64");
        assert_common_fixture(&binary, layout);
        let report = binary.report().unwrap();
        assert_eq!(report.architecture, "x86_64");
        assert_eq!(report.pointer_size, 8);
        assert_eq!(report.functions, 2);
        assert_eq!(report.types, 12);
        assert_eq!(report.structs, 1);
        assert_eq!(report.interfaces, 1);
        assert!(report.stripped, "fixture has no symbol table");
        assert_eq!(report.packages["example.com/demo"].functions, 2);
        assert_eq!(report.packages["example.com/demo"].named_types, 4);
        assert_eq!(report.go_version.as_deref(), Some(version));
        let missing = report
            .missing_packages(&["example.com/demo".to_owned(), "example.com/dead".to_owned()]);
        assert_eq!(missing, vec!["example.com/dead"]);
        let value = report.to_value();
        assert!(value.at("trust").is_err());
        if let FixtureLayout::Go127 = layout {
            assert_eq!(binary.type_table().map_layout(), MapLayout::Unified127);
        } else if version == "go1.23.12" {
            assert_eq!(binary.type_table().map_layout(), MapLayout::Old);
        } else {
            assert_eq!(binary.type_table().map_layout(), MapLayout::Swiss);
        }
    }
}

#[test]
fn stripped_images_without_section_headers_parse() {
    for layout in [
        FixtureLayout::Go120,
        FixtureLayout::Go126,
        FixtureLayout::Go127,
    ] {
        let version = match layout {
            FixtureLayout::Go120 => "go1.25.14",
            FixtureLayout::Go126 => "go1.26.12",
            FixtureLayout::Go127 => "go1.27.5",
        };
        let synthetic = build_fixture(&FixtureOptions {
            layout,
            go_version: version,
            sections: false,
        });
        let binary = GoBinary::parse(&synthetic.bytes).expect("sectionless fixture parses");
        assert_eq!(binary.image().sections().len(), 0);
        assert_common_fixture(&binary, layout);
        assert!(binary.report().unwrap().stripped);
    }
}

#[test]
fn pclntab_errors_are_rejected_without_panic() {
    let built = build_pclntab(TEXT_BASE);
    let layout = &built.layout;
    let valid = &built.data;
    // Baseline parses.
    let parsed = Pclntab::parse(valid, None).unwrap();
    assert_eq!(parsed.nfunc(), 2);

    let check = |data: &[u8], problem: &str| {
        let result = Pclntab::parse(data, Some(TEXT_BASE));
        assert!(result.is_err(), "{problem} should be rejected");
    };
    check(&[], "empty input");
    check(&valid[..8], "truncated header");
    let mut bad = valid.clone();
    write_u32_at(&mut bad, 0, 0x1234_5678);
    check(&bad, "bad magic");
    let mut bad = valid.clone();
    write_u32_at(&mut bad, 0, 0xffff_fff1u32.swap_bytes());
    check(&bad, "big-endian magic");
    let mut bad = valid.clone();
    write_u32_at(&mut bad, 0, 0xffff_fffb);
    check(&bad, "legacy magic");
    let mut bad = valid.clone();
    bad[4] = 1;
    check(&bad, "non-zero padding");
    let mut bad = valid.clone();
    bad[6] = 3;
    check(&bad, "bad quantum");
    let mut bad = valid.clone();
    bad[7] = 16;
    check(&bad, "bad pointer size");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 8, 1 << 60);
    check(&bad, "huge function count");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 8, 0);
    check(&bad, "zero functions");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 32, u64::MAX);
    check(&bad, "overflowing offset");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 32, valid.len() as u64 + 1);
    check(&bad, "offset outside data");
    // Unsorted function table.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 8, 0);
    check(&bad, "unsorted function table");
    // Sentinel before the last function.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 16, 0x10);
    check(&bad, "sentinel before last function");
    // Function record entry mismatch.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 24, 0x20);
    check(&bad, "record entry mismatch");
    // Function offset outside pclntable.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 4, 0xffff);
    check(&bad, "function record offset outside");
    // Name offset outside funcnametab.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 24 + 4, 0x7fff);
    check(&bad, "name offset outside");
    // Negative name offset.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 24 + 4, 0xffff_ffff);
    check(&bad, "negative name offset");
    // Name not terminated: overwrite the last NUL of funcnametab.
    let mut bad = valid.clone();
    let names_len = "example.com/demo.main\0example.com/demo.add".len();
    for byte in &mut bad[layout.funcname_offset + names_len..layout.cu_offset] {
        *byte = b'x';
    }
    check(&bad, "unterminated function name");
    // Huge npcdata.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 24 + 28, u32::MAX);
    check(&bad, "huge pcdata count");
    // pc table offset outside pctab.
    let mut bad = valid.clone();
    write_u32_at(&mut bad, layout.pcln_offset + 24 + 16, u32::MAX);
    check(&bad, "pcsp offset outside");
    // Missing text start for Go 1.20 magic.
    let mut header_text_zero = valid.clone();
    write_u64_at(&mut header_text_zero, 24, 0);
    assert!(Pclntab::parse(&header_text_zero, None).is_err());
    assert!(Pclntab::parse(&header_text_zero, Some(TEXT_BASE)).is_ok());
    // Header text start disagrees with override.
    let mut mismatch = valid.clone();
    write_u64_at(&mut mismatch, 24, TEXT_BASE + 0x1000);
    assert!(Pclntab::parse(&mismatch, Some(TEXT_BASE)).is_err());
    // PC table errors.
    let mut bad = valid.clone();
    // Point func0's pcsp at a malformed varint: the last byte of pctab.
    let pctab_end = layout.pcln_offset;
    bad[pctab_end - 1] = 0x80;
    write_u32_at(
        &mut bad,
        layout.pcln_offset + 24 + 16,
        (layout.pcln_offset - layout.pctab_offset - 1) as u32,
    );
    let pclntab = Pclntab::parse(&bad, Some(TEXT_BASE)).unwrap();
    assert!(pclntab.pc_sp(&pclntab.functions()[0]).is_err());
}

#[test]
fn pclntab_pc_table_overflow_and_truncation_are_rejected() {
    // Replace func0's pcsp table with an overlong varint.
    let mut built = build_pclntab(TEXT_BASE);
    let start = built.layout.pctab_offset + built.layout.pcsp[0] as usize;
    built.data[start..start + 5].copy_from_slice(&[0x80, 0x80, 0x80, 0x80, 0xff]);
    let parsed = Pclntab::parse(&built.data, Some(TEXT_BASE)).unwrap();
    let function = parsed.functions()[0].clone();
    assert!(parsed.pc_sp(&function).is_err());

    // A truncated table without its zero terminator.
    let mut built = build_pclntab(TEXT_BASE);
    let pctab_len = built.layout.pcln_offset - built.layout.pctab_offset;
    let start = pctab_len - 2;
    let at = built.layout.pctab_offset + start;
    built.data[at] = 0x12;
    built.data[at + 1] = 0x10;
    let parsed = Pclntab::parse(&built.data, Some(TEXT_BASE)).unwrap();
    let mut function = parsed.functions()[0].clone();
    function.pcsp = start as u32;
    assert!(parsed.pc_sp(&function).is_err());
}

#[test]
fn moduledata_and_type_corruptions_are_rejected() {
    let synthetic = build_fixture(&FixtureOptions::default());
    assert!(GoBinary::parse(&synthetic.bytes).is_ok());

    let mut bad = synthetic.bytes.clone();
    // Corrupt the pcHeader pointer in moduledata.
    write_u64_at(&mut bad, synthetic.moduledata_file_offset, 0);
    assert!(GoBinary::parse(&bad).is_err());

    let mut bad = synthetic.bytes.clone();
    // Make etypes less than types.
    write_u64_at(
        &mut bad,
        synthetic.moduledata_file_offset + 304,
        TYPES_BASE - 8,
    );
    assert!(GoBinary::parse(&bad).is_err());

    let mut bad = synthetic.bytes.clone();
    // Break the ftab length.
    write_u64_at(&mut bad, synthetic.moduledata_file_offset + 136, 2);
    assert!(GoBinary::parse(&bad).is_err());

    let mut bad = synthetic.bytes.clone();
    // Break minpc.
    write_u64_at(
        &mut bad,
        synthetic.moduledata_file_offset + 160,
        TEXT_BASE + 8,
    );
    assert!(GoBinary::parse(&bad).is_err());

    let mut bad = synthetic.bytes.clone();
    // Point the pclntab section at data with a bad moduledata pointer.
    write_u64_at(&mut bad, synthetic.moduledata_file_offset + 104, 0);
    assert!(GoBinary::parse(&bad).is_err());

    // Corrupt a type name offset in the types blob: parse succeeds but types
    // extraction rejects the malformed descriptor.
    let mut bad = synthetic.bytes.clone();
    let point_offset = 8usize; // first descriptor in the synthetic blob
    let type_file = synthetic.types_file_offset + point_offset;
    write_u32_at(&mut bad, type_file + 40, 0x7fff_ffff);
    let binary = GoBinary::parse(&bad).unwrap();
    assert!(binary.types().is_err());

    // Corrupt a typelink offset beyond etypes.
    let mut bad = synthetic.bytes.clone();
    write_u32_at(&mut bad, synthetic.typelinks_file_offset, 0x7fff_ffff);
    let binary = GoBinary::parse(&bad).unwrap();
    assert!(binary.types().is_err());

    // Corrupt an uncommon method count so its method array exceeds etypes.
    let mut bad = synthetic.bytes.clone();
    let point_uncommon = synthetic.types_file_offset + point_offset + 80;
    write_u16_at(&mut bad, point_uncommon + 4, 0xffff);
    let binary = GoBinary::parse(&bad).unwrap();
    assert!(binary.types().is_err());

    // Corrupt struct field length to something huge.
    let mut bad = synthetic.bytes.clone();
    write_u64_at(&mut bad, type_file + 64, u64::MAX);
    let binary = GoBinary::parse(&bad).unwrap();
    assert!(binary.types().is_err());

    // Corrupt Go 1.26/1.27 layout fields similarly.
    for layout in [FixtureLayout::Go126, FixtureLayout::Go127] {
        let version = if layout == FixtureLayout::Go126 {
            "go1.26.12"
        } else {
            "go1.27.5"
        };
        let synthetic = build_fixture(&FixtureOptions {
            layout,
            go_version: version,
            sections: true,
        });
        let mut bad = synthetic.bytes.clone();
        let type_file = synthetic.types_file_offset + 8;
        write_u32_at(&mut bad, type_file + 40, 0x7fff_ffff);
        let binary = GoBinary::parse(&bad).unwrap();
        assert!(binary.types().is_err());
    }
}

#[test]
fn malformed_elf_is_rejected_without_panic() {
    let synthetic = build_fixture(&FixtureOptions::default());
    let valid = &synthetic.bytes;
    let check = |data: &[u8], problem: &str| {
        assert!(
            GoBinary::parse(data).is_err(),
            "{problem} should be rejected"
        );
    };
    check(&[], "empty");
    check(b"not an elf", "not an elf");
    check(&valid[..32], "truncated ELF");
    let mut bad = valid.clone();
    bad[4] = 1;
    check(&bad, "ELF32");
    let mut bad = valid.clone();
    bad[5] = 2;
    check(&bad, "big-endian ELF");
    let mut bad = valid.clone();
    write_u16_at(&mut bad, 18, 3);
    check(&bad, "unsupported machine");
    let mut bad = valid.clone();
    write_u16_at(&mut bad, 54, 40);
    check(&bad, "bad program header size");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 32, u64::MAX);
    check(&bad, "program table outside file");
    let mut bad = valid.clone();
    write_u64_at(&mut bad, 64 + 8, 0xffff_ffff); // segment offset
    check(&bad, "segment outside file");
    let mut bad = valid.clone();
    write_u32_at(&mut bad, 64 + 32, 0xffff_ffff); // segment file size overflow
    check(&bad, "segment size larger than memory");

    // A valid ELF with no pclntab header.
    let mut no_pclntab = valid.clone();
    for offset in synthetic.pcln_file_offset..synthetic.pcln_file_offset + 64 {
        no_pclntab[offset] = 0;
    }
    // A stripped image has no symbols; corrupting the section name table is
    // rejected only when sections are present.
    assert!(GoBinary::parse(&no_pclntab).is_err());
}

#[test]
fn deterministic_mutation_sweep_never_panics() {
    let synthetic = build_fixture(&FixtureOptions::default());
    let valid = &synthetic.bytes;
    // Every truncation point around the headers and sampled through the file.
    let mut lengths: Vec<usize> = (0..=256.min(valid.len())).collect();
    let mut at = 257usize;
    while at < valid.len() {
        lengths.push(at);
        at += 97;
    }
    lengths.push(valid.len());
    for length in lengths {
        if let Ok(binary) = GoBinary::parse(&valid[..length]) {
            let _ = binary.functions();
            let _ = binary.types();
            let _ = binary.report();
        }
    }
    // Deterministic byte flips in the metadata regions.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..1500 {
        let mut mutated = valid.clone();
        let flips = 1 + (next() % 6) as usize;
        for _ in 0..flips {
            let index = (next() as usize) % mutated.len();
            mutated[index] ^= (next() & 0xff) as u8;
        }
        if let Ok(binary) = GoBinary::parse(&mutated) {
            let _ = binary.functions();
            let _ = binary.types();
            let _ = binary.report();
        }
    }
    // Random short garbage.
    for length in 0..256usize {
        let mut data = vec![0u8; length];
        for byte in &mut data {
            *byte = (next() & 0xff) as u8;
        }
        let _ = GoBinary::parse(&data);
    }
}

#[test]
fn symbol_helpers_split_packages_receivers_and_bases() {
    assert_eq!(symbol_package("main.main"), "main");
    assert_eq!(symbol_package("runtime.(*mspan).typePointersOf"), "runtime");
    assert_eq!(symbol_package("internal/abi.Kind.String"), "internal/abi");
    assert_eq!(symbol_package("type:.eq.main.Point"), "");
    assert_eq!(symbol_package("go:buildid"), "");
    assert_eq!(
        symbol_package("github.com/org/pkg.Func"),
        "github.com/org/pkg"
    );
    assert_eq!(
        symbol_package("github.com/org/pkg.Func[int]"),
        "github.com/org/pkg"
    );
    assert_eq!(
        symbol_receiver("main.(*Point).Move"),
        Some("(*Point)".to_owned())
    );
    assert_eq!(
        symbol_receiver("example.com/demo.Point.Area"),
        Some("Point".to_owned())
    );
    assert_eq!(symbol_receiver("main.main"), None);
    assert_eq!(symbol_base_name("main.(*Point).Move"), "Move");
    assert_eq!(symbol_base_name("example.com/demo.Func[int]"), "Func[int]");
    assert_eq!(symbol_base_name("main.main"), "main");
}

// ---------------------------------------------------------------------------
// Live comparison with the Go toolchain when one is installed
// ---------------------------------------------------------------------------

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "fission-go-metadata-{label}-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn run_go(directory: &Path, args: &[&str], cache: &Path) -> Option<std::process::Output> {
    let output = Command::new("go")
        .args(args)
        .current_dir(directory)
        .env("GOTOOLCHAIN", "local")
        .env("GO111MODULE", "off")
        .env("CGO_ENABLED", "0")
        .env("GOCACHE", cache)
        .env("GOOS", "linux")
        .env("GOARCH", "amd64")
        .output()
        .ok()?;
    Some(output)
}

fn go_available() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[test]
fn live_go_fixture_matches_go_tool() {
    if !go_available() {
        eprintln!("go toolchain not available; skipping live go tool comparison");
        return;
    }
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = repository.join("fixtures/go/fixture.go");
    let directory = temp_dir("live");
    let cache = directory.join("gocache");
    fs::create_dir_all(&cache).unwrap();
    fs::copy(&source, directory.join("main.go")).unwrap();

    let build = |output: &str, flags: &[&str]| -> Vec<u8> {
        let mut args = vec!["build", "-o", output];
        args.extend_from_slice(flags);
        args.push("main.go");
        let result = run_go(&directory, &args, &cache).expect("run go build");
        assert!(
            result.status.success(),
            "go build failed: {}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        fs::read(directory.join(output)).unwrap()
    };
    let unstripped = build("unstripped.elf", &[]);
    let stripped = build("stripped.elf", &["-ldflags=-s -w"]);

    let stripped_binary = GoBinary::parse(&stripped).expect("stripped fixture parses");
    assert!(stripped_binary.report().unwrap().stripped);
    let full_binary = GoBinary::parse(&unstripped).expect("unstripped fixture parses");
    assert!(!full_binary.report().unwrap().stripped);
    assert_eq!(
        stripped_binary.functions().len(),
        full_binary.functions().len()
    );

    // `go tool nm` lists every text symbol of the unstripped build.
    let nm = Command::new("go")
        .args(["tool", "nm", "unstripped.elf"])
        .current_dir(&directory)
        .output()
        .unwrap();
    assert!(nm.status.success());
    let nm_text = String::from_utf8(nm.stdout).unwrap();
    let mut symbols: BTreeMap<(u64, String), char> = BTreeMap::new();
    for line in nm_text.lines() {
        let mut parts = line.trim_start().splitn(3, char::is_whitespace);
        let (Some(address), Some(kind), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(value) = u64::from_str_radix(address, 16) else {
            continue;
        };
        let kind = kind.chars().next().unwrap_or('?');
        symbols.insert((value, name.trim().to_owned()), kind);
    }
    let mut checked = 0usize;
    for function in full_binary.functions() {
        let normalized = function.name.replace('·', ".");
        let key = (function.entry, function.name.clone());
        let norm_key = (function.entry, normalized.clone());
        let abi0_key = (function.entry, format!("{normalized}.abi0"));
        assert!(
            symbols.contains_key(&key)
                || symbols.contains_key(&norm_key)
                || symbols.contains_key(&abi0_key),
            "function {} at {:#x} was not in go tool nm",
            function.name,
            function.entry
        );
        checked += 1;
    }
    assert!(checked > 100, "go fixture should contain runtime functions");
    for (name, expected_entry) in [("main.main", None::<u64>), ("main.sum", None::<u64>)] {
        assert!(
            full_binary
                .functions()
                .iter()
                .any(|function| function.name == name),
            "fixture function {name} is missing from pclntab"
        );
        let _ = expected_entry;
    }

    // `go tool addr2line` reads the stripped binary's pclntab.
    let mut probes = Vec::new();
    for name in ["main.main", "main.sum", "main.makePoint"] {
        let Some(function) = stripped_binary
            .functions()
            .iter()
            .find(|function| function.name == name)
        else {
            continue;
        };
        for delta in [0u64, 1, (function.end - function.entry) / 2] {
            let pc = function.entry + delta;
            if pc < function.end {
                probes.push((pc, name, function));
            }
        }
    }
    assert!(!probes.is_empty());
    let mut input = String::new();
    for (pc, _, _) in &probes {
        input.push_str(&format!("{pc:#x}\n"));
    }
    let mut addr2line = Command::new("go")
        .args(["tool", "addr2line", "stripped.elf"])
        .current_dir(&directory)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        addr2line
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let output = addr2line.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines = text.lines();
    for (pc, expected_name, _function) in probes {
        let tool_name = lines.next().unwrap_or("");
        let tool_location = lines.next().unwrap_or("");
        let parsed = stripped_binary
            .functions()
            .iter()
            .find(|f| f.entry <= pc && pc < f.end)
            .expect("probe pc is in a function");
        assert_eq!(parsed.name, tool_name, "function name at {pc:#x}");
        let actual_location = stripped_binary
            .pclntab()
            .location(parsed, pc)
            .unwrap()
            .map(|location| format!("{}:{}", location.file, location.line.unwrap_or(-1)))
            .unwrap_or_else(|| ":-1".to_owned());
        assert_eq!(
            actual_location, tool_location,
            "location at {pc:#x} for {expected_name}"
        );
    }

    // Runtime types from the fixture's own source are present with their
    // compiler layout.
    let types = stripped_binary.types().expect("runtime types parse");
    let by_name: BTreeMap<&str, &fission_data::go::GoRuntimeType> = types
        .iter()
        .map(|ty| (ty.type_string.as_str(), ty))
        .collect();
    let table = stripped_binary.type_table();
    let resolve_type = |name: &str| {
        if let Some(ty) = by_name.get(name) {
            return (*ty).clone();
        }
        let ptr_name = format!("*{name}");
        let ptr = by_name
            .get(ptr_name.as_str())
            .unwrap_or_else(|| panic!("{name} (or {ptr_name}) runtime type missing"));
        let TypeDetails::Pointer { elem } = ptr.details else {
            panic!("{ptr_name} is not a pointer type");
        };
        table.type_at(elem).unwrap()
    };
    let point = resolve_type("main.Point");
    assert_eq!(point.kind, TypeKind::Struct);
    assert_eq!(point.size, 48);
    assert_eq!(point.align, 8);
    let TypeDetails::Struct { fields } = &point.details else {
        panic!("main.Point is not a struct");
    };
    let field_summary: Vec<(&str, u64)> = fields
        .iter()
        .map(|field| (field.name.as_str(), field.offset))
        .collect();
    assert_eq!(
        field_summary,
        vec![("X", 0), ("Y", 8), ("Name", 16), ("Tag", 32)]
    );
    let pair = resolve_type("main.Pair");
    assert_eq!(pair.kind, TypeKind::Struct);
    assert_eq!(pair.size, 56);
    assert_eq!(pair.align, 8);
    if by_name.contains_key("main.Shape") || by_name.contains_key("*main.Shape") {
        let shape = resolve_type("main.Shape");
        assert_eq!(shape.kind, TypeKind::Interface);
    }
    let report = stripped_binary.report().unwrap();
    assert!(report.packages.contains_key("main"));
    assert!(report.packages["main"].functions >= 3);
    let version_info = Command::new("go")
        .arg("env")
        .arg("GOVERSION")
        .current_dir(&directory)
        .output()
        .unwrap();
    let version_text = String::from_utf8(version_info.stdout).unwrap();
    assert_eq!(
        full_binary.build_info().unwrap().go_version,
        version_text.trim()
    );

    let _ = fs::remove_dir_all(&directory);
}

// Keep the seed updater contract like the FPK3 fuzz seeds.
#[test]
fn committed_fuzz_seeds_match_the_fixture_builder() {
    let seeds = vec![
        (
            "valid-go120.elf".to_owned(),
            build_fixture(&FixtureOptions::default()).bytes,
        ),
        (
            "valid-go127.elf".to_owned(),
            build_fixture(&FixtureOptions {
                layout: FixtureLayout::Go127,
                go_version: "go1.27.5",
                sections: false,
            })
            .bytes,
        ),
    ];
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/go_metadata");
    if std::env::var("GO_METADATA_UPDATE_FUZZ_SEEDS").is_ok() {
        fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in &seeds {
            fs::write(directory.join(name), bytes).unwrap();
        }
        return;
    }
    let mut on_disk: Vec<String> = fs::read_dir(&directory)
        .expect("run with GO_METADATA_UPDATE_FUZZ_SEEDS=1 to create the seeds")
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut expected: Vec<String> = seeds.iter().map(|(name, _)| name.clone()).collect();
    expected.sort();
    assert_eq!(on_disk, expected, "fuzz seed files differ from the builder");
    for (name, bytes) in &seeds {
        let saved = fs::read(directory.join(name)).unwrap();
        assert_eq!(&saved, bytes, "seed {name} differs from the builder");
    }
}
