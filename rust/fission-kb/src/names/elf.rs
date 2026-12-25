//! Functions of x86-64 and AArch64 ELF relocatable objects and static
//! archives (`docs/FKB_NAMES_ELF.md`).
//!
//! A function is the code at one offset of an executable section that has an
//! `STT_FUNC` symbol. Every other function symbol at that offset, and every
//! non-local label there, is an alias of it. Its size is the symbol's. A
//! symbol without a size (hand-written assembly) ends at the next function
//! symbol of its section, at the end of a sized function around it, or at the
//! end of the section, without the alignment padding.
//!
//! The relocation mask of a function covers every byte that a linker may
//! rewrite for a relocation, which can be more than the relocated field. A
//! relocation type that is not listed here rejects its function.

use std::collections::{BTreeMap, BTreeSet};

use object::read::archive::ArchiveFile;
use object::read::elf::{FileHeader, Rel as _, Rela as _, SectionHeader as _, Sym as _};
use object::{elf, Endianness, SectionIndex, SymbolIndex};

use super::Relocation;
use crate::byte_identification::identifies_by_bytes;
use crate::error::{Error, Result};

type Header = elf::FileHeader64<Endianness>;

const ELF_MAGIC: &[u8] = b"\x7fELF";
/// LLVM bitcode, bare and in its wrapper.
const BITCODE_MAGICS: [&[u8]; 2] = [b"BC\xc0\xde", b"\xde\xc0\x17\x0b"];
/// What GCC puts in an object that holds only LTO bytecode.
const GCC_SLIM_LTO: &[u8] = b"__gnu_lto_slim";
/// The linker joins these sections of several objects into one function.
const FRAGMENT_SECTIONS: [&[u8]; 2] = [b".init", b".fini"];
/// The longest window in front of or behind a relocation.
const MAX_WINDOW: u64 = 16;
/// What reading a library may copy for each of its bytes. A compiler's output
/// holds each name, relocation and byte of code once, apart from the entry
/// points of hand-written assembly that share a body. Archive members,
/// relocation sections or symbols that point at the same bytes over and over
/// would make the reader allocate without bound.
const COPIES_PER_BYTE: u64 = 8;
/// On top of that, so that small libraries are never refused.
const FREE_COPIES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Machine {
    X86_64,
    Aarch64,
}

impl Machine {
    /// Whether a function has enough code for its name to be told from
    /// others. The reader's limit of 8 bytes without relocations was measured
    /// on x86-64 code, where it leaves out the stubs that load a constant and
    /// return (`docs/FKB_IDENTIFICATION_LIMITS.md`). On AArch64 such a stub is
    /// two instructions, exactly 8 bytes, so it takes a third one there. A
    /// stub that only makes a system call is left out too.
    #[must_use]
    pub fn identifiable(self, code: &[u8], masked: u64) -> bool {
        let size = code.len() as u64;
        identifies_by_bytes(size, masked)
            && (self != Self::Aarch64 || size >= 12)
            && !self.is_system_call_stub(code)
    }

    /// Whether `code` loads a system call number, makes that call and returns.
    /// Every runtime that makes the call has these bytes, under a name of its
    /// own: musl's `thrd_yield` is Go's `runtime.osyield`.
    fn is_system_call_stub(self, code: &[u8]) -> bool {
        match self {
            Self::X86_64 => matches!(
                code.strip_prefix(&ENDBR64).unwrap_or(code),
                // mov $number, %eax; syscall; ret, or xor %eax, %eax
                [0xb8, _, _, _, _, 0x0f, 0x05, 0xc3] | [0x31, 0xc0, 0x0f, 0x05, 0xc3]
            ),
            Self::Aarch64 => {
                let code = code.strip_prefix(&BTI_C).unwrap_or(code);
                let Some((number, rest)) = code.split_first_chunk::<4>() else {
                    return false;
                };
                let number = u32::from_le_bytes(*number);
                // `movz x8` or `w8`, or `orr` of an immediate with `xzr`.
                let loads_x8 =
                    number & 0x7fe0_001f == 0x5280_0008 || number & 0x7f80_03ff == 0x3200_03e8;
                loads_x8 && rest == SVC_RET
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Global,
    Weak,
    Local,
}

#[derive(Debug, Clone)]
pub struct ElfFunction {
    /// The name that a link is surest to keep at this code.
    pub name: String,
    /// The other names of the same code, sorted.
    pub aliases: Vec<String>,
    /// Binding of `name`.
    pub binding: Binding,
    /// Archive member, as `name#index`.
    pub member: String,
    pub section: String,
    /// Offset in the section.
    pub address: u64,
    pub code: Vec<u8>,
    /// Ascending by offset. Offset and width are those of the bytes that the
    /// linker may rewrite; the kind is `R_X86_64_*` or `R_AARCH64_*`.
    pub relocations: Vec<Relocation>,
}

#[derive(Debug, Clone, Default)]
pub struct ElfLibrary {
    pub functions: Vec<ElfFunction>,
    /// Machines of the relocatable objects that were read.
    pub machines: BTreeSet<Machine>,
    /// Members and functions that were not read, by reason.
    pub skipped: BTreeMap<String, u64>,
}

impl ElfLibrary {
    fn skip(&mut self, reason: &str) {
        *self.skipped.entry(reason.to_owned()).or_default() += 1;
    }
}

/// How much more reading one library may copy.
struct Budget {
    left: u64,
    exhausted: bool,
}

impl Budget {
    fn of(data: &[u8]) -> Self {
        Self {
            left: (data.len() as u64)
                .saturating_mul(COPIES_PER_BYTE)
                .saturating_add(FREE_COPIES),
            exhausted: false,
        }
    }

    /// Whether `bytes` more may be copied. Once it is refused, the library is
    /// not read.
    fn allows(&mut self, bytes: usize) -> bool {
        match self.left.checked_sub(bytes as u64) {
            Some(left) => self.left = left,
            None => self.exhausted = true,
        }
        !self.exhausted
    }

    fn check(&self) -> Result<()> {
        if self.exhausted {
            return Err(invalid(
                "its members, relocations or symbols repeat the same bytes",
            ));
        }
        Ok(())
    }
}

/// What a linker may rewrite for one relocation.
#[derive(Clone, Copy)]
enum Patch {
    /// Not a type that this reader knows.
    Unknown,
    Nothing,
    /// `before` bytes of the instruction in front of the field, and `after`
    /// bytes from the start of the field on.
    Bytes {
        before: u64,
        after: u64,
    },
    /// Whole AArch64 instructions, starting with the relocated one.
    Instructions(u64),
}

const fn field(width: u64) -> Patch {
    Patch::Bytes {
        before: 0,
        after: width,
    }
}

const fn around(before: u64, after: u64) -> Patch {
    Patch::Bytes { before, after }
}

/// `R_X86_64_*`, after the relocation table of the x86-64 psABI. The windows
/// are the instructions that its linker optimization and thread-local storage
/// sections let a linker rewrite.
fn x86_64_patch(kind: u32) -> Patch {
    match kind {
        0 => Patch::Nothing,
        // 64, DTPOFF64, TPOFF64, PC64, GOTOFF64, GOT64, GOTPCREL64, GOTPC64,
        // PLTOFF64, SIZE64
        1 | 17 | 18 | 24 | 25 | 27..=29 | 31 | 33 => field(8),
        // PC32, GOT32, PLT32, 32, 32S, DTPOFF32, TPOFF32, GOTPC32, SIZE32
        2..=4 | 10 | 11 | 21 | 23 | 26 | 32 => field(4),
        12 | 13 => field(2), // 16, PC16
        14 | 15 => field(1), // 8, PC8
        // GOTPCREL, GOTTPOFF, GOTPC32_TLSDESC, REX_GOTPCRELX: opcode, ModRM
        // and REX in front of the field
        9 | 22 | 34 | 42 => around(3, 4),
        41 => around(2, 4),      // GOTPCRELX
        43..=45 => around(4, 4), // CODE_4_*
        46..=48 => around(5, 4), // CODE_5_*
        49..=51 => around(6, 4), // CODE_6_*
        19 => around(4, 12),     // TLSGD: the 16 bytes of its sequence
        20 => around(3, 9),      // TLSLD: the 12 bytes of its sequence
        35 => field(2),          // TLSDESC_CALL: `call *(%rax)`
        _ => Patch::Unknown,
    }
}

/// `R_AARCH64_*`, after the static relocation tables of the AArch64 ELF ABI.
/// Every relocation of an instruction covers the whole instruction: its bits
/// are spread over bytes that also hold the opcode and registers, and a linker
/// may replace the instruction (`adrp; add` with `nop; adr`, a call of an
/// undefined weak function with `nop`, thread-local storage accesses).
fn aarch64_patch(kind: u32) -> Patch {
    match kind {
        0 | 256 => Patch::Nothing,
        257 | 260 | 307 => field(8), // ABS64, PREL64, GOTREL64
        // ABS32, PREL32, GOTREL32, PLT32, GOTPCREL32
        258 | 261 | 308 | 314 | 315 => field(4),
        259 | 262 => field(2), // ABS16, PREL16
        // TLSGD and TLSLD sequences: with their `bl __tls_get_addr; nop`
        512 | 514 | 517 | 519 => Patch::Instructions(3),
        // MOVW, PC-relative, LO12, branches, GOT-relative and thread-local
        263..=280 | 282..=293 | 299..=306 | 309..=313 | 513 | 515 | 516 | 518 | 520..=573 => {
            Patch::Instructions(1)
        }
        _ => Patch::Unknown,
    }
}

/// Alignment padding as assemblers and linkers write it, longest first.
const X86_NOPS: [&[u8]; 11] = [
    &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
    &[0x0f, 0x1f, 0x44, 0x00, 0x00],
    &[0x0f, 0x1f, 0x40, 0x00],
    &[0x0f, 0x1f, 0x00],
    &[0x66, 0x90],
    &[0x90],
    &[0xcc],
];
/// `endbr64` and `bti c`, the landing pads in front of a function.
const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const BTI_C: [u8; 4] = [0x5f, 0x24, 0x03, 0xd5];
/// `svc #0; ret`.
const SVC_RET: [u8; 8] = [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6];
/// `nop` and the zero word.
const A64_PADDING: [[u8; 4]; 2] = [[0x1f, 0x20, 0x03, 0xd5], [0, 0, 0, 0]];

/// Whether x86-64 `code` ends in a return, a jump or a trap.
fn ends_a_function(code: &[u8]) -> bool {
    let from_end = |back: usize| code.len().checked_sub(back).map(|at| code[at]);
    matches!(from_end(1), Some(0xc3 | 0xf4)) // ret, hlt
        || from_end(2) == Some(0xeb) // jmp rel8
        || from_end(5) == Some(0xe9) // jmp rel32
        || code.ends_with(&[0x0f, 0x0b]) // ud2
}

/// The length of `code`, a function whose symbol has no size, without the
/// padding at its end, and no less than `floor`.
///
/// AArch64 instructions are all four bytes, so padding is unambiguous. x86-64
/// bytes can be read as padding when they are the end of an instruction, so
/// padding is dropped only if what is left ends a function.
#[must_use]
pub fn trim_padding(machine: Machine, code: &[u8], floor: usize) -> usize {
    let mut len = code.len();
    match machine {
        Machine::Aarch64 => {
            while len % 4 == 0
                && len >= floor + 4
                && A64_PADDING.iter().any(|word| code[..len].ends_with(word))
            {
                len -= 4;
            }
            len
        }
        Machine::X86_64 => {
            while let Some(nop) = X86_NOPS
                .iter()
                .find(|nop| len >= floor + nop.len() && code[..len].ends_with(nop))
            {
                len -= nop.len();
                // Longer padding repeats the operand-size prefix.
                while nop.len() > 2 && len > floor && code[len - 1] == 0x66 {
                    len -= 1;
                }
            }
            if ends_a_function(&code[..len]) {
                len
            } else {
                code.len()
            }
        }
    }
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::Generation(format!("not a readable library: {error}"))
}

pub(super) fn is_bitcode(data: &[u8]) -> bool {
    BITCODE_MAGICS.iter().any(|magic| data.starts_with(magic))
}

/// Whether `data` is one ELF object or bitcode file rather than an archive.
pub(super) fn is_object(data: &[u8]) -> bool {
    data.starts_with(ELF_MAGIC) || is_bitcode(data)
}

/// Read every function of an ELF object, or of the objects of an archive.
pub fn read_library(data: &[u8]) -> Result<ElfLibrary> {
    let mut library = ElfLibrary::default();
    let mut budget = Budget::of(data);
    if is_object(data) {
        read_member(data, "#0", &mut library, &mut budget);
        budget.check()?;
        return Ok(library);
    }
    let archive = ArchiveFile::parse(data).map_err(invalid)?;
    for (index, member) in archive.members().enumerate() {
        let member = member.map_err(invalid)?;
        // A thin archive holds the names of files, not their bytes.
        if member.is_thin() {
            library.skip("thin_archive_member");
            continue;
        }
        let content = member.data(data).map_err(invalid)?;
        let name = String::from_utf8_lossy(member.name()).into_owned();
        // A member costs its size each time that it is listed.
        if budget.allows(content.len() + name.len()) {
            let member = format!("{name}#{index}");
            read_member(content, &member, &mut library, &mut budget);
        }
        budget.check()?;
    }
    Ok(library)
}

fn read_member(data: &[u8], member: &str, library: &mut ElfLibrary, budget: &mut Budget) {
    if is_bitcode(data) {
        return library.skip("llvm_bitcode");
    }
    if !data.starts_with(ELF_MAGIC) {
        return library.skip("not_elf");
    }
    // Class, data encoding and OS ABI of the identification bytes.
    let (Some(&class), Some(&encoding), Some(&os_abi)) = (data.get(4), data.get(5), data.get(7))
    else {
        return library.skip("unreadable");
    };
    if class != elf::ELFCLASS64 || encoding != elf::ELFDATA2LSB {
        return library.skip("other_machine");
    }
    // Objects do not name an OS, apart from the GNU extensions of Linux.
    if !matches!(os_abi, elf::ELFOSABI_SYSV | elf::ELFOSABI_GNU) {
        return library.skip("other_os");
    }
    if read_object(data, member, library, budget).is_err() {
        library.skip("unreadable");
    }
}

/// A function symbol or label at one offset of a code section.
struct Label {
    name: String,
    kind: u8,
    binding: u8,
    size: u64,
}

impl Label {
    /// Order of preference for the name of the code: typed function symbols
    /// before labels; then strong global names, which no other definition can
    /// take over, local ones, and weak ones; then the plainest name.
    fn preference(&self) -> (bool, u8, usize, usize, &str) {
        let binding = match self.binding {
            elf::STB_LOCAL => 1,
            elf::STB_WEAK => 2,
            _ => 0,
        };
        let underscores = self.name.len() - self.name.trim_start_matches('_').len();
        (
            self.kind != elf::STT_FUNC,
            binding,
            underscores,
            self.name.len(),
            &self.name,
        )
    }
}

struct CodeSection<'data> {
    name: &'data [u8],
    content: &'data [u8],
    /// `(offset, type)`, ascending.
    relocations: Vec<(u64, u32)>,
    /// Why the relocations are not known, if they are not.
    unread: Option<&'static str>,
    labels: BTreeMap<u64, Vec<Label>>,
}

fn read_object(
    data: &[u8],
    member: &str,
    library: &mut ElfLibrary,
    budget: &mut Budget,
) -> object::Result<()> {
    let header = Header::parse(data)?;
    let endian = header.endian()?;
    if header.e_type(endian) != elf::ET_REL {
        library.skip("not_relocatable");
        return Ok(());
    }
    let machine = match header.e_machine(endian) {
        elf::EM_X86_64 => Machine::X86_64,
        elf::EM_AARCH64 => Machine::Aarch64,
        _ => {
            library.skip("other_machine");
            return Ok(());
        }
    };
    let sections = header.sections(endian, data)?;
    let symbols = sections.symbols(endian, data, elf::SHT_SYMTAB)?;
    for symbol in symbols.symbols() {
        let Ok(name) = symbols.symbol_name(endian, symbol) else {
            continue;
        };
        if !budget.allows(name.len()) {
            return Ok(());
        }
        if name == GCC_SLIM_LTO {
            library.skip("gcc_lto");
            return Ok(());
        }
    }
    library.machines.insert(machine);

    let code_flags = u64::from(elf::SHF_ALLOC | elf::SHF_EXECINSTR);
    let mut code: BTreeMap<usize, CodeSection<'_>> = BTreeMap::new();
    for (index, section) in sections.enumerate() {
        if section.sh_type(endian) != elf::SHT_PROGBITS
            || section.sh_flags(endian) & code_flags != code_flags
        {
            continue;
        }
        code.insert(
            index.0,
            CodeSection {
                name: sections.section_name(endian, section)?,
                content: section.data(endian, data)?,
                relocations: Vec::new(),
                unread: None,
                labels: BTreeMap::new(),
            },
        );
    }

    for section in sections.iter() {
        let kind = section.sh_type(endian);
        if !matches!(kind, elf::SHT_RELA | elf::SHT_REL | elf::SHT_CREL) {
            continue;
        }
        let target = SectionIndex(section.sh_info(endian) as usize);
        let Some(target) = code.get_mut(&target.0) else {
            continue;
        };
        if let Ok(Some((entries, _))) = section.rela(endian, data) {
            if !budget.allows(std::mem::size_of_val(entries)) {
                return Ok(());
            }
            target.relocations.extend(
                entries
                    .iter()
                    .map(|r| (r.r_offset(endian), r.r_type(endian, false))),
            );
        } else if let Ok(Some((entries, _))) = section.rel(endian, data) {
            if !budget.allows(std::mem::size_of_val(entries)) {
                return Ok(());
            }
            target.relocations.extend(
                entries
                    .iter()
                    .map(|r| (r.r_offset(endian), r.r_type(endian))),
            );
        } else if kind == elf::SHT_CREL {
            // Compact relocations are not read.
            target.unread = Some("unknown_relocation");
        } else {
            target.unread = Some("unreadable");
        }
    }

    for (index, symbol) in symbols.symbols().iter().enumerate() {
        let (kind, binding) = (symbol.st_type(), symbol.st_bind());
        // A local label without a type is the assembler's, not a name.
        let named = match kind {
            elf::STT_FUNC | elf::STT_GNU_IFUNC => true,
            elf::STT_NOTYPE => binding != elf::STB_LOCAL,
            _ => false,
        };
        if !named {
            continue;
        }
        let Some(section) = symbols.symbol_section(endian, symbol, SymbolIndex(index))? else {
            continue;
        };
        let Some(section) = code.get_mut(&section.0) else {
            continue;
        };
        let name = symbols.symbol_name(endian, symbol)?;
        // `.L` labels and the `$x` and `$d` mapping symbols of AArch64.
        if name.is_empty() || name.starts_with(b".L") || name.starts_with(b"$") {
            continue;
        }
        if !budget.allows(name.len()) {
            return Ok(());
        }
        section
            .labels
            .entry(symbol.st_value(endian))
            .or_default()
            .push(Label {
                name: String::from_utf8_lossy(name).into_owned(),
                kind,
                binding,
                size: symbol.st_size(endian),
            });
    }

    for section in code.values_mut() {
        section.relocations.sort_unstable();
        read_functions(machine, member, section, library, budget);
    }
    Ok(())
}

fn is_function(label: &Label) -> bool {
    matches!(label.kind, elf::STT_FUNC | elf::STT_GNU_IFUNC)
}

fn read_functions(
    machine: Machine,
    member: &str,
    section: &CodeSection<'_>,
    library: &mut ElfLibrary,
    budget: &mut Budget,
) {
    let length = section.content.len() as u64;
    // Where each function symbol starts, and the end of every sized one.
    let mut starts = BTreeSet::new();
    let mut sized = Vec::new();
    for (address, labels) in &section.labels {
        for label in labels.iter().filter(|label| is_function(label)) {
            starts.insert(*address);
            if label.size > 0 {
                sized.push((*address, address.saturating_add(label.size)));
            }
        }
    }
    for (&start, labels) in &section.labels {
        let kinds = |kind| labels.iter().any(|label| label.kind == kind);
        if !kinds(elf::STT_FUNC) {
            library.skip(if kinds(elf::STT_GNU_IFUNC) {
                // The code chooses an implementation; it is not the function.
                "ifunc"
            } else {
                "untyped_symbol"
            });
            continue;
        }
        if FRAGMENT_SECTIONS.contains(&section.name) {
            library.skip("section_fragment");
            continue;
        }
        let sizes: BTreeSet<u64> = labels
            .iter()
            .filter(|label| label.kind == elf::STT_FUNC && label.size > 0)
            .map(|label| label.size)
            .collect();
        if sizes.len() > 1 {
            library.skip("conflicting_sizes");
            continue;
        }
        let size = sizes.first().copied();
        let end = match size {
            Some(size) => start.saturating_add(size),
            None => starts
                .range(start.saturating_add(1)..)
                .next()
                .copied()
                .into_iter()
                .chain(
                    sized
                        .iter()
                        .filter(|(from, to)| *from < start && start < *to)
                        .map(|(_, to)| *to),
                )
                .min()
                .unwrap_or(length)
                .min(length),
        };
        if start > length || end > length {
            library.skip("unreadable");
            continue;
        }
        // A function that cannot be reached has no code: its symbol is at the
        // end of its section.
        if start == end {
            continue;
        }
        if let Some(reason) = section.unread {
            library.skip(reason);
            continue;
        }
        // What the function copies: its bytes, the relocations that are looked
        // at for its mask, and where it is from.
        let before = |to| {
            section
                .relocations
                .partition_point(|(offset, _)| *offset < to)
        };
        let scanned = before(end) - before(start.saturating_sub(MAX_WINDOW));
        let copied = (end - start) as usize
            + scanned * std::mem::size_of::<Relocation>()
            + member.len()
            + section.name.len();
        if !budget.allows(copied) {
            return;
        }
        let relocations = match mask(machine, &section.relocations, start, end) {
            Ok(relocations) => relocations,
            Err(reason) => {
                library.skip(reason);
                continue;
            }
        };
        let body = &section.content[start as usize..end as usize];
        let len = match size {
            Some(_) => body.len(),
            None => {
                let floor = relocations
                    .iter()
                    .map(|r| r.offset as usize + usize::from(r.width))
                    .max()
                    .unwrap_or(0);
                trim_padding(machine, body, floor)
            }
        };
        if len == 0 {
            continue;
        }
        let chosen = labels
            .iter()
            .filter(|label| label.kind != elf::STT_GNU_IFUNC)
            .min_by_key(|label| label.preference());
        // There is a typed function symbol, as checked above.
        let Some(chosen) = chosen else {
            continue;
        };
        let aliases: BTreeSet<&str> = labels
            .iter()
            .filter(|label| label.kind != elf::STT_GNU_IFUNC && label.name != chosen.name)
            .map(|label| label.name.as_str())
            .collect();
        library.functions.push(ElfFunction {
            name: chosen.name.clone(),
            aliases: aliases.into_iter().map(str::to_owned).collect(),
            binding: match chosen.binding {
                elf::STB_LOCAL => Binding::Local,
                elf::STB_WEAK => Binding::Weak,
                _ => Binding::Global,
            },
            member: member.to_owned(),
            section: String::from_utf8_lossy(section.name).into_owned(),
            address: start,
            code: body[..len].to_vec(),
            relocations,
        });
    }
}

/// The bytes of `[start, end)` that a linker may rewrite, or why the function
/// there cannot be read.
fn mask(
    machine: Machine,
    relocations: &[(u64, u32)],
    start: u64,
    end: u64,
) -> std::result::Result<Vec<Relocation>, &'static str> {
    let first =
        relocations.partition_point(|(offset, _)| *offset < start.saturating_sub(MAX_WINDOW));
    let mut masked = Vec::new();
    for &(offset, kind) in relocations[first..]
        .iter()
        .take_while(|(offset, _)| *offset < end)
    {
        let patch = match machine {
            Machine::X86_64 => x86_64_patch(kind),
            Machine::Aarch64 => aarch64_patch(kind),
        };
        let (before, after) = match patch {
            Patch::Nothing => continue,
            // In front of the function it is another function's business.
            Patch::Unknown if offset < start => continue,
            Patch::Unknown => return Err("unknown_relocation"),
            Patch::Bytes { before, after } => (before, after),
            Patch::Instructions(count) => {
                if offset % 4 != 0 {
                    return Err("misaligned_relocation");
                }
                (0, count * 4)
            }
        };
        let to = offset.saturating_add(after);
        if offset < start {
            if to > start {
                return Err("relocation_past_end");
            }
            continue;
        }
        if to > end {
            return Err("relocation_past_end");
        }
        // The instruction in front of the field starts in the function.
        let from = offset.saturating_sub(before).max(start);
        let (Ok(offset), Ok(width), Ok(kind)) = (
            u32::try_from(from - start),
            u8::try_from(to - from),
            u16::try_from(kind),
        ) else {
            return Err("unreadable");
        };
        masked.push(Relocation {
            offset,
            kind,
            width,
        });
    }
    masked.sort_by_key(|relocation| relocation.offset);
    Ok(masked)
}
