//! Parsers of what the capture of a language pack reads from a built fixture:
//! the layout lines the program prints, `nm` listings, demangled names and the
//! DWARF entries of `readelf --debug-dump=info`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::error::Result;
use crate::kb::common::invalid;
use crate::typedb::dies::Die;

/// The layout of one type as the running program observed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedLayout {
    pub name: String,
    pub size: u64,
    pub align: u64,
    /// Field names and byte offsets, in the order printed.
    pub fields: Vec<(String, u64)>,
}

/// One line of `nm --defined-only`, with the source location `-l` adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NmSymbol {
    pub address: u64,
    pub kind: char,
    pub name: String,
    pub location: Option<String>,
}

/// What the debug information says about the function at one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwarfFunction {
    /// The linkage name, or the name where the entry has none.
    pub linkage_name: String,
    pub name: String,
    pub generic_arguments: Vec<String>,
}

/// What the debug information says about one struct or class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwarfLayout {
    pub size: u64,
    pub align: Option<u64>,
    pub fields: BTreeMap<String, u64>,
}

pub fn parse_layouts(stdout: &str) -> Result<Vec<ObservedLayout>> {
    let mut layouts = Vec::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("layout ") else {
            continue;
        };
        let bad = || invalid(format!("malformed layout line: {line:?}"));
        let mut words = rest.split_whitespace();
        let name = words.next().ok_or_else(bad)?.to_owned();
        let size = words.next().and_then(|w| w.parse().ok()).ok_or_else(bad)?;
        let align = words.next().and_then(|w| w.parse().ok()).ok_or_else(bad)?;
        let fields = words
            .map(|word| {
                let (field, offset) = word.split_once('@').ok_or_else(bad)?;
                Ok((field.to_owned(), offset.parse().map_err(|_| bad())?))
            })
            .collect::<Result<Vec<_>>>()?;
        layouts.push(ObservedLayout {
            name,
            size,
            align,
            fields,
        });
    }
    Ok(layouts)
}

#[must_use]
pub fn parse_nm(listing: &str) -> Vec<NmSymbol> {
    listing
        .lines()
        .filter_map(|line| {
            let (entry, location) = match line.split_once('\t') {
                Some((entry, location)) => (entry, Some(location.to_owned())),
                None => (line, None),
            };
            let mut words = entry.splitn(3, ' ');
            let address = u64::from_str_radix(words.next()?, 16).ok()?;
            let mut kind = words.next()?.chars();
            let (kind, None) = (kind.next()?, kind.next()) else {
                return None;
            };
            Some(NmSymbol {
                address,
                kind,
                name: words.next()?.to_owned(),
                location,
            })
        })
        .collect()
}

/// What makes a symbol of a fixture binary the fixture's own.
#[derive(Debug, Clone, Copy)]
pub enum Owner<'a> {
    /// `nm -l` places it in this source file.
    SourceFile(&'a str),
    /// Its Go symbol name is in this package.
    GoPackage(&'a str),
}

/// The functions of `symbols` that `owner` owns.
#[must_use]
pub fn owned_code<'a>(symbols: &'a [NmSymbol], owner: Owner<'_>) -> Vec<&'a NmSymbol> {
    symbols
        .iter()
        // Code, strong, local or weak; not data.
        .filter(|symbol| matches!(symbol.kind, 'T' | 't' | 'W' | 'w'))
        .filter(|symbol| match owner {
            Owner::SourceFile(file) => symbol.location.as_deref().is_some_and(|location| {
                let path = location.rsplit_once(':').map_or(location, |(path, _)| path);
                path.rsplit('/').next() == Some(file)
            }),
            Owner::GoPackage(package) => symbol
                .name
                .strip_prefix(package)
                .is_some_and(|rest| rest.starts_with('.')),
        })
        .collect()
}

/// What a demangler adds that is not part of a name: the crate hashes of the
/// Rust v0 scheme and the suffixes GCC gives its clones.
static NOISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[[0-9a-f]{16}\]| \[clone [^\]]*\]").expect("the pattern compiles")
});

#[must_use]
pub fn normalize_demangled(name: &str) -> String {
    NOISE.replace_all(name, "").into_owned()
}

/// Splits `name` into the name without its type arguments and those arguments.
#[must_use]
pub fn split_generics(name: &str) -> (String, Vec<String>) {
    let unchanged = || (name.to_owned(), Vec::new());
    let Some(open) = name.find('<') else {
        return unchanged();
    };
    let before = &name[..open];
    if !before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':')
    {
        return unchanged();
    }
    let mut depth = 0_usize;
    let mut arguments = Vec::new();
    let mut start = open + 1;
    for (index, c) in name.char_indices().skip_while(|(index, _)| *index < open) {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    arguments.push(name[start..index].trim().to_owned());
                    let prefix = before.strip_suffix("::").unwrap_or(before);
                    return (format!("{prefix}{}", &name[index + 1..]), arguments);
                }
            }
            ',' if depth == 1 => {
                arguments.push(name[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    unchanged()
}

/// An address as `readelf` prints it, also where it went through an index.
fn address_of(die: &Die, attribute: &str) -> Option<u64> {
    u64::from_str_radix(die.string(attribute).strip_prefix("0x")?, 16).ok()
}

fn number(die: &Die, attribute: &str) -> Result<Option<u64>> {
    die.integer(attribute)?
        .map(|value| {
            u64::try_from(value)
                .map_err(|_| invalid(format!("DWARF {attribute} is out of range: {value}")))
        })
        .transpose()
}

/// Each entry of `unit` with the index of the entry that contains it.
fn with_parents(unit: &[Die]) -> impl Iterator<Item = (&Die, Option<&Die>)> {
    let mut open: Vec<&Die> = Vec::new();
    unit.iter().map(move |die| {
        open.truncate(die.depth);
        let parent = open.last().copied();
        open.push(die);
        (die, parent)
    })
}

pub fn dwarf_functions(
    units: &[Vec<Die>],
    addresses: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, DwarfFunction>> {
    let entries: BTreeMap<u64, (&Die, Option<&Die>)> = units
        .iter()
        .flat_map(|unit| with_parents(unit))
        .map(|(die, parent)| (die.offset, (die, parent)))
        .collect();
    let mut functions = BTreeMap::new();
    for &(die, parent) in entries.values() {
        if die.tag != "DW_TAG_subprogram" {
            continue;
        }
        let Some(address) = address_of(die, "DW_AT_low_pc") else {
            continue;
        };
        if !addresses.contains(&address) {
            continue;
        }
        // A concrete entry names itself through the entry it refers to.
        let (mut at, mut declared_in) = (die, parent);
        let (mut linkage, mut name) = (None, None);
        for _ in 0..8 {
            let text = |attribute| Some(at.string(attribute)).filter(|text| !text.is_empty());
            linkage = linkage.or_else(|| text("DW_AT_linkage_name"));
            name = name.or_else(|| text("DW_AT_name"));
            let next = at
                .reference("DW_AT_specification")
                .or_else(|| at.reference("DW_AT_abstract_origin"))
                .and_then(|offset| entries.get(&offset));
            let Some(&(next, above)) = next else {
                break;
            };
            (at, declared_in) = (next, above);
        }
        let Some(name) = name.or(linkage) else {
            return Err(invalid(format!("the function at {address:#x} has no name")));
        };
        let mut generic_arguments = split_generics(name).1;
        if generic_arguments.is_empty() {
            if let Some(class) = declared_in.filter(|die| is_record(die)) {
                generic_arguments = split_generics(class.string("DW_AT_name")).1;
            }
        }
        let found = DwarfFunction {
            linkage_name: linkage.unwrap_or(name).to_owned(),
            name: name.to_owned(),
            generic_arguments,
        };
        functions.insert(address, found);
    }
    Ok(functions)
}

fn is_record(die: &Die) -> bool {
    matches!(
        die.tag.as_str(),
        "DW_TAG_structure_type" | "DW_TAG_class_type"
    )
}

/// The layout of the struct or class `name`, which must be directly inside
/// `namespace` when one is given. Every definition of it must agree.
pub fn dwarf_layout(
    units: &[Vec<Die>],
    namespace: Option<&str>,
    name: &str,
) -> Result<Option<DwarfLayout>> {
    let mut found: Option<DwarfLayout> = None;
    for unit in units {
        for (index, (die, parent)) in with_parents(unit).enumerate() {
            if !is_record(die) || die.string("DW_AT_name") != name {
                continue;
            }
            let inside = match (namespace, parent) {
                (Some(namespace), Some(parent)) => {
                    parent.tag == "DW_TAG_namespace" && parent.string("DW_AT_name") == namespace
                }
                (None, Some(parent)) => parent.tag == "DW_TAG_compile_unit",
                _ => false,
            };
            // A declaration without a size describes no layout.
            let Some(size) = number(die, "DW_AT_byte_size")?.filter(|_| inside) else {
                continue;
            };
            let mut fields = BTreeMap::new();
            for child in unit[index + 1..]
                .iter()
                .take_while(|child| child.depth > die.depth)
                .filter(|child| child.depth == die.depth + 1 && child.tag == "DW_TAG_member")
            {
                // Static members have no place in the object.
                if let Some(offset) = number(child, "DW_AT_data_member_location")? {
                    fields.insert(child.string("DW_AT_name").to_owned(), offset);
                }
            }
            let layout = DwarfLayout {
                size,
                align: number(die, "DW_AT_alignment")?,
                fields,
            };
            if found.as_ref().is_some_and(|other| *other != layout) {
                return Err(invalid(format!(
                    "the debug information describes {name} in two ways"
                )));
            }
            found = Some(layout);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typedb::dies::parse_dies;

    #[test]
    fn layout_lines_are_read_and_other_output_is_skipped() {
        let stdout = "area=30 sum=3\nlayout Point 24 8 x@0 y@8 tag@16\nlayout MaybeNonZero 8 8\n";
        let layouts = parse_layouts(stdout).unwrap();
        assert_eq!(layouts.len(), 2);
        assert_eq!(layouts[0].name, "Point");
        assert_eq!((layouts[0].size, layouts[0].align), (24, 8));
        assert_eq!(
            layouts[0].fields,
            [
                ("x".to_owned(), 0),
                ("y".to_owned(), 8),
                ("tag".to_owned(), 16)
            ]
        );
        assert!(layouts[1].fields.is_empty());
    }

    #[test]
    fn a_malformed_layout_line_is_an_error_not_a_skip() {
        assert!(parse_layouts("layout Point 24\n").is_err());
        assert!(parse_layouts("layout Point 24 8 x\n").is_err());
    }

    #[test]
    fn nm_lines_keep_names_with_spaces_and_their_location() {
        let listing = "0000000000401250 T _Z11fkb_cpp_sumii\t././fixture.cpp:50\n\
                       0000000000015360 T fkb_rust_make_point\n\
                       000000000049a3e0 T main.(*Point).Area\n";
        let symbols = parse_nm(listing);
        assert_eq!(symbols.len(), 3);
        assert_eq!(symbols[0].address, 0x40_1250);
        assert_eq!(symbols[0].location.as_deref(), Some("././fixture.cpp:50"));
        assert_eq!(symbols[2].name, "main.(*Point).Area");
        assert_eq!(symbols[2].location, None);
    }

    #[test]
    fn crate_hashes_and_clone_suffixes_are_not_part_of_a_name() {
        assert_eq!(
            normalize_demangled(
                "<fixture[34940e5764e8bb49]::Rect as fixture[34940e5764e8bb49]::Shape>::area"
            ),
            "<fixture::Rect as fixture::Shape>::area"
        );
        assert_eq!(
            normalize_demangled("Box<int>::get() const [clone .isra.0]"),
            "Box<int>::get() const"
        );
    }

    #[test]
    fn type_arguments_are_split_from_the_name() {
        let split = |name: &str| split_generics(name);
        assert_eq!(
            split("fixture::fkb_rust_largest::<i32>"),
            (
                "fixture::fkb_rust_largest".to_owned(),
                vec!["i32".to_owned()]
            )
        );
        assert_eq!(
            split("Box<int>::get() const"),
            ("Box::get() const".to_owned(), vec!["int".to_owned()])
        );
        assert_eq!(
            split("Map<Pair<int, char>, long>"),
            (
                "Map".to_owned(),
                vec!["Pair<int, char>".to_owned(), "long".to_owned()]
            )
        );
        // A qualified path in angle brackets is not a list of type arguments.
        assert_eq!(
            split("<fixture::Rect as fixture::Shape>::area"),
            (
                "<fixture::Rect as fixture::Shape>::area".to_owned(),
                Vec::new()
            )
        );
    }

    #[test]
    fn only_code_from_the_fixture_is_the_fixtures() {
        let symbols = parse_nm(
            "0000000000000001 T _Z3sumv\t././fixture.cpp:5\n\
             0000000000000002 W _ZN4RectD1Ev\t/work/fixture.cpp:7\n\
             0000000000000003 t _ZSt4sortv\t/usr/include/c++/algorithm:9\n\
             0000000000000004 R _ZTS4Rect\t././fixture.cpp:8\n\
             0000000000000005 T no_location\n\
             0000000000000006 T main.sum\n\
             0000000000000007 T runtime.main\n",
        );
        let names = |owner: Owner<'_>| -> Vec<&str> {
            owned_code(&symbols, owner)
                .into_iter()
                .map(|symbol| symbol.name.as_str())
                .collect()
        };
        assert_eq!(
            names(Owner::SourceFile("fixture.cpp")),
            ["_Z3sumv", "_ZN4RectD1Ev"]
        );
        assert_eq!(names(Owner::GoPackage("main")), ["main.sum"]);
    }

    const DUMP: &str = concat!(
        " <0><c>: Abbrev Number: 1 (DW_TAG_compile_unit)\n",
        "    <d>   DW_AT_name        : fixture.cpp\n",
        " <1><20>: Abbrev Number: 2 (DW_TAG_structure_type)\n",
        "    <21>   DW_AT_name        : Box<int>\n",
        "    <25>   DW_AT_byte_size   : 4\n",
        " <2><30>: Abbrev Number: 3 (DW_TAG_member)\n",
        "    <31>   DW_AT_name        : value\n",
        "    <35>   DW_AT_data_member_location: 0\n",
        " <2><40>: Abbrev Number: 4 (DW_TAG_subprogram)\n",
        "    <41>   DW_AT_name        : get\n",
        "    <45>   DW_AT_linkage_name: (indirect string, offset: 0x1): _ZNK3BoxIiE3getEv\n",
        " <1><50>: Abbrev Number: 5 (DW_TAG_subprogram)\n",
        "    <51>   DW_AT_specification: <0x40>\n",
        "    <55>   DW_AT_low_pc      : 0x401240\n",
        " <1><60>: Abbrev Number: 6 (DW_TAG_subprogram)\n",
        "    <61>   DW_AT_name        : main.sum\n",
        "    <65>   DW_AT_low_pc      : (index: 0x3): 0x499ec0\n",
        " <1><70>: Abbrev Number: 7 (DW_TAG_namespace)\n",
        "    <71>   DW_AT_name        : fixture\n",
        " <2><80>: Abbrev Number: 8 (DW_TAG_structure_type)\n",
        "    <81>   DW_AT_name        : Point\n",
        "    <85>   DW_AT_byte_size   : 24\n",
        "    <86>   DW_AT_alignment   : 8\n",
        " <3><90>: Abbrev Number: 9 (DW_TAG_member)\n",
        "    <91>   DW_AT_name        : x\n",
        "    <95>   DW_AT_data_member_location: 0\n",
        " <1><a0>: Abbrev Number: 8 (DW_TAG_structure_type)\n",
        "    <a1>   DW_AT_name        : Point\n",
        "    <a5>   DW_AT_byte_size   : 16\n",
    );

    #[test]
    fn a_function_is_named_through_its_declaration_and_its_class() {
        let units = parse_dies(DUMP);
        let found = dwarf_functions(&units, &BTreeSet::from([0x40_1240, 0x49_9ec0])).unwrap();
        assert_eq!(
            found[&0x40_1240],
            DwarfFunction {
                linkage_name: "_ZNK3BoxIiE3getEv".to_owned(),
                name: "get".to_owned(),
                generic_arguments: vec!["int".to_owned()],
            }
        );
        assert_eq!(found[&0x49_9ec0].linkage_name, "main.sum");
        assert!(found[&0x49_9ec0].generic_arguments.is_empty());
    }

    #[test]
    fn a_layout_comes_from_the_requested_namespace_only() {
        let units = parse_dies(DUMP);
        let point = dwarf_layout(&units, Some("fixture"), "Point")
            .unwrap()
            .unwrap();
        assert_eq!((point.size, point.align), (24, Some(8)));
        assert_eq!(point.fields, BTreeMap::from([("x".to_owned(), 0)]));
        // Without a namespace only the top-level type is meant.
        let other = dwarf_layout(&units, None, "Point").unwrap().unwrap();
        assert_eq!(other.size, 16);
        assert_eq!(dwarf_layout(&units, None, "Missing").unwrap(), None);
    }
}
