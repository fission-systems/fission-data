//! The types of one compilation unit: their C spellings, canonical forms,
//! sizes and alignments.
//!
//! Each walk carries the entries it is inside of, so that types that refer to
//! each other end.

use std::collections::{BTreeSet, HashMap};

use crate::error::Result;
use crate::typedb::dies::Die;

/// A formal parameter of a function or function type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parameter {
    pub name: String,
    pub spelling: String,
    pub canonical: String,
}

const AGGREGATES: [&str; 3] = [
    "DW_TAG_structure_type",
    "DW_TAG_union_type",
    "DW_TAG_enumeration_type",
];

/// The `struct`, `union` or `enum` keyword of an aggregate tag.
pub(crate) fn aggregate_kind(tag: &str) -> Option<&'static str> {
    match tag {
        "DW_TAG_structure_type" => Some("struct"),
        "DW_TAG_union_type" => Some("union"),
        "DW_TAG_enumeration_type" => Some("enum"),
        _ => None,
    }
}

/// The source and canonical keywords of a type qualifier.
fn qualifier(tag: &str) -> Option<(&'static str, &'static str)> {
    match tag {
        "DW_TAG_const_type" => Some(("const", "const")),
        "DW_TAG_volatile_type" => Some(("volatile", "volatile")),
        "DW_TAG_restrict_type" => Some(("restrict", "restrict")),
        "DW_TAG_atomic_type" => Some(("_Atomic", "atomic")),
        _ => None,
    }
}

/// Whether the size and alignment of a type are those of the type it names.
fn passes_through(tag: &str) -> bool {
    tag == "DW_TAG_typedef" || qualifier(tag).is_some()
}

fn name_or<'a>(name: &'a str, otherwise: &'a str) -> &'a str {
    if name.is_empty() {
        otherwise
    } else {
        name
    }
}

/// The offsets of the entries a walk is inside of.
type Path = Vec<u64>;

pub(crate) struct Unit<'a> {
    by_offset: HashMap<u64, &'a Die>,
    children: HashMap<u64, Vec<&'a Die>>,
    /// The aggregates with a size, by tag and name; a declaration without one
    /// stands for the definition of its name.
    complete: HashMap<(&'a str, &'a str), &'a Die>,
    pointer_bytes: i128,
    /// Referenced offsets without an entry, not yet counted.
    pub unresolved: BTreeSet<u64>,
}

impl<'a> Unit<'a> {
    pub fn new(dies: &'a [Die], pointer_bytes: i128) -> Result<Self> {
        let mut by_offset = HashMap::new();
        let mut complete = HashMap::new();
        for die in dies {
            by_offset.insert(die.offset, die);
            let name = die.string("DW_AT_name");
            if AGGREGATES.contains(&die.tag.as_str())
                && !name.is_empty()
                && die.integer("DW_AT_byte_size")?.is_some()
            {
                complete.insert((die.tag.as_str(), name), die);
            }
        }
        // An entry belongs to the last one above it that is one level up.
        let mut lists: Vec<Vec<&'a Die>> = vec![Vec::new(); dies.len()];
        let mut open: Vec<usize> = Vec::new();
        for (index, die) in dies.iter().enumerate() {
            if let Some(level) = die.depth.checked_sub(1) {
                if let Some(&parent) = open.get(level) {
                    lists[parent].push(die);
                }
            }
            open.truncate(die.depth);
            open.push(index);
        }
        let children = dies.iter().map(|die| die.offset).zip(lists).collect();
        Ok(Self {
            by_offset,
            children,
            complete,
            pointer_bytes,
            unresolved: BTreeSet::new(),
        })
    }

    pub fn children(&self, die: &Die) -> Vec<&'a Die> {
        self.children.get(&die.offset).cloned().unwrap_or_default()
    }

    /// The entry at a referenced offset.
    pub fn entry(&mut self, reference: Option<u64>) -> Option<&'a Die> {
        let offset = reference?;
        let found = self.by_offset.get(&offset).copied();
        if found.is_none() {
            self.unresolved.insert(offset);
        }
        found
    }

    fn definition(&self, die: &'a Die) -> Result<&'a Die> {
        if AGGREGATES.contains(&die.tag.as_str()) && die.integer("DW_AT_byte_size")?.is_none() {
            let key = (die.tag.as_str(), die.string("DW_AT_name"));
            return Ok(self.complete.get(&key).copied().unwrap_or(die));
        }
        Ok(die)
    }

    /// The C spelling of a type.
    pub fn spelling(&mut self, reference: Option<u64>) -> Result<String> {
        self.spell(reference, &mut Path::new())
    }

    fn spell(&mut self, reference: Option<u64>, path: &mut Path) -> Result<String> {
        let Some(die) = self.entry(reference) else {
            return Ok("void".to_owned());
        };
        let name = die.string("DW_AT_name");
        if path.contains(&die.offset) {
            return Ok(name_or(name, "void").to_owned());
        }
        path.push(die.offset);
        let spelled = self.spell_entry(die, name, path);
        path.pop();
        spelled
    }

    fn spell_entry(&mut self, die: &'a Die, name: &str, path: &mut Path) -> Result<String> {
        let tag = die.tag.as_str();
        let target = die.reference("DW_AT_type");
        if let Some(keyword) = aggregate_kind(tag) {
            return Ok(format!("{keyword} {}", name_or(name, "<anonymous>")));
        }
        if let Some((keyword, _)) = qualifier(tag) {
            return Ok(format!("{keyword} {}", self.spell(target, path)?));
        }
        Ok(match tag {
            "DW_TAG_base_type" => name_or(name, "int").to_owned(),
            "DW_TAG_typedef" if name.is_empty() => self.spell(target, path)?,
            "DW_TAG_typedef" => name.to_owned(),
            "DW_TAG_pointer_type" => match self.entry(target) {
                Some(function) if function.tag == "DW_TAG_subroutine_type" => {
                    self.spell_function(function, path)?
                }
                _ => format!("{}*", self.spell(target, path)?),
            },
            "DW_TAG_array_type" => {
                let mut spelled = self.spell(target, path)?;
                for length in self.lengths(die)? {
                    let length = length.map_or_else(String::new, |length| length.to_string());
                    spelled.push_str(&format!("[{length}]"));
                }
                spelled
            }
            "DW_TAG_subroutine_type" => self.spell_function(die, path)?,
            "DW_TAG_unspecified_type" => name_or(name, "void").to_owned(),
            "DW_TAG_class_type" => name_or(name, "struct <anonymous>").to_owned(),
            other => name_or(name, other.strip_prefix("DW_TAG_").unwrap_or(other)).to_owned(),
        })
    }

    /// The elements of each dimension of an array, where it is bounded.
    fn lengths(&self, array: &Die) -> Result<Vec<Option<i128>>> {
        let mut lengths = Vec::new();
        for child in self.children(array) {
            if child.tag == "DW_TAG_subrange_type" {
                let upper = child.integer("DW_AT_upper_bound")?;
                lengths.push(upper.map(|upper| upper.saturating_add(1)));
            }
        }
        Ok(lengths)
    }

    fn spell_function(&mut self, die: &Die, path: &mut Path) -> Result<String> {
        let result = self.spell(die.reference("DW_AT_type"), path)?;
        let parameters: Vec<String> = self
            .parameters_in(die, path)?
            .into_iter()
            .map(|parameter| parameter.spelling)
            .collect();
        let parameters = parameters.join(", ");
        let parameters = name_or(&parameters, "void");
        Ok(format!("{result} (*)({parameters})"))
    }

    /// The canonical form of a type: typedefs expanded, base types by width.
    pub fn canonical(&mut self, reference: Option<u64>) -> Result<String> {
        self.canonical_in(reference, &mut Path::new())
    }

    fn canonical_in(&mut self, reference: Option<u64>, path: &mut Path) -> Result<String> {
        let Some(die) = self.entry(reference) else {
            return Ok("void".to_owned());
        };
        if path.contains(&die.offset) {
            return Ok("recursive".to_owned());
        }
        let tag = die.tag.as_str();
        if let Some(keyword) = aggregate_kind(tag) {
            let name = name_or(die.string("DW_AT_name"), "<anonymous>");
            return Ok(format!("{keyword}:{name}"));
        }
        if tag == "DW_TAG_base_type" {
            return base_type(die);
        }
        if tag == "DW_TAG_unspecified_type" {
            return Ok("void".to_owned());
        }
        let target = die.reference("DW_AT_type");
        let known = qualifier(tag).is_some()
            || matches!(
                tag,
                "DW_TAG_typedef"
                    | "DW_TAG_pointer_type"
                    | "DW_TAG_array_type"
                    | "DW_TAG_subroutine_type"
            );
        if !known {
            return Ok(format!("raw:{}", self.spell(reference, path)?));
        }
        path.push(die.offset);
        let canonical = self.canonical_entry(die, target, path);
        path.pop();
        canonical
    }

    fn canonical_entry(
        &mut self,
        die: &'a Die,
        target: Option<u64>,
        path: &mut Path,
    ) -> Result<String> {
        if let Some((_, keyword)) = qualifier(&die.tag) {
            return Ok(format!("{keyword}({})", self.canonical_in(target, path)?));
        }
        Ok(match die.tag.as_str() {
            "DW_TAG_typedef" => self.canonical_in(target, path)?,
            "DW_TAG_pointer_type" => match self.entry(target) {
                Some(function) if function.tag == "DW_TAG_subroutine_type" => {
                    self.canonical_function(function, path)?
                }
                _ => format!("ptr({})", self.canonical_in(target, path)?),
            },
            "DW_TAG_array_type" => {
                let element = self.canonical_in(target, path)?;
                let lengths: Vec<String> = self
                    .lengths(die)?
                    .into_iter()
                    .map(|length| length.map_or_else(|| "?".to_owned(), |n| n.to_string()))
                    .collect();
                format!("array({};{element})", lengths.join(","))
            }
            _ => self.canonical_function(die, path)?,
        })
    }

    /// Whether the function or function type takes further arguments.
    pub fn variadic(&self, die: &Die) -> bool {
        self.children(die)
            .iter()
            .any(|child| child.tag == "DW_TAG_unspecified_parameters")
    }

    fn canonical_function(&mut self, die: &Die, path: &mut Path) -> Result<String> {
        let result = self.canonical_in(die.reference("DW_AT_type"), path)?;
        let parameters: Vec<String> = self
            .parameters_in(die, path)?
            .into_iter()
            .map(|parameter| parameter.canonical)
            .collect();
        let rest = if self.variadic(die) { ";..." } else { "" };
        Ok(format!("fn({result};{}{rest})", parameters.join(",")))
    }

    /// The parameters of a function or function type, in order.
    pub fn parameters(&mut self, die: &Die) -> Result<Vec<Parameter>> {
        self.parameters_in(die, &mut Path::new())
    }

    fn parameters_in(&mut self, die: &Die, path: &mut Path) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        for child in self.children(die) {
            if child.tag != "DW_TAG_formal_parameter" {
                continue;
            }
            let reference = child.reference("DW_AT_type");
            parameters.push(Parameter {
                name: child.string("DW_AT_name").to_owned(),
                spelling: self.spell(reference, path)?,
                canonical: self.canonical_in(reference, path)?,
            });
        }
        Ok(parameters)
    }

    /// `dwarf` when an attribute states the alignment of the type, `inferred`
    /// when it follows from its size and members.
    pub fn alignment_source(&mut self, reference: Option<u64>) -> &'static str {
        let mut path = Path::new();
        let mut reference = reference;
        while let Some(die) = self.entry(reference) {
            if die.has("DW_AT_alignment") {
                return "dwarf";
            }
            if path.contains(&die.offset) || !passes_through(&die.tag) {
                break;
            }
            path.push(die.offset);
            reference = die.reference("DW_AT_type");
        }
        "inferred"
    }

    /// The size in bytes; `None` for a type without one.
    pub fn size(&mut self, reference: Option<u64>) -> Result<Option<i128>> {
        self.size_in(reference, &mut Path::new())
    }

    fn size_in(&mut self, reference: Option<u64>, path: &mut Path) -> Result<Option<i128>> {
        let Some(die) = self.entry(reference) else {
            return Ok(None);
        };
        if path.contains(&die.offset) {
            return Ok(None);
        }
        path.push(die.offset);
        let size = self.size_entry(die, path);
        path.pop();
        size
    }

    fn size_entry(&mut self, die: &'a Die, path: &mut Path) -> Result<Option<i128>> {
        let stated = die.integer("DW_AT_byte_size")?;
        let target = die.reference("DW_AT_type");
        let tag = die.tag.as_str();
        if AGGREGATES.contains(&tag) {
            let definition = self.definition(die)?;
            if definition.offset != die.offset {
                return self.size_in(Some(definition.offset), path);
            }
            return Ok(stated);
        }
        if qualifier(tag).is_some() {
            return self.size_in(target, path);
        }
        Ok(match tag {
            "DW_TAG_base_type" => stated,
            "DW_TAG_typedef" if stated.is_some() => stated,
            "DW_TAG_typedef" => self.size_in(target, path)?,
            "DW_TAG_pointer_type" => Some(self.pointer_bytes),
            "DW_TAG_array_type" => {
                let Some(mut total) = self.size_in(target, path)? else {
                    return Ok(None);
                };
                for length in self.lengths(die)? {
                    let Some(length) = length else {
                        return Ok(Some(0));
                    };
                    total = total.saturating_mul(length);
                }
                Some(total)
            }
            _ => None,
        })
    }

    /// The alignment in bytes; `None` for a type without one.
    pub fn alignment(&mut self, reference: Option<u64>) -> Result<Option<i128>> {
        self.alignment_in(reference, &mut Path::new())
    }

    fn alignment_in(&mut self, reference: Option<u64>, path: &mut Path) -> Result<Option<i128>> {
        let Some(die) = self.entry(reference) else {
            return Ok(None);
        };
        if path.contains(&die.offset) {
            return Ok(None);
        }
        path.push(die.offset);
        let alignment = self.alignment_entry(die, path);
        path.pop();
        alignment
    }

    fn alignment_entry(&mut self, die: &'a Die, path: &mut Path) -> Result<Option<i128>> {
        if let Some(stated) = die.integer("DW_AT_alignment")? {
            return Ok(Some(stated));
        }
        let tag = die.tag.as_str();
        let record = matches!(tag, "DW_TAG_structure_type" | "DW_TAG_union_type");
        if record {
            let definition = self.definition(die)?;
            if definition.offset != die.offset {
                return self.alignment_in(Some(definition.offset), path);
            }
        }
        let target = die.reference("DW_AT_type");
        if passes_through(tag) || tag == "DW_TAG_array_type" {
            return self.alignment_in(target, path);
        }
        Ok(match tag {
            "DW_TAG_base_type" | "DW_TAG_enumeration_type" => die.integer("DW_AT_byte_size")?,
            "DW_TAG_pointer_type" => Some(self.pointer_bytes),
            _ if record => {
                let mut largest = None;
                for child in self.children(die) {
                    if child.tag != "DW_TAG_member" {
                        continue;
                    }
                    let member = self.alignment_in(child.reference("DW_AT_type"), path)?;
                    if let Some(member) = member.filter(|&bytes| bytes != 0) {
                        largest = largest.max(Some(member));
                    }
                }
                Some(largest.unwrap_or(1))
            }
            _ => None,
        })
    }
}

/// `bool`, `f`, `i` or `u` with the width in bits, by the encoding.
fn base_type(die: &Die) -> Result<String> {
    let encoding = die.integer("DW_AT_encoding")?;
    let bits = die
        .integer("DW_AT_byte_size")?
        .unwrap_or(0)
        .saturating_mul(8);
    Ok(match encoding {
        Some(2) => "bool".to_owned(),
        Some(3 | 4 | 9 | 15) => format!("f{bits}"),
        Some(5 | 6) => format!("i{bits}"),
        Some(7 | 8) => format!("u{bits}"),
        _ => format!("base:{}:{bits}", die.string("DW_AT_name")),
    })
}
