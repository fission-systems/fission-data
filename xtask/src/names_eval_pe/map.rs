//! The linker map that MSVC's `link /MAP` writes, as far as the measurement
//! needs it: the code contributions and the symbols in them.

use std::collections::BTreeMap;
use std::ops::Range;

use fission_data::error::{Error, Result};

/// A symbol in a code contribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub rva: u32,
    pub name: String,
    /// The map marks it `f`. Labels and section starts are not marked.
    pub function: bool,
    /// The `Lib` of `Lib:Object`, in lower case. None for an object that was
    /// given to the linker by itself.
    pub library: Option<String>,
    /// The `Object`, in lower case.
    pub object: String,
}

#[derive(Debug, Default)]
pub struct Map {
    /// The time stamp of the image that was linked.
    pub timestamp: u32,
    /// The preferred load address.
    pub base: u64,
    /// The RVAs of the contributions of class `CODE`, ascending.
    pub code: Vec<Range<u32>>,
    /// Ascending by RVA; symbols at one address keep the order of the map.
    pub symbols: Vec<Symbol>,
}

fn hexadecimal(word: &str, digits: usize) -> Option<u32> {
    (word.len() == digits)
        .then(|| u32::from_str_radix(word, 16).ok())
        .flatten()
}

/// `ssss:oooooooo`, a segment and an offset in it.
fn segment_offset(word: &str) -> Option<(u32, u32)> {
    let (segment, offset) = word.split_once(':')?;
    Some((hexadecimal(segment, 4)?, hexadecimal(offset, 8)?))
}

pub fn parse(text: &str) -> Result<Map> {
    let (mut timestamp, mut base) = (None, None);
    // The contributions of class `CODE`: segment, offset and length.
    let mut contributions = Vec::new();
    // The RVA of each segment, which the symbols in it tell.
    let mut segments = BTreeMap::new();
    let mut symbols = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["Timestamp", "is", value, ..] => timestamp = u32::from_str_radix(value, 16).ok(),
            ["Preferred", "load", "address", "is", value] => {
                base = u64::from_str_radix(value, 16).ok();
            }
            [at, length, _, "CODE"] => {
                let length = length
                    .strip_suffix('H')
                    .and_then(|length| hexadecimal(length, 8));
                if let (Some((segment, offset)), Some(length)) = (segment_offset(at), length) {
                    contributions.push((segment, offset, length));
                }
            }
            // `ssss:oooooooo name rva+base [f] [i] origin`
            [at, name, address, ref rest @ ..] => {
                let Some((segment, offset)) = segment_offset(at) else {
                    continue;
                };
                if address.len() != 16 {
                    continue;
                }
                let (Ok(address), Some(base)) = (u64::from_str_radix(address, 16), base) else {
                    continue;
                };
                let flags = rest
                    .iter()
                    .take_while(|word| matches!(**word, "f" | "i"))
                    .count();
                let origin = rest[flags..].join(" ").to_ascii_lowercase();
                // An absolute symbol is below the image.
                let rva = address
                    .checked_sub(base)
                    .and_then(|rva| u32::try_from(rva).ok());
                let (Some(rva), false) = (rva, origin.is_empty()) else {
                    continue;
                };
                if let Some(start) = rva.checked_sub(offset) {
                    segments.entry(segment).or_insert(start);
                }
                let (library, object) = match origin.split_once(':') {
                    Some((library, object)) => (Some(library.to_owned()), object),
                    None => (None, origin.as_str()),
                };
                symbols.push(Symbol {
                    rva,
                    name: name.to_owned(),
                    function: rest[..flags].contains(&"f"),
                    library,
                    object: object.to_owned(),
                });
            }
            _ => {}
        }
    }
    let missing = |what: &str| Error::value(format!("the linker map has no {what}"));
    let mut code: Vec<Range<u32>> = contributions
        .into_iter()
        .filter_map(|(segment, offset, length)| {
            let start = segments.get(&segment)?.checked_add(offset)?;
            Some(start..start.checked_add(length)?)
        })
        .collect();
    code.sort_by_key(|range| range.start);
    if code.is_empty() {
        return Err(missing("code"));
    }
    symbols.retain(|symbol| code.iter().any(|range| range.contains(&symbol.rva)));
    // Stable, so symbols at one address keep the order of the map.
    symbols.sort_by_key(|symbol| symbol.rva);
    Ok(Map {
        timestamp: timestamp.ok_or_else(|| missing("time stamp"))?,
        base: base.ok_or_else(|| missing("load address"))?,
        code,
        symbols,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(rva: u32, name: &str, function: bool, origin: (Option<&str>, &str)) -> Symbol {
        Symbol {
            rva,
            name: name.into(),
            function,
            library: origin.0.map(str::to_owned),
            object: origin.1.into(),
        }
    }

    /// The layout of a map of `link /MAP`, with its CRLF line ends.
    const MAP: &str = " app\r
\r
 Timestamp is 6b2ea2e7 (Fri Dec 25 17:07:51 2026)\r
\r
 Preferred load address is 0000000140000000\r
\r
 Start         Length     Name                   Class\r
 0001:00000000 00000100H .text$mn                CODE\r
 0001:00000100 00000040H .text$x                 CODE\r
 0002:00000000 00000100H .rdata                  DATA\r
\r
  Address         Publics by Value              Rva+Base               Lib:Object\r
\r
 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>\r
 0000:00000100       __guard_flags              0000000000000100     <absolute>\r
 0001:00000010       main                       0000000140001010 f   App.obj\r
 0001:00000040       ?get@@YAHXZ                0000000140001040 f i LIBCMT:Exe_Main.obj\r
 0001:00000100       ?dtor$0@?0??main@@4HA      0000000140001100 f   App.obj\r
 0001:00000140       past_the_code              0000000140001140 f   App.obj\r
 0002:00000000       __imp_ExitProcess         0000000140002000     kernel32:KERNEL32.dll\r
 0002:00000010       ??_7exception@std@@6B@     0000000140002010     LIBCMT:throw.obj\r
\r
 entry point at        0001:00000010\r
\r
 Static symbols\r
\r
 0001:00000040       other_name                 0000000140001040 f   libucrt:init.obj\r
 0001:00000020       $$000000                   0000000140001020     libvcruntime:memcpy.obj\r
";

    #[test]
    fn reads_the_code_symbols_of_a_map() {
        let map = parse(MAP).unwrap();
        assert_eq!(map.timestamp, 0x6b2e_a2e7);
        assert_eq!(map.base, 0x1_4000_0000);
        assert_eq!(map.code, [0x1000..0x1100, 0x1100..0x1140]);
        assert_eq!(
            map.symbols,
            [
                symbol(0x1010, "main", true, (None, "app.obj")),
                symbol(
                    0x1020,
                    "$$000000",
                    false,
                    (Some("libvcruntime"), "memcpy.obj")
                ),
                symbol(
                    0x1040,
                    "?get@@YAHXZ",
                    true,
                    (Some("libcmt"), "exe_main.obj")
                ),
                symbol(0x1040, "other_name", true, (Some("libucrt"), "init.obj")),
                symbol(0x1100, "?dtor$0@?0??main@@4HA", true, (None, "app.obj")),
            ]
        );
    }

    #[test]
    fn refuses_a_file_that_is_not_a_map() {
        assert!(parse("").is_err());
        assert!(parse(&MAP.replace("Timestamp is", "Built")).is_err());
        assert!(parse(&MAP.replace("Preferred load address", "Loaded")).is_err());
        assert!(parse(&MAP.replace("CODE", "DATA")).is_err());
    }
}
