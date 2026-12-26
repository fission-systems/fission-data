//! Reading what the probe programs and the binary tools print.
//!
//! Everything here is pure: text in, facts out, and an error for anything
//! that was not expected, so that a probe never records a guess.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::kb::common::{sha256_hex, strings};
use crate::value::{Map, Value};

/// The predefined macros that are recorded by name. All of them are covered
/// by the digest of the whole list.
const SELECTED_MACROS: [&str; 35] = [
    "_FORTIFY_SOURCE",
    "__ARM_ARCH",
    "__ARM_FEATURE_ATOMICS",
    "__ARM_FEATURE_BTI_DEFAULT",
    "__ARM_FEATURE_PAC_DEFAULT",
    "__AVX2__",
    "__AVX__",
    "__BYTE_ORDER__",
    "__CET__",
    "__CHAR_UNSIGNED__",
    "__ELF__",
    "__GNUC_MINOR__",
    "__GNUC_PATCHLEVEL__",
    "__GNUC__",
    "__LP64__",
    "__OPTIMIZE__",
    "__PIC__",
    "__PIE__",
    "__SIZEOF_LONG_DOUBLE__",
    "__SIZEOF_LONG__",
    "__SIZEOF_POINTER__",
    "__SIZEOF_WCHAR_T__",
    "__SSE2__",
    "__SSE4_2__",
    "__SSP_ALL__",
    "__SSP_EXPLICIT__",
    "__SSP_STRONG__",
    "__SSP__",
    "__STDC_VERSION__",
    "__VERSION__",
    "__clang_major__",
    "__clang_minor__",
    "__clang_patchlevel__",
    "__pic__",
    "__pie__",
];

fn unexpected<T>(what: &str, line: &str) -> Result<T> {
    Err(Error::value(format!("unexpected {what} line: {line}")))
}

fn number(text: &str, line: &str) -> Result<Value> {
    match text.parse::<i64>() {
        Ok(number) => Ok(Value::Int(i128::from(number))),
        Err(_) => unexpected("probe", line),
    }
}

fn dict(entries: BTreeMap<String, Value>) -> Value {
    Value::Dict(entries.into_iter().collect::<Map>())
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| !line.trim().is_empty())
}

/// The report of `layout.c`: the size and alignment of types and records, the
/// offsets of members and properties of the implementation.
pub fn layout(text: &str) -> Result<Value> {
    let mut types = BTreeMap::new();
    let mut records: BTreeMap<String, (Value, Value)> = BTreeMap::new();
    let mut members: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut properties = BTreeMap::new();
    for line in lines(text) {
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["type", name, size, alignment] => {
                types.insert(
                    (*name).to_owned(),
                    Value::table([
                        ("size", number(size, line)?),
                        ("alignment", number(alignment, line)?),
                    ]),
                );
            }
            ["record", name, size, alignment] => {
                records.insert(
                    (*name).to_owned(),
                    (number(size, line)?, number(alignment, line)?),
                );
            }
            ["member", record, name, offset] if records.contains_key(*record) => {
                members
                    .entry((*record).to_owned())
                    .or_default()
                    .insert((*name).to_owned(), number(offset, line)?);
            }
            ["property", name, value] => {
                properties.insert((*name).to_owned(), number(value, line)?);
            }
            _ => return unexpected("layout", line),
        }
    }
    if types.is_empty() {
        return Err(Error::value("the layout report is empty"));
    }
    let records = records
        .into_iter()
        .map(|(name, (size, alignment))| {
            let mut entry = Map::new();
            entry.insert("size".to_owned(), size);
            entry.insert("alignment".to_owned(), alignment);
            if let Some(offsets) = members.remove(&name) {
                entry.insert("members".to_owned(), dict(offsets));
            }
            (name, Value::Dict(entry))
        })
        .collect();
    Ok(Value::table([
        ("types", dict(types)),
        ("records", dict(records)),
        ("properties", dict(properties)),
    ]))
}

/// The report of `callconv.c`.
pub fn calling_convention(text: &str) -> Result<Value> {
    let mut arguments: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut returns = BTreeMap::new();
    let mut facts = BTreeMap::new();
    for line in lines(text) {
        if line.contains("not_found") {
            return Err(Error::value(format!(
                "the probe did not find a value: {line}"
            )));
        }
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["argument", case, index, location] => {
                let locations = arguments.entry((*case).to_owned()).or_default();
                if index.parse::<usize>().ok() != Some(locations.len()) {
                    return unexpected("argument", line);
                }
                locations.push((*location).to_owned());
            }
            ["return", case, location] => {
                returns.insert((*case).to_owned(), strings(location.split(',')));
            }
            ["fact", name, value] => {
                facts.insert((*name).to_owned(), number(value, line)?);
            }
            _ => return unexpected("calling convention", line),
        }
    }
    if arguments.is_empty() && returns.is_empty() {
        return Err(Error::value("the calling convention report is empty"));
    }
    let arguments = arguments
        .into_iter()
        .map(|(case, locations)| (case, strings(&locations)))
        .collect();
    Ok(Value::table([
        ("arguments", dict(arguments)),
        ("returns", dict(returns)),
        ("facts", dict(facts)),
    ]))
}

/// The report of `preserved.c`: which registers kept their value across a
/// call of a function that needs more of them than there are.
pub fn registers(text: &str) -> Result<Value> {
    let mut preserved = Vec::new();
    let mut clobbered = Vec::new();
    for line in lines(text) {
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["register", name, "preserved"] => preserved.push((*name).to_owned()),
            ["register", name, "clobbered"] => clobbered.push((*name).to_owned()),
            _ => return unexpected("register", line),
        }
    }
    if preserved.is_empty() || clobbered.is_empty() {
        return Err(Error::value("the register report is incomplete"));
    }
    Ok(Value::table([
        ("preserved", strings(&preserved)),
        ("clobbered", strings(&clobbered)),
    ]))
}

/// The output of `-dM -E`: the selected macros and a digest of all of them.
pub fn macros(dump: &str) -> Result<Value> {
    let mut defines: Vec<&str> = lines(dump).collect();
    defines.sort_unstable();
    let mut selected = BTreeMap::new();
    for line in &defines {
        let Some(rest) = line.strip_prefix("#define ") else {
            return unexpected("macro", line);
        };
        let (name, value) = rest.split_once(' ').unwrap_or((rest, ""));
        if SELECTED_MACROS.contains(&name) {
            selected.insert(name.to_owned(), Value::str(value));
        }
    }
    if defines.is_empty() {
        return Err(Error::value("the macro list is empty"));
    }
    Ok(Value::table([
        ("count", Value::Int(defines.len() as i128)),
        (
            "sha256",
            Value::str(sha256_hex(defines.join("\n").as_bytes())),
        ),
        ("selected", dict(selected)),
    ]))
}

#[derive(Debug, Default)]
struct Function {
    instructions: Vec<String>,
    /// The symbols that relocations in the function refer to.
    symbols: BTreeSet<String>,
}

impl Function {
    fn has(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.instructions.iter().any(|text| matches(text))
    }
}

/// The functions of `objdump -dr --no-show-raw-insn`, with instructions
/// reduced to single spaces.
fn functions(disassembly: &str) -> BTreeMap<String, Function> {
    let mut functions: BTreeMap<String, Function> = BTreeMap::new();
    let mut current = None;
    for line in disassembly.lines() {
        if let Some(name) = line
            .strip_suffix(">:")
            .and_then(|head| head.split_once(" <"))
            .map(|(_, name)| name)
        {
            current = Some(name.to_owned());
            functions.entry(name.to_owned()).or_default();
            continue;
        }
        let Some(function) = current.as_ref().and_then(|name| functions.get_mut(name)) else {
            continue;
        };
        let Some((address, text)) = line.split_once(':') else {
            continue;
        };
        if address.trim().is_empty() || u64::from_str_radix(address.trim(), 16).is_err() {
            continue;
        }
        let words: Vec<&str> = text.split_whitespace().collect();
        match words.as_slice() {
            [relocation, symbol, ..] if relocation.starts_with("R_") => {
                let end = symbol.find(['-', '+']).unwrap_or(symbol.len());
                function.symbols.insert(symbol[..end].to_owned());
            }
            [] => {}
            words => function.instructions.push(words.join(" ")),
        }
    }
    functions
}

#[derive(Debug, Clone, Copy)]
enum Architecture {
    X86_64,
    Aarch64,
}

fn architecture(name: &str) -> Result<Architecture> {
    match name {
        "x86_64" => Ok(Architecture::X86_64),
        "aarch64" => Ok(Architecture::Aarch64),
        _ => Err(Error::value(format!(
            "no probe reads the code of architecture {name}"
        ))),
    }
}

fn required<'a>(functions: &'a BTreeMap<String, Function>, name: &str) -> Result<&'a Function> {
    functions
        .get(name)
        .filter(|function| !function.instructions.is_empty())
        .ok_or_else(|| Error::value(format!("the disassembly has no function {name}")))
}

/// What the code compiled from `defaults.c` does to protect itself.
pub fn codegen(name: &str, disassembly: &str) -> Result<Value> {
    let target = architecture(name)?;
    let functions = functions(disassembly);
    let large = required(&functions, "fkb_large_frame")?;
    let frame = required(&functions, "fkb_frame")?;

    let protected: Vec<&String> = functions
        .iter()
        .filter(|(_, function)| function.symbols.contains("__stack_chk_fail"))
        .map(|(name, _)| name)
        .collect();
    let fortified: BTreeSet<&String> = functions
        .values()
        .flat_map(|function| &function.symbols)
        .filter(|symbol| symbol.starts_with("__") && symbol.ends_with("_chk"))
        .collect();
    // A probe touches each new page of the frame before anything is called.
    let call = |text: &str| text.starts_with("call") || text.starts_with("bl ");
    let probing = large
        .instructions
        .iter()
        .take_while(|text| !call(text))
        .any(|text| match target {
            Architecture::X86_64 => {
                (text.starts_with("or") || text.starts_with("mov"))
                    && text.ends_with(" $0x0,(%rsp)")
            }
            Architecture::Aarch64 => text.starts_with("str xzr, [sp"),
        });
    let entry = match frame.instructions.first().map(String::as_str) {
        Some("endbr64") => "endbr64",
        Some("paciasp" | "hint #25") => "paciasp",
        Some("bti c" | "hint #34") => "bti c",
        _ => "none",
    };
    let frame_pointer = frame.has(|text| match target {
        Architecture::X86_64 => text == "mov %rsp,%rbp",
        Architecture::Aarch64 => text == "mov x29, sp",
    });
    Ok(Value::table([
        ("stack_protected_functions", strings(&protected)),
        ("fortified_calls", strings(&fortified)),
        ("stack_probing", Value::Bool(probing)),
        ("entry_instruction", Value::str(entry)),
        ("frame_pointer", Value::Bool(frame_pointer)),
    ]))
}

/// Whether the leaf function `fkb_leaf` of `pressure.c` stores below a stack
/// pointer that it does not move.
pub fn red_zone(name: &str, disassembly: &str) -> Result<bool> {
    let target = architecture(name)?;
    let functions = functions(disassembly);
    let leaf = required(&functions, "fkb_leaf")?;
    let moves = leaf.has(|text| match target {
        Architecture::X86_64 => {
            text.starts_with("push") || (text.starts_with("sub") && text.ends_with(",%rsp"))
        }
        Architecture::Aarch64 => {
            text.starts_with("sub sp,") || (text.contains("[sp, #-") && text.ends_with('!'))
        }
    });
    let below = leaf.has(|text| match target {
        Architecture::X86_64 => text.find("(%rsp").is_some_and(|end| {
            text[..end]
                .rsplit([' ', ','])
                .next()
                .unwrap_or("")
                .starts_with('-')
        }),
        Architecture::Aarch64 => text.contains("[sp, #-"),
    });
    Ok(!moves && below)
}

/// What `readelf` shows of a linked executable: the outputs of `-hW`, `-lW`,
/// `-dW` and `-SW`.
pub fn link_facts(header: &str, segments: &str, dynamic: &str, sections: &str) -> Result<Value> {
    let kind = lines(header)
        .find_map(|line| line.trim().strip_prefix("Type:"))
        .and_then(|rest| rest.split_whitespace().next());
    let pie = match kind {
        Some("DYN") => true,
        Some("EXEC") => false,
        _ => return Err(Error::value("the ELF header names no executable type")),
    };
    let stack: Vec<&str> = lines(segments)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|words| words.first() == Some(&"GNU_STACK"))
        .ok_or_else(|| Error::value("there is no GNU_STACK segment"))?;
    // Type, offset, two addresses and two sizes come before the flags, and
    // the alignment after them.
    let flags = stack
        .get(6..stack.len().saturating_sub(1))
        .ok_or_else(|| Error::value("the GNU_STACK segment has no flags"))?
        .concat();
    let relro = lines(segments).any(|line| line.split_whitespace().next() == Some("GNU_RELRO"));
    let bind_now = lines(dynamic).any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words.contains(&"(BIND_NOW)")
            || (words.contains(&"(FLAGS)") && words.contains(&"BIND_NOW"))
            || (words.contains(&"(FLAGS_1)") && words.contains(&"NOW"))
    });
    let names: BTreeSet<&str> = lines(sections)
        .filter_map(|line| line.split_once(']'))
        .filter_map(|(_, rest)| rest.split_whitespace().next())
        .collect();
    let hashes: Vec<&str> = [".gnu.hash", ".hash"]
        .into_iter()
        .filter(|name| names.contains(name))
        .collect();
    Ok(Value::table([
        ("pie", Value::Bool(pie)),
        ("gnu_stack", Value::str(&flags)),
        ("relro", Value::Bool(relro)),
        ("bind_now", Value::Bool(bind_now)),
        (
            "build_id",
            Value::Bool(names.contains(".note.gnu.build-id")),
        ),
        ("hash_sections", strings(&hashes)),
    ]))
}

/// Whether `readelf -sW` of an object file shows `name` as a common symbol.
pub fn common_symbol(symbols: &str, name: &str) -> Result<bool> {
    lines(symbols)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find_map(|words| match words.as_slice() {
            [.., section, symbol] if *symbol == name => Some(*section == "COM"),
            _ => None,
        })
        .ok_or_else(|| Error::value(format!("there is no symbol {name}")))
}

/// The CPU and ABI options that a compiler driver passes to its front end,
/// from the commands that `-###` prints. They are its configured defaults
/// when it was asked for nothing; an option it does not pass is left out, and
/// the predefined macros show what it compiles for.
pub fn target_options(trace: &str) -> Result<Value> {
    let words: Vec<&str> = trace
        .split_whitespace()
        .map(|word| word.trim_matches('"'))
        .collect();
    if !words.iter().any(|word| word.ends_with("cc1")) {
        return Err(Error::value("the trace has no front end command"));
    }
    let mut found = BTreeMap::new();
    for (index, word) in words.iter().enumerate() {
        // GCC joins the value to the option; Clang passes it after.
        let joined = ["march", "mcpu", "mtune", "mabi"]
            .into_iter()
            .find_map(|name| {
                let value = word.strip_prefix('-')?.strip_prefix(name)?;
                Some((name, value.strip_prefix('=')?))
            });
        let after = match *word {
            "-target-cpu" => Some("march"),
            "-tune-cpu" => Some("mtune"),
            "-target-abi" => Some("mabi"),
            _ => None,
        }
        .zip(words.get(index + 1).copied());
        if let Some((name, value)) = joined.or(after) {
            found.insert(name.to_owned(), Value::str(value));
        }
    }
    Ok(dict(found))
}

/// The strings of `readelf -p .comment`, each once, in the order they appear.
pub fn comments(dump: &str) -> Result<Value> {
    let mut found: Vec<&str> = Vec::new();
    for line in lines(dump) {
        let line = line.trim_start();
        if let Some((_, text)) = line.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
            let text = text.trim();
            if !found.contains(&text) {
                found.push(text);
            }
        }
    }
    if found.is_empty() {
        return Err(Error::value("the executable has no .comment strings"));
    }
    Ok(strings(&found))
}
