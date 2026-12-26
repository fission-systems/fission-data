//! The layout probe check: compiler probes of the TypeDB layouts and
//! prototypes of the slice. A probe is a C translation unit with
//! `_Static_assert` checks of `sizeof`, `_Alignof`, field offsets, enumerator
//! values or a function prototype's type, compiled against the pinned source
//! tree in the pinned toolchain. The result of compiling every probe is
//! committed with the captures and the builder cites it as the result of the
//! `type-layout-probe` check.

use std::collections::BTreeMap;
use std::path::Path;

use crate::container::{Invocation, Mount, Toolchain};
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::kb::checks::{Check, Executed};
use crate::kb::common::{invalid, subscript, text_at};
use crate::kb::zlib::{self, VARIANTS};
use crate::text::{decode, read_bytes, split_lines};
use crate::value::{Map, Value};

/// Where the probe results are committed.
pub const PATH: &str = "fixtures/phase1/checks/type_layout_probes.json";

/// The shell loop that compiles each probe in the pinned source tree and
/// prints one PASS or FAIL line for it. Compiler diagnostics stay out of the
/// result.
const COMPILE_SCRIPT: &str = r#"set -u
for file in layout_probes/*.c; do
  base=${file##*/}
  name=${base%.c}
  if gcc -std=c11 -fsyntax-only -I. "$file" >/dev/null 2>&1; then
    echo "PASS $name"
  else
    echo "FAIL $name"
  fi
done
"#;

/// One generated probe for a v1 type record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The v1 `type_id`, which the v2 layout record cites as its legacy id.
    pub type_id: String,
    pub source: String,
    /// How many assertions the probe makes.
    pub checks: i128,
}

fn identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn int_field(value: &Value, key: &str) -> Result<i128> {
    match value.entry(key)? {
        Some(Value::Int(number)) => Ok(*number),
        Some(other) => Err(invalid(format!("{key} must be an integer, got {}", other.repr()))),
        None => Err(invalid(format!("{key} is missing"))),
    }
}

/// The C spelling of a type whose DWARF name is compiler-internal.
fn c_type(text: &str) -> String {
    match text {
        "struct __va_list_tag*" | "struct __va_list_tag" => "va_list".to_owned(),
        other => other.to_owned(),
    }
}

/// The source or header that declares or defines the row's type.
fn include_unit<'a>(row: &'a Value, by_name: &BTreeMap<&str, &'a Value>) -> Result<&'a str> {
    let source = text_at(subscript(row, "source")?, "file")?;
    let unit = |name: &'a str| -> &'a str {
        match name {
            "zconf.h" | "zlib.h" => "zlib.h",
            "deflate.h" => "deflate.h",
            "gzguts.h" => "gzguts.h",
            "inflate.h" => "inflate.c",
            "inftrees.h" => "inftrees.c",
            "zutil.h" => "zutil.h",
            other => other,
        }
    };
    let mut chosen = unit(source);
    if text_at(row, "kind")? == "typedef" {
        if let Some(Value::Str(underlying)) = row.entry("underlying_type")? {
            let mut parts = underlying.split_whitespace();
            if let (Some(tag), Some(name)) = (parts.next(), parts.next()) {
                if matches!(tag, "struct" | "union" | "enum") {
                    if let Some(definition) = by_name.get(name) {
                        let definition_source =
                            text_at(subscript(definition, "source")?, "file")?;
                        if definition_source.ends_with(".c") {
                            // The struct is only complete in the .c file that
                            // defines it, not in the header that typedefs it.
                            chosen = unit(definition_source);
                        }
                    }
                }
            }
        }
    }
    Ok(chosen)
}

fn probe_source(row: &Value, by_name: &BTreeMap<&str, &Value>) -> Result<Option<Probe>> {
    let type_id = text_at(row, "type_id")?.to_owned();
    let kind = text_at(row, "kind")?;
    let name = text_at(row, "qualified_name")?;
    if !identifier(name) {
        return Ok(None);
    }
    let include = include_unit(row, by_name)?;
    if kind == "prototype" {
        let return_type = text_at(row, "return_type")?;
        let mut parameters = Vec::new();
        for parameter in row.items_of("parameters")? {
            parameters.push(c_type(text_at(&parameter, "type")?));
        }
        let mut joined = parameters.join(", ");
        if row.entry("variadic")?.is_some_and(Value::truthy) {
            if !joined.is_empty() {
                joined.push_str(", ");
            }
            joined.push_str("...");
        }
        let return_type = c_type(return_type);
        let source = format!(
            "#include <stddef.h>\n#include <stdarg.h>\n#include \"{include}\"\n\
             _Static_assert(__builtin_types_compatible_p(__typeof__(&{name}), \
             {return_type} (*)({joined})), \"{name}: prototype\");\n\
             int main(void) {{ return 0; }}\n"
        );
        return Ok(Some(Probe {
            type_id,
            source,
            checks: 1,
        }));
    }
    if !matches!(kind, "struct" | "union" | "enum" | "typedef") {
        return Ok(None);
    }
    let expression = if kind == "typedef" {
        name.to_owned()
    } else {
        format!("{kind} {name}")
    };
    let layout = subscript(row, "layout")?;
    let size = int_field(layout, "size")?;
    let alignment = int_field(layout, "alignment")?;
    let mut lines = vec![
        "#include <stddef.h>".to_owned(),
        format!("#include \"{include}\""),
        String::new(),
    ];
    let mut checks = 0_i128;
    lines.push(format!(
        "_Static_assert(sizeof({expression}) == {size}, \"{name}: size\");"
    ));
    checks += 1;
    lines.push(format!(
        "_Static_assert(_Alignof({expression}) == {alignment}, \"{name}: alignment\");"
    ));
    checks += 1;
    for field in row.items_of("fields")? {
        let field_name = field
            .entry("name")?
            .and_then(|value| value.as_str().ok())
            .unwrap_or("");
        if field_name.is_empty() || !identifier(field_name) {
            continue;
        }
        // offsetof is not defined for bit-fields.
        let bit_field = field.entry("bit_width")?.is_some_and(Value::truthy)
            || field.entry("bit_offset")?.is_some_and(Value::truthy);
        if bit_field {
            continue;
        }
        let offset = int_field(&field, "offset")?;
        lines.push(format!(
            "_Static_assert(offsetof({expression}, {field_name}) == {offset}, \
             \"{name}.{field_name}\");"
        ));
        checks += 1;
    }
    for enumerator in row.items_of("enumerators")? {
        let enumerator_name = text_at(&enumerator, "name")?;
        if !identifier(enumerator_name) {
            continue;
        }
        let value = int_field(&enumerator, "value")?;
        lines.push(format!(
            "_Static_assert({enumerator_name} == {value}, \"{name}.{enumerator_name}\");"
        ));
        checks += 1;
    }
    lines.push("int main(void) { return 0; }".to_owned());
    Ok(Some(Probe {
        type_id,
        source: lines.join("\n") + "\n",
        checks,
    }))
}

/// The probes of the v1 type records, sorted by v1 id.
pub fn probes(rows: &[Value]) -> Result<Vec<Probe>> {
    let mut by_name: BTreeMap<&str, &Value> = BTreeMap::new();
    for row in rows {
        if text_at(row, "kind")? != "prototype" {
            by_name.insert(text_at(row, "qualified_name")?, row);
        }
    }
    let mut probes = Vec::new();
    for row in rows {
        if let Some(probe) = probe_source(row, &by_name)? {
            probes.push(probe);
        }
    }
    probes.sort_by(|left, right| left.type_id.cmp(&right.type_id));
    Ok(probes)
}

/// Compiles every probe in the pinned source tree mounted at
/// `source_directory` and returns which ones passed, by v1 `type_id`.
///
/// The probes are written below `host_directory`, the host side of the same
/// tree, under `layout_probes/`.
pub fn execute(
    tools: &dyn Toolchain,
    mounts: &[Mount<'_>],
    source_directory: &str,
    host_directory: &Path,
    probes: &[Probe],
) -> Result<BTreeMap<String, bool>> {
    if probes.is_empty() {
        return Ok(BTreeMap::new());
    }
    let directory = host_directory.join("layout_probes");
    std::fs::create_dir_all(&directory).map_err(|error| Error::os(&error, &directory))?;
    for (index, probe) in probes.iter().enumerate() {
        let path = directory.join(format!("probe_{index:04}.c"));
        std::fs::write(&path, &probe.source).map_err(|error| Error::os(&error, &path))?;
    }
    let output = tools.run(&Invocation {
        mounts,
        cwd: source_directory,
        env: &[],
        command: &["sh", "-c", COMPILE_SCRIPT],
    })?;
    let mut outcome: BTreeMap<usize, bool> = BTreeMap::new();
    for line in split_lines(&output) {
        let (passed, name) = if let Some(name) = line.strip_prefix("PASS ") {
            (true, name)
        } else if let Some(name) = line.strip_prefix("FAIL ") {
            (false, name)
        } else {
            continue;
        };
        let index = name
            .strip_prefix("probe_")
            .and_then(|digits| digits.parse::<usize>().ok())
            .ok_or_else(|| invalid(format!("unknown layout probe result {name:?}")))?;
        if index >= probes.len() || outcome.insert(index, passed).is_some() {
            return Err(invalid(format!("unexpected layout probe result {name:?}")));
        }
    }
    if outcome.len() != probes.len() {
        return Err(invalid(format!(
            "the layout probes reported {} of {} results",
            outcome.len(),
            probes.len()
        )));
    }
    Ok(outcome
        .into_iter()
        .map(|(index, passed)| (probes[index].type_id.clone(), passed))
        .collect())
}

fn rows(path: &Path) -> Result<Vec<Value>> {
    let data = read_bytes(path)?;
    split_lines(decode(&data)?)
        .into_iter()
        .filter(|line| !line.is_empty())
        .map(crate::json::parse)
        .collect()
}

/// Runs the probes of the rebuilt records and returns the results file.
///
/// The records are rebuilt without any check results, so that the result does
/// not depend on a previously committed one.
pub fn check(
    root: &Path,
    probes: &BTreeMap<&'static str, BTreeMap<String, bool>>,
) -> Result<Value> {
    let out = tempfile::tempdir().map_err(|error| Error::os(&error, Path::new("tempdir")))?;
    let mut inputs = Vec::new();
    let mut layouts = Vec::new();
    for variant in VARIANTS {
        let directory = out.path().join(variant);
        zlib::build_zlib_without_results(root, &directory, variant)?;
        let type_build = zlib::pinned_type_build(root, variant)?;
        let jsonl = text_at(&type_build, "jsonl")?.to_owned();
        let data = read_bytes(&root.join(&jsonl))?;
        let mut kinds = BTreeMap::new();
        for row in rows(&root.join(&jsonl))? {
            kinds.insert(
                text_at(&row, "type_id")?.to_owned(),
                text_at(&row, "kind")?.to_owned(),
            );
        }
        inputs.push(Value::table([
            ("path", Value::str(&jsonl)),
            ("sha256", Value::Str(sha256_hex(&data))),
        ]));
        let outcomes = probes
            .get(variant)
            .ok_or_else(|| invalid(format!("no layout probes of {variant}")))?;
        for record in rows(&directory.join("types.jsonl"))? {
            if text_at(&record, "domain")? != "type"
                || text_at(&record, "record_kind")? != "layout"
            {
                continue;
            }
            let legacy = record
                .items_of("legacy_ids")?
                .first()
                .ok_or_else(|| invalid("layout record without a v1 id"))?
                .as_str()?
                .to_owned();
            let Some(&passed) = outcomes.get(&legacy) else {
                continue;
            };
            let kind = kinds
                .get(&legacy)
                .cloned()
                .unwrap_or_else(|| "unknown".to_owned());
            let entity_id = text_at(&record, "entity_id")?.to_owned();
            let entry = Value::table([
                (
                    "claim_sha256",
                    Value::str(text_at(&record, "claim_sha256")?),
                ),
                ("kind", Value::Str(kind)),
                (
                    "result",
                    Value::str(if passed { "pass" } else { "fail" }),
                ),
            ]);
            layouts.push((entity_id, entry));
        }
    }
    layouts.sort_by(|left, right| left.0.cmp(&right.0));
    let layouts: Map = layouts.into_iter().collect();
    Ok(Value::table([
        ("check", Value::str(Check::TypeLayoutProbe.name())),
        ("layouts", Value::Dict(layouts)),
        ("inputs", Value::List(inputs)),
    ]))
}

/// The executed probe of the layout `id` with the claim `claim_sha256`, if
/// the results hold one of the claim it has now.
pub fn executed(
    results: Option<&(Value, String)>,
    id: &str,
    claim_sha256: &str,
) -> Result<Option<Executed>> {
    let Some((results, sha256)) = results else {
        return Ok(None);
    };
    let Some(entry) = subscript(results, "layouts")?.entry(id)? else {
        return Ok(None);
    };
    if text_at(entry, "claim_sha256")? != claim_sha256 {
        return Ok(None);
    }
    Ok(Some(Executed {
        passed: text_at(entry, "result")? == "pass",
        inputs: vec![(PATH.to_owned(), sha256.clone())],
        detail: Value::table([("kind", subscript(entry, "kind")?.clone())]),
    }))
}
