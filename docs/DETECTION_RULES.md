# Detection rules

How `fission-kb` names the toolchain, and libraries, of a binary from facts a
caller has already parsed. The design and its reasons are in
[`superpowers/specs/2026-12-25-patterndb-detection-design.md`](superpowers/specs/2026-12-25-patterndb-detection-design.md)
([issue #45](https://github.com/fission-systems/fission-data/issues/45)).

This describes the rule file, the API and the matcher. The repository holds no
rules, detection records or embedded image yet, so a query over the committed
data returns nothing.

## Rule file

A rule file is JSON: a `schema` of `fission-kb/detection-rules/1` and a list of
`rules`. It is read by `fission_kb::detection::RuleSet::from_json`. An unknown
or repeated field is an error.

```json
{
  "schema": "fission-kb/detection-rules/1",
  "rules": [
    {
      "id": "gcc-elf",
      "target": { "compiler": "gcc" },
      "binary_format": "elf",
      "requires": [
        { "section_string": { "section": ".comment", "contains": "GCC: (" } }
      ],
      "excludes": [
        { "section_string": { "section": ".comment", "contains": "clang version " } }
      ],
      "version": { "in_string_after": ") " }
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Lowercase identifier (`a-z`, `0-9`, `.`, `_`, `-`), unique in the file. |
| `target` | `{"compiler": "<family>"}` or `{"library": "<name>"}`. |
| `binary_format` | `elf` or `pe`. |
| `requires` | Conditions that must all hold. At least one. |
| `excludes` | Conditions of which none may hold. Optional. |
| `version` | Where to read a version. Optional. |

A file has at most 1 MiB and 128 rules, a rule at most 16 conditions, a text
at most 256 bytes, and an id, target name or section name at most 64 bytes.

A rule reports on its own; the matcher does not rank rules. That one toolchain
is reported per binary comes from each rule excluding the markers of the
toolchains that take precedence over it.

### Conditions

| Condition | Holds when |
|---|---|
| `{"section_string": {"section": S, "contains": T}}` | a printable string of a section named `S` contains `T` |
| `{"section_string": {"section": S, "equals": T}}` | such a string is exactly `T` |
| `{"required_version": {"starts_with": T}}` | a required symbol version starts with `T` (ELF) |
| `"rich_header"` | the file has a Rich header (PE) |

A printable string is a longest run of bytes `0x20` to `0x7E` and tab. Texts
in conditions must be made of those characters.

`contains` may also require a run of hex digits after the text:
`"followed_by": {"hex_digits": 40, "then": "/"}` asks for exactly 40 lowercase
hex digits, then `then`. `then` may be left out.

### Version

| `version` | Value |
|---|---|
| `{"in_string_after": T}` | the dotted number that follows `T` in the strings the required `section_string` conditions matched; none if they state different ones |
| `{"newest_required_after": T}` | the numerically highest dotted number that follows `T` in the required versions the required `required_version` conditions matched |
| `"linker"` | the linker version (PE) |

A dotted number has at least one dot and at most 32 characters. A rule that
holds but finds no version reports the target without one.

## Facts

The caller fills a `BinaryFacts`: the format, the architecture, the sections
with their bytes, the required symbol version names of an ELF file, and for a
PE file whether it has a Rich header and its linker version.

- Pass every section that has bytes, or at least those in
  `RuleSet::section_names`. A section that is left out is taken to be absent
  from the binary, so it cannot exclude a rule.
- A rule that needs a fact the caller did not give does not match. That holds
  for exclusions too: with `rich_header` unset, a rule that excludes a Rich
  header does not match.
- Only x86_64 ELF and PE are supported; for anything else the answer is empty.
  Each pairs with one target: Linux, System V, LP64 for ELF, and Windows,
  LLP64 for PE. Records apply to those targets only.

The facts come from an untrusted file, so their sizes are limited
(`MAX_SECTIONS`, `MAX_SECTION_BYTES`, `MAX_SCANNED_BYTES`,
`MAX_REQUIRED_VERSIONS`, `MAX_VERSION_NAME`). Larger facts are an error rather
than being cut short, because an exclusion past the cut would be missed. Only
sections that a rule looks at count towards the byte limits.

## Records and candidates

In a generation or image a rule is a PatternDB `rule` record with
`pattern_kind` `binary-detection`, whose `targets` name exactly one CompilerDB
`compiler` descriptor or LibraryDB `package`. `Rule::record_payload` writes the
payload. `detect_toolchain` does not read these records.

`KnowledgeResolver::detect_binary` returns a list of candidates: kind
(toolchain or library), name, version if read, rule id, the evidence (which
fact, which string, at most four strings for each condition and 256 bytes of
each), trust and provenance. The list may be empty, and a candidate is never an
identity. Trust is decided for the fixed target and, since the caller does not
know the language of a binary, for each language the record applies to; the
weakest of these decisions is reported. A record of this kind that applies to
the target but does not parse, or does not point at one compiler or library
record, makes the query fail for every binary.
