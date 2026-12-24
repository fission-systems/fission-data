# FKB canonical JSON profile (normative)

Profile id: `fission-fkb-json/1`.

FKB identity keys, claim hashes, attestation hashes and record digests use a
restricted, deterministic subset of RFC 8785 JSON Canonicalization Scheme (JCS).
Every FKB implementation (`rust/fission-data`, which builds the data, and
`rust/fission-kb`, which reads it) must produce the same bytes for the same
logical value. This document states the
exact differences from full RFC 8785 so they cannot be left implicit.

## Rules

1. **Encoding.** Output is UTF-8 without BOM. Strings are Unicode scalar values;
   non-ASCII strings are emitted literally as UTF-8 (not `\u` escapes). Quotes,
   backslashes and control characters are escaped in the standard JSON short
   forms (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`) or `\u00xx` for other C0
   controls. `/` is not escaped.
2. **Whitespace.** No insignificant whitespace: separators are `,` and `:`; no
   trailing newline is part of the canonical bytes.
3. **Object keys.** Keys must be strings. Keys are sorted by their **UTF-16
   code units** in unsigned ascending order, per RFC 8785 (not by Unicode code
   point or locale). No duplicate keys. Nested objects are canonicalized
   recursively. Arrays preserve input order; they are not sorted.
4. **Numbers — restricted.** This profile does **not** implement general
   RFC 8785 number serialization. JSON numbers are accepted only as integers in
   the inclusive range `-(2**53 - 1) .. (2**53 - 1)`
   (`-9007199254740991 .. 9007199254740991`), serialized in base-10 with no
   leading plus, exponent or leading zeros (zero is `0`). All floating point
   values — including integral floats such as `1.0` — are rejected. Integers
   outside the safe range are rejected. Values that logically need
   arbitrary-precision integers (for example C++ non-type template arguments or
   Rust const generics) must use a typed canonical encoding, such as the const
   generic `{"kind":"int","decimal":"<base-10>"}` form, never a JSON number.
5. **Literal values.** `null`, `true`, `false` are emitted exactly.
6. **Hashing.** `sha256(value)` is SHA-256 over the UTF-8 bytes of the canonical
   text. No domain prefix or newline is added. Identity keys add their own
   purpose/grammar object inside the preimage (see `rust/fission-kb/src/identity.rs`).

## Golden vectors

[`tests/golden/fkb_canonical_vectors.json`](../tests/golden/fkb_canonical_vectors.json)
is the normative cross-language fixture. It contains accepted values with their
exact canonical text, UTF-8 hex and SHA-256, plus rejected number examples. A
non-Python implementation is conformant when it reproduces every canonical
string/hash and rejects every listed invalid value for the stated reason.
`rust/fission-kb/tests/golden_vectors.rs` executes these vectors.

## Not covered

- JSON floating point serialization (ECMAScript number formatting) is outside
  this profile; FKB records must not contain JSON floats.
- Unicode normalization: strings are used as given; callers must not rely on
  implicit NFC/NFD conversion. Language packs normalize identifiers explicitly
  in their identity ruleset before hashing.
- Comments, duplicate object keys, non-string keys and non-finite numbers are
  invalid input, not normalization cases. Python's parser accepts `NaN` by
  default, so producers must not emit them and validators must reject them.
