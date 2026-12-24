//! How the synthetic replicas of the read-path measurements are made from real
//! records: which ids and names a copy rewrites, and the code bytes it gives
//! an implementation. `cargo xtask build-scale-generation` and the
//! `scale_image` example share these rules.

use std::collections::{HashMap, HashSet};
use std::fmt::{Display, Write as _};
use std::ops::Range;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::canonical::sha256_hex;
use crate::identity::relocation_mask;
use crate::resolver::{code_sample, identifies_by_bytes};

/// The domains that every replica copies; the others are shared.
pub const REPLICATED_DOMAINS: [&str; 4] = ["function", "type", "symbol", "semantic"];

/// Ids whose digest a replica replaces.
const ENTITY_PREFIXES: [&str; 6] = [
    "fndef:",
    "fnimpl:",
    "fninst:",
    "symbol:",
    "typedef:",
    "typelayout:",
];

/// References to objects that every replica shares keep their text.
const SHARED_PREFIXES: [&str; 9] = [
    "evidence:",
    "attestation:",
    "build:",
    "library:",
    "compiler:",
    "abi:",
    "runtime:",
    "observation:",
    "pattern:",
];

/// Keys whose values are citations and source locations, which keep their
/// text so that they still match the shared evidence.
const NO_RENAME_KEYS: [&str; 2] = ["evidence", "source"];

fn is_word(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

/// The C identifiers in `text`, as byte ranges.
pub fn identifiers(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let bytes = text.as_bytes();
    let mut next = 0;
    std::iter::from_fn(move || {
        while next < bytes.len() && (!is_word(bytes[next]) || bytes[next].is_ascii_digit()) {
            next += 1;
        }
        let start = next;
        while next < bytes.len() && is_word(bytes[next]) {
            next += 1;
        }
        (start < next).then_some(start..next)
    })
}

/// Adds the identifiers of a name that replicas rename.
pub fn add_to_vocabulary(vocabulary: &mut HashSet<String>, name: &str) {
    vocabulary.extend(
        identifiers(name)
            .filter(|word| word.len() >= 3)
            .map(|word| name[word].to_owned()),
    );
}

/// The rewriting of one replica.
pub struct Replica<'a> {
    vocabulary: &'a HashSet<String>,
    number: u32,
    hex_prefix: String,
    memo: HashMap<(String, bool), String>,
}

impl<'a> Replica<'a> {
    pub fn new(vocabulary: &'a HashSet<String>, seed: impl Display, number: u32) -> Self {
        Self {
            vocabulary,
            number,
            hex_prefix: format!("fkb-scale:{seed}:{number}:"),
            memo: HashMap::new(),
        }
    }

    /// The digest that takes the place of `old`.
    #[must_use]
    pub fn hex(&self, old: &str) -> String {
        sha256_hex(format!("{}{old}", self.hex_prefix).as_bytes())
    }

    fn renamed(&self, text: &str) -> String {
        let mut renamed = String::with_capacity(text.len() + 8);
        let mut copied = 0;
        for word in identifiers(text) {
            if self.vocabulary.contains(&text[word.clone()]) {
                renamed.push_str(&text[copied..word.end]);
                // Writing to a String cannot fail.
                let _ = write!(renamed, "_r{}", self.number);
                copied = word.end;
            }
        }
        renamed.push_str(&text[copied..]);
        renamed
    }

    /// The `prefix:name` and digest of an entity id.
    fn entity_id(text: &str) -> Option<(&str, &str)> {
        let (name, digest) = text.rsplit_once(":sha256:")?;
        let lowercase_hex = digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let entity = ENTITY_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix));
        (lowercase_hex && entity).then_some((name, digest))
    }

    /// An entity id with its new digest, a name with the replica's suffix, or
    /// the text itself. `rename` is whether names are renamed here.
    pub fn string(&mut self, text: &str, rename: bool) -> String {
        let key = (text.to_owned(), rename);
        if let Some(known) = self.memo.get(&key) {
            return known.clone();
        }
        let shared = SHARED_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix));
        let result = if let Some((name, digest)) = Self::entity_id(text) {
            format!("{name}:sha256:{}", self.hex(digest))
        } else if text.starts_with("semantic:") || (rename && !shared) {
            self.renamed(text)
        } else {
            text.to_owned()
        };
        self.memo.insert(key, result.clone());
        result
    }

    /// Every string of a value rewritten. A sorted list of distinct strings
    /// stays one.
    pub fn value(&mut self, value: &Value, rename: bool) -> Value {
        match value {
            Value::String(text) => Value::String(self.string(text, rename)),
            Value::Array(items) => {
                let sorted = !items.is_empty()
                    && items.iter().all(Value::is_string)
                    && items
                        .windows(2)
                        .all(|pair| pair[0].as_str() < pair[1].as_str());
                let mut items: Vec<Value> =
                    items.iter().map(|item| self.value(item, rename)).collect();
                if sorted {
                    items.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
                    items.dedup();
                }
                Value::Array(items)
            }
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(key, child)| {
                        let rename = rename && !NO_RENAME_KEYS.contains(&key.as_str());
                        (key.clone(), self.value(child, rename))
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

/// `len` deterministic pseudo-random bytes for `label`.
#[must_use]
pub fn random_bytes(label: &str, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 32);
    for counter in 0.. {
        if bytes.len() >= len {
            break;
        }
        bytes.extend_from_slice(&Sha256::digest(format!("{label}{counter}")));
    }
    bytes.truncate(len);
    bytes
}

/// The synthetic code of one implementation before relocation.
#[must_use]
pub fn code(seed: impl Display, entity_id: &str, size: usize) -> Vec<u8> {
    random_bytes(&format!("fkb-scale-code:{seed}:{entity_id}:"), size)
}

/// The non-empty byte ranges that the relocations of a payload cover.
#[must_use]
pub fn relocation_ranges(payload: &Value) -> Vec<Range<usize>> {
    let field = |relocation: &Value, name: &str| {
        relocation[name]
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
    };
    payload["relocations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|relocation| {
            let start = field(relocation, "offset")?;
            let width = field(relocation, "width").filter(|width| *width > 0)?;
            Some(start..start.checked_add(width)?)
        })
        .collect()
}

/// `code` with every range that lies within it zeroed, as in an object file.
#[must_use]
pub fn zeroed(code: &[u8], ranges: &[Range<usize>]) -> Vec<u8> {
    let mut code = code.to_vec();
    for range in ranges {
        if let Some(bytes) = code.get_mut(range.clone()) {
            bytes.fill(0);
        }
    }
    code
}

/// `code` as if the linker had resolved the relocations: non-zero bytes in
/// every range that lies within it.
#[must_use]
pub fn linked(code: &[u8], ranges: &[Range<usize>]) -> Vec<u8> {
    let mut code = code.to_vec();
    for range in ranges {
        if let Some(bytes) = code.get_mut(range.clone()) {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = 0xa5_u8.wrapping_add(index as u8);
            }
        }
    }
    code
}

/// The merged `(start, len)` intervals of `ranges` within `size` bytes.
#[must_use]
pub fn mask(ranges: &[Range<usize>], size: usize) -> Vec<(u32, u32)> {
    let narrow = |at: usize| u32::try_from(at.min(size)).unwrap_or(u32::MAX);
    relocation_mask(
        ranges
            .iter()
            .map(|range| (narrow(range.start), narrow(range.end) - narrow(range.start))),
    )
}

/// Whether a lookup by bytes can name an implementation of `size` bytes with
/// relocations at `ranges`.
#[must_use]
pub fn identifiable(size: u64, ranges: &[Range<usize>]) -> bool {
    let masked = mask(ranges, usize::MAX)
        .iter()
        .map(|(_, len)| u64::from(*len))
        .sum();
    identifies_by_bytes(size, masked)
}

/// The `normalized_code_sample` of `code`, as hex.
#[must_use]
pub fn sample_hex(code: &[u8], ranges: &[Range<usize>]) -> String {
    hex(&code_sample(code, &mask(ranges, code.len())))
}

/// `bytes` as lowercase hex digits.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
