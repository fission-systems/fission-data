//! Byte identification of function implementations, grouped by relocation
//! mask (FPK3 spec, section 10.2).
//!
//! An implementation's mask is the set of byte intervals that relocation
//! normalization zeroes. Implementations of one size that share a mask
//! normalize any input identically, so a lookup hashes the input once for the
//! raw digest and once per distinct mask, not once per candidate.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::sha256_hex;

/// Disjoint, non-adjacent `(start, len)` intervals in ascending order.
type Mask = Vec<(usize, usize)>;

/// Canonical relocation mask of an implementation of `size` bytes.
///
/// Returns `None`, so the implementation never matches by normalization, when
/// relocations are missing or malformed, have zero width, or extend past
/// `size`. These are the cases the per-candidate normalization rejected.
fn canonical_mask(payload: &Value, size: u64) -> Option<Mask> {
    let relocations = payload.get("relocations")?.as_array()?;
    let size = usize::try_from(size).ok()?;
    let mut intervals = Vec::with_capacity(relocations.len());
    for relocation in relocations {
        let offset = usize::try_from(relocation.get("offset")?.as_u64()?).ok()?;
        let width = usize::try_from(relocation.get("width")?.as_u64()?).ok()?;
        if width == 0 {
            return None;
        }
        let end = offset.checked_add(width)?;
        if end > size {
            return None;
        }
        intervals.push((offset, end));
    }
    intervals.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    Some(
        merged
            .into_iter()
            .map(|(start, end)| (start, end - start))
            .collect(),
    )
}

/// Bytes that identify a function without relocations.
const MIN_BYTES: u64 = 8;
/// Bytes outside the relocation fields that identify a function with any.
const MIN_BYTES_WITH_RELOCATIONS: u64 = 32;

/// Whether a lookup by bytes can name an implementation of `size` bytes,
/// `masked` of them in relocation fields (FPK3 spec, section 10.2).
///
/// Short code such as "return a constant" or a call through to one other
/// function occurs in unrelated libraries. A relocation field hides a target,
/// often all that tells such functions apart, so those need more bytes.
pub fn identifies_by_bytes(size: u64, masked: u64) -> bool {
    let needed = if masked == 0 {
        MIN_BYTES
    } else {
        MIN_BYTES_WITH_RELOCATIONS
    };
    size.saturating_sub(masked) >= needed
}

/// Bytes of an implementation of `size` bytes that normalization zeroes: none
/// when it has no normalized digest or no usable relocations.
pub(crate) fn masked_bytes(payload: &Value, size: u64) -> u64 {
    if payload
        .get("normalized_code_sha256")
        .and_then(Value::as_str)
        .is_none()
    {
        return 0;
    }
    canonical_mask(payload, size)
        .into_iter()
        .flatten()
        .map(|(_, len)| len as u64)
        .sum()
}

/// Candidates of one function size.
#[derive(Default)]
struct SizeBucket {
    /// `code_sha256` to implementation entity ids.
    raw: BTreeMap<String, Vec<String>>,
    /// Mask to `normalized_code_sha256` to implementation entity ids.
    groups: BTreeMap<Mask, BTreeMap<String, Vec<String>>>,
}

/// Function implementations indexed for identification from raw bytes.
#[derive(Default)]
pub(crate) struct ByteIdentificationIndex {
    by_size: BTreeMap<u64, SizeBucket>,
}

impl ByteIdentificationIndex {
    /// Index one implementation payload. Payloads without a `size` cannot be
    /// identified from bytes and are skipped.
    pub(crate) fn insert(&mut self, entity_id: &str, payload: &Value) {
        let Some(size) = payload.get("size").and_then(Value::as_u64) else {
            return;
        };
        let bucket = self.by_size.entry(size).or_default();
        if let Some(code_sha) = payload.get("code_sha256").and_then(Value::as_str) {
            bucket
                .raw
                .entry(code_sha.to_owned())
                .or_default()
                .push(entity_id.to_owned());
        }
        let normalized = payload
            .get("normalized_code_sha256")
            .and_then(Value::as_str);
        if let (Some(normalized), Some(mask)) = (normalized, canonical_mask(payload, size)) {
            bucket
                .groups
                .entry(mask)
                .or_default()
                .entry(normalized.to_owned())
                .or_default()
                .push(entity_id.to_owned());
        }
    }

    /// Entity ids whose raw hash, or normalized hash under their own mask,
    /// matches `bytes`. Raw and normalized digests are never compared with
    /// each other.
    pub(crate) fn lookup(&self, bytes: &[u8]) -> BTreeSet<&str> {
        let mut hits = BTreeSet::new();
        let Some(bucket) = u64::try_from(bytes.len())
            .ok()
            .and_then(|size| self.by_size.get(&size))
        else {
            return hits;
        };
        let raw_sha = sha256_hex(bytes);
        if let Some(ids) = bucket.raw.get(&raw_sha) {
            hits.extend(ids.iter().map(String::as_str));
        }
        let mut scratch = Vec::with_capacity(bytes.len());
        for (mask, members) in &bucket.groups {
            let masked;
            let digest = if mask.is_empty() {
                raw_sha.as_str()
            } else {
                scratch.clear();
                scratch.extend_from_slice(bytes);
                for &(start, len) in mask {
                    // Masks were checked against the bucket size, which is
                    // the input length.
                    scratch[start..start + len].fill(0);
                }
                masked = sha256_hex(&scratch);
                masked.as_str()
            };
            if let Some(ids) = members.get(digest) {
                hits.extend(ids.iter().map(String::as_str));
            }
        }
        hits
    }

    /// Number of distinct masks among implementations of `size` bytes.
    #[cfg(test)]
    fn mask_count(&self, size: u64) -> usize {
        self.by_size
            .get(&size)
            .map_or(0, |bucket| bucket.groups.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::sha256_hex;
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

    #[test]
    fn too_little_code_does_not_identify_a_function() {
        // Without relocations a function is its bytes.
        assert!(!identifies_by_bytes(7, 0));
        assert!(identifies_by_bytes(8, 0));
        // A relocation hides a target, often all that tells two functions apart.
        assert!(!identifies_by_bytes(8, 1));
        assert!(!identifies_by_bytes(35, 4));
        assert!(identifies_by_bytes(36, 4));
    }

    fn relocations(pairs: &[(u64, u64)]) -> Value {
        Value::Array(
            pairs
                .iter()
                .map(|(offset, width)| json!({"offset": offset, "type": 4, "width": width}))
                .collect(),
        )
    }

    fn zeroed(bytes: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        for (start, end) in ranges {
            out[*start..*end].fill(0);
        }
        out
    }

    /// The linear scan the resolver used before mask groups: every candidate
    /// of the input's size hashes its own normalization of the input.
    fn reference_normalized_sha256(bytes: &[u8], payload: &Value) -> Option<String> {
        let relocations = payload.get("relocations")?.as_array()?;
        let mut normalized = bytes.to_vec();
        for relocation in relocations {
            let offset = usize::try_from(relocation.get("offset")?.as_u64()?).ok()?;
            let width = usize::try_from(relocation.get("width")?.as_u64()?).ok()?;
            if width == 0 {
                return None;
            }
            let end = offset.checked_add(width)?;
            if end > normalized.len() {
                return None;
            }
            normalized[offset..end].fill(0);
        }
        Some(sha256_hex(&normalized))
    }

    fn reference_scan(candidates: &[(&str, Value)], bytes: &[u8]) -> BTreeSet<String> {
        let raw_sha = sha256_hex(bytes);
        candidates
            .iter()
            .filter(|(_, payload)| payload["size"].as_u64() == Some(bytes.len() as u64))
            .filter(|(_, payload)| {
                payload["code_sha256"].as_str() == Some(raw_sha.as_str())
                    || payload["normalized_code_sha256"]
                        .as_str()
                        .is_some_and(|expected| {
                            reference_normalized_sha256(bytes, payload).as_deref() == Some(expected)
                        })
            })
            .map(|(id, _)| (*id).to_owned())
            .collect()
    }

    #[test]
    fn canonical_mask_sorts_and_merges_overlapping_and_touching_intervals() {
        let payload = json!({
            "relocations": relocations(&[(6, 2), (2, 2), (3, 2), (5, 1), (10, 1), (10, 1)])
        });
        assert_eq!(canonical_mask(&payload, 16), Some(vec![(2, 6), (10, 1)]));
        let empty = json!({"relocations": []});
        assert_eq!(canonical_mask(&empty, 16), Some(Vec::new()));
    }

    #[test]
    fn canonical_mask_fails_closed_on_invalid_relocations() {
        let zero_width = json!({"relocations": relocations(&[(0, 0)])});
        assert_eq!(canonical_mask(&zero_width, 16), None);
        let past_end = json!({"relocations": relocations(&[(15, 2)])});
        assert_eq!(canonical_mask(&past_end, 16), None);
        let ends_at_size = json!({"relocations": relocations(&[(14, 2)])});
        assert_eq!(canonical_mask(&ends_at_size, 16), Some(vec![(14, 2)]));
        let no_width = json!({"relocations": [{"offset": 1}]});
        assert_eq!(canonical_mask(&no_width, 16), None);
        assert_eq!(canonical_mask(&json!({"relocations": {}}), 16), None);
        assert_eq!(canonical_mask(&json!({}), 16), None);
    }

    #[test]
    fn implementations_sharing_a_mask_share_one_group() {
        let mut index = ByteIdentificationIndex::default();
        let digest = "0".repeat(64);
        let payloads = [
            ("a", relocations(&[(2, 2), (8, 4)])),
            ("b", relocations(&[(8, 2), (2, 1), (10, 2), (3, 1)])),
            ("c", relocations(&[(2, 4)])),
        ];
        for (id, relocations) in payloads {
            let payload = json!({
                "size": 24,
                "relocations": relocations,
                "normalized_code_sha256": digest,
            });
            index.insert(id, &payload);
        }
        assert_eq!(index.mask_count(24), 2);
        assert_eq!(index.mask_count(16), 0);
    }

    #[test]
    fn lookup_matches_the_linear_reference_scan() {
        let base: Vec<u8> = (0u8..24)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect();
        let object = zeroed(&base, &[(2, 4), (8, 12)]);
        let object_sha = sha256_hex(&object);
        let c_normalized = sha256_hex(&zeroed(&base, &[(2, 6)]));
        let base_sha = sha256_hex(&base);
        let candidates: Vec<(&str, Value)> = vec![
            // Object-file bytes: relocation fields already zero.
            (
                "a",
                json!({"size": 24, "relocations": relocations(&[(2, 2), (8, 4)]),
                         "code_sha256": object_sha, "normalized_code_sha256": object_sha}),
            ),
            // Same mask as `a` from a different relocation list.
            (
                "b",
                json!({"size": 24, "relocations": relocations(&[(8, 2), (2, 1), (10, 2), (3, 1)]),
                         "normalized_code_sha256": object_sha}),
            ),
            // Overlapping relocations, different mask.
            (
                "c",
                json!({"size": 24, "relocations": relocations(&[(2, 4), (4, 2)]),
                         "normalized_code_sha256": c_normalized}),
            ),
            // Invalid masks never match by normalization, but raw still does.
            (
                "d",
                json!({"size": 24, "relocations": relocations(&[(2, 0)]),
                         "code_sha256": base_sha, "normalized_code_sha256": base_sha}),
            ),
            (
                "e",
                json!({"size": 24, "relocations": relocations(&[(23, 2)]),
                         "normalized_code_sha256": base_sha}),
            ),
            ("f", json!({"size": 24, "normalized_code_sha256": base_sha})),
            // An empty mask normalizes to the raw bytes.
            (
                "g",
                json!({"size": 24, "relocations": [], "normalized_code_sha256": base_sha}),
            ),
            // Wrong size never matches, whatever its hashes claim.
            (
                "h",
                json!({"size": 16, "relocations": [], "code_sha256": base_sha,
                         "normalized_code_sha256": base_sha}),
            ),
            // No normalized hash: raw only.
            (
                "i",
                json!({"size": 24, "relocations": relocations(&[(2, 2)]),
                         "code_sha256": sha256_hex(b"unrelated")}),
            ),
        ];
        let mut index = ByteIdentificationIndex::default();
        for (id, payload) in &candidates {
            index.insert(id, payload);
        }

        let mut inside_mask = base.clone();
        inside_mask[3] ^= 0xff;
        let mut outside_mask = base.clone();
        outside_mask[0] ^= 0xff;
        let inputs = [
            object.clone(),
            base.clone(),
            inside_mask,
            outside_mask,
            base[..16].to_vec(),
            Vec::new(),
        ];
        for input in &inputs {
            let expected = reference_scan(&candidates, input);
            let actual: BTreeSet<String> =
                index.lookup(input).into_iter().map(str::to_owned).collect();
            assert_eq!(actual, expected, "input {input:?}");
        }
        // The fixture must exercise hits, not only agree on misses.
        assert_eq!(
            reference_scan(&candidates, &base),
            ["a", "b", "c", "d", "g"].map(str::to_owned).into()
        );
        assert_eq!(
            reference_scan(&candidates, &object),
            ["a", "b"].map(str::to_owned).into()
        );
    }
}
