//! Checked accessors over the pools and tables (spec sections 5 to 13).
//!
//! An image opened with a pinned root is not re-validated structurally, so
//! every index, offset and length read from it is bounds-checked here and
//! every violation is an [`Fpk3Error`].

use std::cmp::Ordering;
use std::sync::{Arc, PoisonError};

use crate::fpk3::deep::blocks::inflate;
use crate::fpk3::deep::container::Segment;
use crate::fpk3::deep::spec::NONE;
use crate::fpk3::deep::Fpk3Error;

use super::source::{PageSlice, ReadSpan};
use super::Fpk3Reader;

type Result<T> = std::result::Result<T, Fpk3Error>;

pub(crate) fn hex(digest: &[u8; 32]) -> String {
    let mut text = String::with_capacity(64);
    push_hex(&mut text, digest);
    text
}

/// Append the 64 lowercase hex characters of `digest`. Results carry many
/// digests, so the characters are written to a buffer and appended at once.
fn push_hex(text: &mut String, digest: &[u8; 32]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut characters = [0; 64];
    for (pair, byte) in characters.chunks_exact_mut(2).zip(digest) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 15)];
    }
    text.push_str(std::str::from_utf8(&characters).unwrap_or_default());
}

/// 64 lowercase hex characters to a digest; anything else is `None`.
pub(crate) fn parse_digest_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut digest = [0; 32];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        digest[index] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(digest)
}

fn word(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(bytes.get(at..at + 4).unwrap_or(&[0; 4]));
    u32::from_le_bytes(word)
}

fn dword(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(bytes.get(at..at + 8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(word)
}

/// `Some(value)` unless `value` is `NONE`.
pub(crate) fn present(value: u32) -> Option<u32> {
    (value != NONE).then_some(value)
}

fn out_of_range(segment: &'static str, field: &'static str, value: u32, limit: u64) -> Fpk3Error {
    Fpk3Error::ReferenceOutOfRange {
        segment,
        row: u64::from(value),
        field,
        value,
        limit,
    }
}

/// The first four bytes of a digest as a number, as `DIGEST_INDEX` stores
/// them.
fn digest_head(digest: &[u8; 32]) -> u32 {
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// The `DigestId` of `key`, given the `DIGEST_INDEX` rows `(head, DigestId)`.
/// `digest` reads the full value and is needed only when the heads agree.
///
/// SHA-256 values are uniform, so interpolating between the bounds lands
/// next to the row after a few reads, which for a paged file means a few
/// pages instead of one per bisection step. A crafted table can defeat the
/// guesses, so after four of them every second step bisects.
fn search_digests(
    count: u64,
    key: &[u8; 32],
    mut row: impl FnMut(u32) -> Result<(u32, u32)>,
    mut digest: impl FnMut(u32) -> Result<[u8; 32]>,
) -> Result<Option<u32>> {
    let key_head = digest_head(key);
    let target = u64::from(key_head);
    let (mut low, mut high) = (0, count);
    let (mut low_key, mut high_key) = (0, u64::from(u32::MAX));
    let mut step = 0_u32;
    while low < high {
        let guess = if high_key > low_key && (step < 4 || step % 2 == 1) {
            let ahead = u128::from(target.saturating_sub(low_key)) * u128::from(high - low);
            let ahead = ahead / u128::from(high_key - low_key);
            low.saturating_add(u64::try_from(ahead).unwrap_or(u64::MAX))
                .min(high - 1)
        } else {
            low + (high - low) / 2
        };
        step += 1;
        let index = u32::try_from(guess).map_err(|_| Fpk3Error::Overflow {
            what: "DIGEST_INDEX row",
        })?;
        let (head, id) = row(index)?;
        let order = match head.cmp(&key_head) {
            Ordering::Equal => digest(id)?.cmp(key),
            order => order,
        };
        match order {
            Ordering::Equal => return Ok(Some(id)),
            Ordering::Less => {
                low = guess + 1;
                low_key = u64::from(head);
            }
            Ordering::Greater => {
                high = guess;
                high_key = u64::from(head);
            }
        }
    }
    Ok(None)
}

/// An `ENTITIES` row (spec section 6.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct EntityRow {
    pub(crate) reference: u32,
    pub(crate) domain: u8,
    pub(crate) record_kind: u8,
    pub(crate) sharing: u8,
    pub(crate) flags: u8,
    pub(crate) language: u32,
    pub(crate) library_ref: u32,
    pub(crate) applicability: u32,
    pub(crate) applicability_scopes: u32,
    pub(crate) trust: u32,
    pub(crate) dataset_ids: u32,
    pub(crate) claim_sha256: u32,
    pub(crate) record_sha256: u32,
    pub(crate) evidence_refs: u32,
    pub(crate) attestation_refs: u32,
    pub(crate) typed_row: u32,
    pub(crate) schema: u32,
    pub(crate) record_id: u32,
    pub(crate) dataset_id: u32,
    pub(crate) claims: u32,
    /// Payload fields, `NONE` unless the payload has them as strings.
    pub(crate) canonical_name: u32,
    pub(crate) mangled: u32,
    pub(crate) definition_ref: u32,
    pub(crate) kind: u32,
    /// The `PAYLOADS` block with the payload, or `NONE` without one.
    pub(crate) payload_block: u32,
    /// Payload fields of structural types; `NONE` and 0 for other kinds.
    pub(crate) qualified_name: u32,
    pub(crate) names: u32,
}

/// A `FUNCTION_IMPLS` row (spec section 10.1); only the fields queries use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FunctionImpl {
    pub(crate) entity: u32,
    pub(crate) instance: u32,
    pub(crate) symbol: u32,
    pub(crate) size: u32,
    pub(crate) code_sha256: u32,
    pub(crate) normalized_code_sha256: u32,
    pub(crate) mask_group: u32,
}

/// A `TYPE_LAYOUTS` row (spec section 10.3) without its own `entity`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TypeLayout {
    pub(crate) type_entity: u32,
    pub(crate) detail: u32,
    pub(crate) layout_sha256: u32,
    pub(crate) structural_sha256: u32,
}

/// A `MASK_GROUPS` row (spec section 10.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct MaskGroup {
    pub(crate) intervals_start: u32,
    pub(crate) intervals_count: u32,
    pub(crate) members_start: u32,
    pub(crate) members_count: u32,
    /// Whether members have samples; without them every sample is zero.
    pub(crate) sampled: bool,
}

/// The mask groups of one size and their intervals.
pub(crate) struct MaskGroups {
    pub(crate) groups: Vec<MaskGroup>,
    intervals: Vec<(u32, u32)>,
    first_interval: u32,
}

impl MaskGroups {
    /// A group's `(start, len)` intervals.
    pub(crate) fn intervals(&self, group: &MaskGroup) -> Result<&[(u32, u32)]> {
        group
            .intervals_start
            .checked_sub(self.first_interval)
            .and_then(|start| {
                self.intervals
                    .get(start as usize..)?
                    .get(..group.intervals_count as usize)
            })
            .ok_or_else(|| Fpk3Error::InvalidMask {
                segment: "MASK_GROUPS",
                row: u64::from(group.intervals_start),
                detail: "the intervals are not in group order".into(),
            })
    }
}

impl Fpk3Reader {
    /// Row `index` of a row table.
    fn row(
        &self,
        segment: &Segment,
        name: &'static str,
        size: u64,
        index: u32,
    ) -> Result<ReadSpan<'_>> {
        if u64::from(index) >= segment.row_count {
            return Err(out_of_range(name, "row", index, segment.row_count));
        }
        self.pages.read(segment, u64::from(index) * size, size)
    }

    /// Binary search over `count` rows for the first row where `probe`
    /// is not `Less`.
    fn lower_bound(
        &self,
        count: u64,
        mut probe: impl FnMut(u64) -> Result<Ordering>,
    ) -> Result<u64> {
        let (mut low, mut high) = (0, count);
        while low < high {
            let middle = low + (high - low) / 2;
            if probe(middle)? == Ordering::Less {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    }

    // ---- STRINGS (5.1) ----

    /// The leading `u64 count` of a pool segment.
    pub(super) fn pool_count(&self, segment: &Segment) -> Result<u64> {
        Ok(dword(&self.pages.read(segment, 0, 8)?, 0))
    }

    pub(crate) fn string_span(&self, id: u32) -> Result<ReadSpan<'_>> {
        let segment = &self.segments.strings;
        let count = self.string_count;
        if u64::from(id) >= count {
            return Err(out_of_range("STRINGS", "StrId", id, count));
        }
        let offsets = self.pages.read(segment, 8 + 8 * u64::from(id), 16)?;
        let (start, end) = (dword(&offsets, 0), dword(&offsets, 8));
        let len = end
            .checked_sub(start)
            .ok_or_else(|| Fpk3Error::InvalidLayout {
                segment: "STRINGS",
                detail: format!("offsets of string {id} decrease"),
            })?;
        let limit = self.limits.max_string_len;
        if len > limit {
            return Err(Fpk3Error::LimitExceeded {
                what: "string length",
                value: len,
                limit,
            });
        }
        let base = count
            .checked_add(1)
            .and_then(|items| items.checked_mul(8))
            .and_then(|table| table.checked_add(8))
            .and_then(|base| base.checked_add(start))
            .ok_or_else(|| Fpk3Error::Overflow {
                what: "string offset",
            })?;
        self.pages.read(segment, base, len)
    }

    pub(crate) fn string(&self, id: u32) -> Result<String> {
        self.string_with_room(id, 0)
    }

    /// [`Fpk3Reader::string`] with capacity for `room` more bytes.
    fn string_with_room(&self, id: u32, room: usize) -> Result<String> {
        let span = self.string_span(id)?;
        let text = std::str::from_utf8(&span).map_err(|_| Fpk3Error::InvalidUtf8 {
            segment: "STRINGS",
            item: u64::from(id),
        })?;
        let mut owned = String::with_capacity(text.len() + room);
        owned.push_str(text);
        Ok(owned)
    }

    pub(crate) fn find_string(&self, text: &str) -> Result<Option<u32>> {
        let key = text.as_bytes();
        let (mut low, mut high) = (0, self.string_count);
        let mut node = 1_usize;
        while low < high {
            let middle = low + (high - low) / 2;
            let order = match self.string_fences.compare(node, key) {
                Some(order) => order,
                None => {
                    let string = self.string_span(middle as u32)?;
                    self.string_fences.keep(node, &string);
                    (*string).cmp(key)
                }
            };
            node = node.saturating_mul(2);
            match order {
                Ordering::Equal => return Ok(Some(middle as u32)),
                Ordering::Less => {
                    low = middle + 1;
                    node = node.saturating_add(1);
                }
                Ordering::Greater => high = middle,
            }
        }
        Ok(None)
    }

    // ---- DIGESTS (5.2) ----

    pub(crate) fn digest(&self, id: u32) -> Result<[u8; 32]> {
        let span = self.row(&self.segments.digests, "DIGESTS", 32, id)?;
        let mut digest = [0; 32];
        digest.copy_from_slice(&span);
        Ok(digest)
    }

    pub(crate) fn digest_hex(&self, id: u32) -> Result<String> {
        self.digest(id).map(|digest| hex(&digest))
    }

    pub(crate) fn find_digest(&self, digest: &[u8; 32]) -> Result<Option<u32>> {
        search_digests(
            self.segments.digest_index.row_count,
            digest,
            |row| {
                let span = self.row(&self.segments.digest_index, "DIGEST_INDEX", 8, row)?;
                Ok((word(&span, 0), word(&span, 4)))
            },
            |id| self.digest(id),
        )
    }

    // ---- REFS (5.3) ----

    fn ref_row(&self, index: u32) -> Result<(u32, u32, u32)> {
        let span = self.row(&self.segments.refs, "REFS", 16, index)?;
        Ok((word(&span, 0), word(&span, 4), word(&span, 8)))
    }

    /// The text of a reference: `STR(prefix) + hex(DIGEST(digest))`.
    pub(crate) fn ref_text(&self, index: u32) -> Result<String> {
        let (prefix, digest, _) = self.ref_row(index)?;
        let Some(digest) = present(digest) else {
            return self.string(prefix);
        };
        let mut text = self.string_with_room(prefix, 64)?;
        push_hex(&mut text, &self.digest(digest)?);
        Ok(text)
    }

    pub(crate) fn find_ref(&self, text: &str) -> Result<Option<u32>> {
        // The split rule of section 5.3.
        let bytes = text.as_bytes();
        let split = bytes.len() > 64
            && bytes[bytes.len() - 64..]
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        let (prefix_text, digest) = if split {
            let (prefix, tail) = text.split_at(text.len() - 64);
            (prefix, parse_digest_hex(tail))
        } else {
            (text, None)
        };
        let Some(prefix) = self.find_string(prefix_text)? else {
            return Ok(None);
        };
        let digest = match digest {
            Some(digest) => match self.find_digest(&digest)? {
                Some(id) => id,
                None => return Ok(None),
            },
            None => NONE,
        };
        let count = self.segments.refs.row_count;
        let key = (prefix, digest);
        let found = self.lower_bound(count, |index| {
            let (row_prefix, row_digest, _) = self.ref_row(index as u32)?;
            Ok((row_prefix, row_digest).cmp(&key))
        })?;
        if found < count {
            let (row_prefix, row_digest, _) = self.ref_row(found as u32)?;
            if (row_prefix, row_digest) == key {
                return Ok(Some(found as u32));
            }
        }
        Ok(None)
    }

    /// The `EntityIx` of an entity id, if the image has that entity.
    pub(crate) fn find_entity(&self, entity_id: &str) -> Result<Option<u32>> {
        match self.find_ref(entity_id)? {
            Some(reference) => Ok(present(self.ref_row(reference)?.2)),
            None => Ok(None),
        }
    }

    // ---- LISTS (5.4) ----

    pub(crate) fn list(&self, id: u32) -> Result<Vec<u32>> {
        if id == 0 {
            return Ok(Vec::new());
        }
        let segment = &self.segments.lists;
        let words = segment.stored_len / 4;
        if u64::from(id) >= words {
            return Err(Fpk3Error::ListOutOfBounds { list: id, words });
        }
        let count = u64::from(word(&self.pages.read(segment, u64::from(id) * 4, 4)?, 0));
        if u64::from(id) + 1 + count > words {
            return Err(Fpk3Error::ListOutOfBounds { list: id, words });
        }
        let items = self
            .pages
            .read(segment, (u64::from(id) + 1) * 4, count * 4)?;
        Ok(items.chunks_exact(4).map(|chunk| word(chunk, 0)).collect())
    }

    // ---- TARGETS, DATASETS (6.3, 6.4) ----

    /// `(architecture, os, binary_format, abi_ref, data_model, endianness)`
    /// string ids and `pointer_width`.
    pub(crate) fn target(&self, index: u32) -> Result<([u32; 6], u32)> {
        let span = self.row(&self.segments.targets, "TARGETS", 32, index)?;
        let mut strings = [0; 6];
        for (slot, value) in strings.iter_mut().enumerate() {
            *value = word(&span, slot * 4);
        }
        Ok((strings, word(&span, 24)))
    }

    fn dataset_row(&self, index: u32) -> Result<(u32, u32)> {
        let span = self.row(&self.segments.datasets, "DATASETS", 16, index)?;
        Ok((word(&span, 0), word(&span, 4)))
    }

    pub(crate) fn dataset_id(&self, index: u32) -> Result<String> {
        self.string(self.dataset_row(index)?.0)
    }

    /// The shard manifest digest of a dataset, if the image has it.
    pub(crate) fn dataset_manifest_sha256(&self, dataset_id: &str) -> Result<Option<String>> {
        let Some(name) = self.find_string(dataset_id)? else {
            return Ok(None);
        };
        let count = self.segments.datasets.row_count;
        let found = self.lower_bound(count, |index| {
            Ok(self.dataset_row(index as u32)?.0.cmp(&name))
        })?;
        if found < count {
            let (row_name, manifest) = self.dataset_row(found as u32)?;
            if row_name == name {
                return self.digest_hex(manifest).map(Some);
            }
        }
        Ok(None)
    }

    // ---- ENTITIES (6.1), APPLICABILITY (6.2), CLAIMS (6.5), TRUST (7) ----

    pub(crate) fn entity(&self, index: u32) -> Result<EntityRow> {
        let span = self.row(&self.segments.entities, "ENTITIES", 128, index)?;
        let at = |offset| word(&span, offset);
        Ok(EntityRow {
            reference: at(0),
            domain: span[4],
            record_kind: span[5],
            sharing: span[6],
            flags: span[7],
            language: at(8),
            library_ref: at(12),
            applicability: at(16),
            applicability_scopes: at(20),
            trust: at(24),
            dataset_ids: at(28),
            claim_sha256: at(36),
            record_sha256: at(40),
            evidence_refs: at(44),
            attestation_refs: at(48),
            typed_row: at(56),
            schema: at(60),
            record_id: at(64),
            dataset_id: at(68),
            claims: at(72),
            canonical_name: at(76),
            mangled: at(80),
            definition_ref: at(84),
            kind: at(88),
            payload_block: at(92),
            qualified_name: at(96),
            names: at(100),
        })
    }

    pub(crate) fn entity_id(&self, index: u32) -> Result<String> {
        self.ref_text(self.entity(index)?.reference)
    }

    /// `[languages, targets, build_refs, conditions]` list ids.
    pub(crate) fn applicability(&self, index: u32) -> Result<[u32; 4]> {
        let span = self.row(&self.segments.applicability, "APPLICABILITY", 16, index)?;
        Ok([
            word(&span, 0),
            word(&span, 4),
            word(&span, 8),
            word(&span, 12),
        ])
    }

    /// `[dataset_id, record_id, claim_sha256, record_sha256,
    /// attestation_refs, flags]`.
    pub(crate) fn claim(&self, index: u32) -> Result<[u32; 6]> {
        let span = self.row(&self.segments.claims, "CLAIMS", 32, index)?;
        let mut fields = [0; 6];
        for (slot, value) in fields.iter_mut().enumerate() {
            *value = word(&span, slot * 4);
        }
        Ok(fields)
    }

    /// `[origin, derivation, scopes]`.
    pub(crate) fn trust(&self, index: u32) -> Result<[u32; 3]> {
        let span = self.row(&self.segments.trust, "TRUST", 16, index)?;
        Ok([word(&span, 0), word(&span, 4), word(&span, 8)])
    }

    /// The nine fields of a `TRUST_SCOPES` row, in table order.
    pub(crate) fn trust_scope(&self, index: u32) -> Result<[u32; 9]> {
        let span = self.row(&self.segments.trust_scopes, "TRUST_SCOPES", 64, index)?;
        let mut fields = [0; 9];
        for (slot, value) in fields.iter_mut().enumerate() {
            *value = word(&span, slot * 4);
        }
        Ok(fields)
    }

    // ---- FUNCTION_IMPLS and mask groups (10) ----

    pub(crate) fn function_impl_count(&self) -> u64 {
        self.segments.function_impls.row_count
    }

    pub(crate) fn function_impl(&self, row: u32) -> Result<FunctionImpl> {
        let span = self.row(&self.segments.function_impls, "FUNCTION_IMPLS", 64, row)?;
        Ok(FunctionImpl {
            entity: word(&span, 0),
            instance: word(&span, 4),
            symbol: word(&span, 8),
            size: word(&span, 16),
            code_sha256: word(&span, 20),
            normalized_code_sha256: word(&span, 24),
            mask_group: word(&span, 36),
        })
    }

    /// Bytes that the intervals of mask group `group` cover.
    pub(crate) fn mask_group_bytes(&self, group: u32) -> Result<u64> {
        let span = self.row(&self.segments.mask_groups, "MASK_GROUPS", 32, group)?;
        let intervals = self.pages.read(
            &self.segments.mask_intervals,
            u64::from(word(&span, 4)) * 8,
            u64::from(word(&span, 8)) * 8,
        )?;
        Ok(intervals
            .chunks_exact(8)
            .map(|row| u64::from(word(row, 4)))
            .sum())
    }

    // ---- TYPE_LAYOUTS (10.3) ----

    pub(crate) fn type_layout(&self, row: u32) -> Result<TypeLayout> {
        let span = self.row(&self.segments.type_layouts, "TYPE_LAYOUTS", 32, row)?;
        Ok(TypeLayout {
            type_entity: word(&span, 4),
            detail: word(&span, 8),
            layout_sha256: word(&span, 12),
            structural_sha256: word(&span, 16),
        })
    }

    /// The mask groups of implementations of `size` bytes. Both tables keep
    /// them together, so each is read in one piece.
    pub(crate) fn mask_groups_of_size(&self, size: u32) -> Result<MaskGroups> {
        let segment = &self.segments.mask_groups;
        let first_of = |wanted: u64| {
            self.lower_bound(segment.row_count, |index| {
                let span = self.pages.read(segment, index * 32, 4)?;
                Ok(u64::from(word(&span, 0)).cmp(&wanted))
            })
        };
        let first = first_of(u64::from(size))?;
        let after = first_of(u64::from(size) + 1)?.max(first);
        let rows = self.pages.read(segment, first * 32, (after - first) * 32)?;
        let groups: Vec<MaskGroup> = rows
            .chunks_exact(32)
            .map(|row| MaskGroup {
                intervals_start: word(row, 4),
                intervals_count: word(row, 8),
                members_start: word(row, 12),
                members_count: word(row, 16),
                sampled: word(row, 20) != 0,
            })
            .collect();
        let first_interval = groups.first().map_or(0, |group| group.intervals_start);
        let after = groups.last().map_or(0, |group| {
            u64::from(group.intervals_start) + u64::from(group.intervals_count)
        });
        let count = after.saturating_sub(u64::from(first_interval));
        let rows = self.pages.read(
            &self.segments.mask_intervals,
            u64::from(first_interval) * 8,
            count * 8,
        )?;
        let intervals = rows
            .chunks_exact(8)
            .map(|row| (word(row, 0), word(row, 4)))
            .collect();
        Ok(MaskGroups {
            groups,
            intervals,
            first_interval,
        })
    }

    /// A member's sample as a big-endian number, its `DigestId` and its
    /// implementation row.
    fn mask_member(&self, index: u64) -> Result<(u64, u32, u32)> {
        let index = u32::try_from(index).map_err(|_| Fpk3Error::Overflow {
            what: "MASK_MEMBERS row",
        })?;
        let span = self.row(&self.segments.mask_members, "MASK_MEMBERS", 16, index)?;
        let sample = u64::from_be_bytes(dword(&span, 0).to_le_bytes());
        Ok((sample, word(&span, 8), word(&span, 12)))
    }

    /// The members of a group whose sample is `sample`, as a row range.
    /// Members are sorted by it.
    pub(crate) fn mask_members_like(
        &self,
        group: &MaskGroup,
        sample: [u8; 8],
    ) -> Result<std::ops::Range<u64>> {
        let sample = u64::from_be_bytes(sample);
        let start = u64::from(group.members_start);
        let count = u64::from(group.members_count);
        let first = self.lower_bound(count, |offset| {
            Ok(self.mask_member(start + offset)?.0.cmp(&sample))
        })?;
        let after = first
            + self.lower_bound(count - first, |offset| {
                Ok(match self.mask_member(start + first + offset)?.0 {
                    found if found == sample => Ordering::Less,
                    _ => Ordering::Greater,
                })
            })?;
        Ok(start + first..start + after)
    }

    /// The implementation rows in `members`, which share a sample, whose
    /// normalized digest is `digest`.
    pub(crate) fn mask_members_with(
        &self,
        members: std::ops::Range<u64>,
        digest: u32,
    ) -> Result<Vec<u32>> {
        let first = self.lower_bound(members.end - members.start, |offset| {
            Ok(self.mask_member(members.start + offset)?.1.cmp(&digest))
        })?;
        let mut rows = Vec::new();
        for index in members.start + first..members.end {
            let (_, member_digest, row) = self.mask_member(index)?;
            if member_digest != digest {
                break;
            }
            rows.push(row);
        }
        Ok(rows)
    }

    // ---- KEY_INDEX (11) ----

    /// The values stored under `key` in the named index, in value order.
    pub(crate) fn index_values(&self, name: &str, key: u32) -> Result<Vec<u32>> {
        let segment = self
            .indexes
            .iter()
            .find(|(index_name, _)| index_name == name)
            .map(|(_, segment)| segment)
            .ok_or_else(|| Fpk3Error::MissingSegment {
                segment: format!("KEY_INDEX {name}"),
            })?;
        let entry = |index: u64| -> Result<(u32, u32)> {
            let span = self.row(segment, "KEY_INDEX", 8, index as u32)?;
            Ok((word(&span, 0), word(&span, 4)))
        };
        let count = segment.row_count;
        let mut index = self.lower_bound(count, |index| Ok(entry(index)?.0.cmp(&key)))?;
        let mut values = Vec::new();
        while index < count {
            let (entry_key, value) = entry(index)?;
            if entry_key != key {
                break;
            }
            values.push(value);
            index += 1;
        }
        Ok(values)
    }

    // ---- PAYLOADS (12) ----

    /// The canonical JSON of an entity's payload; empty when it has none.
    pub(crate) fn payload(&self, entity: u32) -> Result<ReadSpan<'_>> {
        let Some(block) = present(self.entity(entity)?.payload_block) else {
            return Ok(ReadSpan::Borrowed(&[]));
        };
        let (first, count, raw) = self.payload_block(block)?;
        let invalid = || Fpk3Error::InvalidBlock {
            segment: "PAYLOADS",
            block: u64::from(block),
            detail: format!("does not hold the payload of entity {entity}"),
        };
        let slot = entity
            .checked_sub(first)
            .filter(|slot| *slot < count)
            .ok_or_else(invalid)?;
        // `count + 1` end offsets, then the payloads.
        let at = |item: u32| u64::from(item) * 4;
        let base = at(count) + 4;
        let bounds = to_range(at(slot), at(slot) + 8).and_then(|range| raw.get(range));
        let bounds = bounds.ok_or_else(invalid)?;
        let start = base + u64::from(word(bounds, 0));
        let end = base + u64::from(word(bounds, 4));
        match to_range(start, end) {
            Some(range) if range.start <= range.end && range.end <= raw.len() => Ok(
                ReadSpan::Pinned(PageSlice::new(raw, range.start, range.end)),
            ),
            _ => Err(invalid()),
        }
    }

    /// `(first entity, entity count, inflated bytes)` of a `PAYLOADS` block.
    fn payload_block(&self, block: u32) -> Result<(u32, u32, Arc<[u8]>)> {
        let segment = &self.segments.payloads;
        let count = self.payload_block_count;
        if u64::from(block) >= count {
            return Err(out_of_range("PAYLOADS", "block", block, count));
        }
        let entry = self.pages.read(segment, 8 + 32 * u64::from(block), 32)?;
        let (offset, stored_len, raw_len) = (dword(&entry, 0), word(&entry, 8), word(&entry, 12));
        let (first, entities) = (word(&entry, 16), word(&entry, 20));
        let cache = || {
            self.payload_blocks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        // A separate statement, so that the lock is released before inflating.
        let cached = cache().get(block);
        if let Some(raw) = cached {
            return Ok((first, entities, raw));
        }
        let limit = self.limits.max_payload_block_len;
        if u64::from(raw_len) > limit {
            return Err(Fpk3Error::LimitExceeded {
                what: "PAYLOADS block raw_len",
                value: u64::from(raw_len),
                limit,
            });
        }
        let stored = self.pages.read(segment, offset, u64::from(stored_len))?;
        let raw = inflate("PAYLOADS", &stored, raw_len as usize, u64::from(block))?;
        let raw: Arc<[u8]> = Arc::from(raw);
        cache().insert(block, Arc::clone(&raw));
        Ok((first, entities, raw))
    }
}

fn to_range(start: u64, end: u64) -> Option<std::ops::Range<usize>> {
    Some(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk3::deep::container::sha256;

    #[test]
    fn hex_is_the_inverse_of_parsing() {
        let digest = std::array::from_fn(|index| index as u8 * 8 + index as u8 % 8);
        let text = hex(&digest);
        assert!(text.starts_with("0009121b"), "{text}");
        assert_eq!(parse_digest_hex(&text), Some(digest));
    }

    /// Search a sorted table and count the rows read.
    fn search(rows: &[[u8; 32]], key: &[u8; 32]) -> (Option<u32>, usize) {
        let mut reads = 0;
        let found = search_digests(
            rows.len() as u64,
            key,
            |row| {
                reads += 1;
                Ok((digest_head(&rows[row as usize]), row))
            },
            |id| Ok(rows[id as usize]),
        )
        .unwrap();
        (found, reads)
    }

    fn sorted(mut rows: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        rows.sort_unstable();
        rows.dedup();
        rows
    }

    #[test]
    fn digest_search_finds_every_row_and_no_other_digest() {
        for count in [0_u32, 1, 2, 3, 10, 1000] {
            let rows = sorted((0..count).map(|n| sha256(&n.to_le_bytes())).collect());
            for (index, row) in rows.iter().enumerate() {
                assert_eq!(search(&rows, row).0, Some(index as u32));
            }
            for missing in 0..100_u32 {
                assert_eq!(search(&rows, &sha256(&(!missing).to_le_bytes())).0, None);
            }
            assert_eq!(search(&rows, &[0; 32]).0, None);
            assert_eq!(search(&rows, &[0xff; 32]).0, None);
        }
    }

    #[test]
    fn digest_search_reads_few_rows_of_a_uniform_table() {
        let rows = sorted((0..100_000_u32).map(|n| sha256(&n.to_le_bytes())).collect());
        let reads: usize = rows
            .iter()
            .step_by(97)
            .map(|row| search(&rows, row).1)
            .sum();
        let mean = reads as f64 / rows.iter().step_by(97).count() as f64;
        assert!(mean < 8.0, "{mean} rows per lookup; bisection needs 17");
    }

    #[test]
    fn digest_search_stays_logarithmic_on_a_skewed_table() {
        // Digests an attacker could craft: all share one long prefix except
        // the last, which pulls every interpolated guess to the front.
        let mut rows: Vec<[u8; 32]> = (0..100_000_u32)
            .map(|n| {
                let mut row = [0; 32];
                row[28..].copy_from_slice(&n.to_be_bytes());
                row
            })
            .collect();
        rows.push([0xff; 32]);
        for index in (0..rows.len()).step_by(991) {
            let (found, reads) = search(&rows, &rows[index]);
            assert_eq!(found, Some(index as u32));
            assert!(reads <= 40, "{reads} rows read");
        }
    }
}
