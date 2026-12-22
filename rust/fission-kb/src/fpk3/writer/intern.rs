//! Interned byte strings with dense `u32` ids.

use std::hash::{BuildHasher, RandomState};

use super::{invalid, WriteError};

/// No id. Ids stay below [`LIMIT`], so callers can use the largest values as
/// markers.
const VACANT: u32 = u32::MAX;
const LIMIT: usize = u32::MAX as usize - 1;

/// Distinct byte strings in the order they were first seen.
///
/// The bytes are kept in one allocation and the hash table holds only ids,
/// because an image can have tens of millions of digests.
pub(super) struct Interner {
    /// Length of every item, or 0 if `ends` records where each one stops.
    width: usize,
    bytes: Vec<u8>,
    ends: Vec<usize>,
    len: usize,
    /// Open addressing with linear probing; the length is a power of two.
    table: Vec<u32>,
    hasher: RandomState,
}

impl Interner {
    /// Items of any length.
    pub fn new() -> Self {
        Self::with_width(0)
    }

    /// Items of exactly `width` bytes.
    pub fn with_width(width: usize) -> Self {
        Self {
            width,
            bytes: Vec::new(),
            ends: Vec::new(),
            len: 0,
            table: vec![VACANT; 16],
            hasher: RandomState::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn get(&self, id: u32) -> &[u8] {
        let id = id as usize;
        if self.width > 0 {
            return &self.bytes[id * self.width..(id + 1) * self.width];
        }
        let start = if id == 0 { 0 } else { self.ends[id - 1] };
        &self.bytes[start..self.ends[id]]
    }

    /// The slot that holds `item`, or the vacant one where it belongs.
    fn slot(&self, item: &[u8]) -> usize {
        let mask = self.table.len() - 1;
        let mut slot = self.hasher.hash_one(item) as usize & mask;
        loop {
            let id = self.table[slot];
            if id == VACANT || self.get(id) == item {
                return slot;
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn find(&self, item: &[u8]) -> Option<u32> {
        Some(self.table[self.slot(item)]).filter(|id| *id != VACANT)
    }

    pub fn intern(&mut self, item: &[u8]) -> Result<u32, WriteError> {
        debug_assert!(self.width == 0 || self.width == item.len());
        let mut slot = self.slot(item);
        if self.table[slot] != VACANT {
            return Ok(self.table[slot]);
        }
        if self.len >= LIMIT {
            return Err(invalid("a pool exceeds the u32 index space"));
        }
        if (self.len + 1) * 4 > self.table.len() * 3 {
            self.grow();
            slot = self.slot(item);
        }
        let id = self.len as u32;
        self.bytes.extend_from_slice(item);
        if self.width == 0 {
            self.ends.push(self.bytes.len());
        }
        self.len += 1;
        self.table[slot] = id;
        Ok(id)
    }

    fn grow(&mut self) {
        let size = self.table.len() * 2;
        self.table = Vec::new();
        self.table = vec![VACANT; size];
        for id in 0..self.len as u32 {
            // Every item is distinct, so only a vacant slot can match.
            let mut slot = self.hasher.hash_one(self.get(id)) as usize & (size - 1);
            while self.table[slot] != VACANT {
                slot = (slot + 1) & (size - 1);
            }
            self.table[slot] = id;
        }
    }

    /// Release the hash table once nothing more is looked up.
    pub fn freeze(&mut self) {
        self.table = Vec::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_items_share_an_id_across_growth() {
        let mut pool = Interner::new();
        let items: Vec<String> = (0..1000).map(|index| format!("item {index}")).collect();
        for (index, item) in items.iter().enumerate() {
            assert_eq!(pool.find(item.as_bytes()), None);
            assert_eq!(pool.intern(item.as_bytes()).unwrap(), index as u32);
        }
        for (index, item) in items.iter().enumerate() {
            assert_eq!(pool.intern(item.as_bytes()).unwrap(), index as u32);
            assert_eq!(pool.get(index as u32), item.as_bytes());
        }
        assert_eq!(pool.len(), 1000);
    }

    #[test]
    fn an_empty_item_is_an_item() {
        let mut pool = Interner::new();
        let empty = pool.intern(b"").unwrap();
        let other = pool.intern(b"a").unwrap();
        assert_ne!(empty, other);
        assert_eq!(pool.get(empty), b"");
        assert_eq!(pool.find(b""), Some(empty));
    }

    #[test]
    fn items_of_a_fixed_width_need_no_ends() {
        let mut pool = Interner::with_width(4);
        for value in 0..100_u32 {
            pool.intern(&value.to_le_bytes()).unwrap();
        }
        assert!(pool.ends.is_empty());
        assert_eq!(pool.get(99), 99_u32.to_le_bytes());
    }
}
