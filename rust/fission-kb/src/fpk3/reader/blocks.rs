//! A bounded cache of inflated `PAYLOADS` blocks.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

struct Entry {
    bytes: Arc<[u8]>,
    /// Read since eviction last considered it.
    used: bool,
}

/// Inflated blocks by number, at most `budget` bytes of them.
///
/// Eviction is second-chance: the oldest block goes unless it was read
/// again since, in which case it is queued once more.
pub(super) struct BlockCache {
    budget: usize,
    held: usize,
    entries: HashMap<u32, Entry>,
    queue: VecDeque<u32>,
}

impl BlockCache {
    pub(super) fn new(budget: u64) -> Self {
        Self {
            budget: usize::try_from(budget).unwrap_or(usize::MAX),
            held: 0,
            entries: HashMap::new(),
            queue: VecDeque::new(),
        }
    }

    pub(super) fn get(&mut self, block: u32) -> Option<Arc<[u8]>> {
        let entry = self.entries.get_mut(&block)?;
        entry.used = true;
        Some(Arc::clone(&entry.bytes))
    }

    /// A block larger than the whole budget is not kept.
    pub(super) fn insert(&mut self, block: u32, bytes: Arc<[u8]>) {
        // Another thread may have inflated the same block first.
        if bytes.len() > self.budget || self.entries.contains_key(&block) {
            return;
        }
        while self.held > self.budget - bytes.len() {
            let Some(oldest) = self.queue.pop_front() else {
                break;
            };
            match self.entries.get_mut(&oldest) {
                Some(entry) if entry.used => {
                    entry.used = false;
                    self.queue.push_back(oldest);
                }
                _ => {
                    if let Some(entry) = self.entries.remove(&oldest) {
                        self.held -= entry.bytes.len();
                    }
                }
            }
        }
        self.held += bytes.len();
        self.queue.push_back(block);
        self.entries.insert(block, Entry { bytes, used: false });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(len: usize, fill: u8) -> Arc<[u8]> {
        Arc::from(vec![fill; len])
    }

    #[test]
    fn a_block_that_was_read_again_outlives_one_that_was_not() {
        let mut cache = BlockCache::new(20);
        cache.insert(1, block(10, 1));
        cache.insert(2, block(10, 2));
        assert!(cache.get(1).is_some());
        cache.insert(3, block(10, 3));
        assert!(cache.get(2).is_none());
        assert_eq!(cache.get(1).unwrap()[0], 1);
        assert_eq!(cache.get(3).unwrap()[0], 3);
    }

    #[test]
    fn the_cache_never_holds_more_bytes_than_its_budget() {
        let mut cache = BlockCache::new(100);
        for number in 0..200_u32 {
            cache.insert(number, block(1 + number as usize % 60, 0));
            cache.insert(number, block(1 + number as usize % 60, 0));
            if number % 3 == 0 {
                cache.get(number);
            }
            let held: usize = cache.entries.values().map(|entry| entry.bytes.len()).sum();
            assert_eq!(held, cache.held);
            assert_eq!(cache.queue.len(), cache.entries.len());
            assert!(held <= 100);
        }
    }

    #[test]
    fn a_block_over_the_budget_is_not_kept_and_evicts_nothing() {
        let mut cache = BlockCache::new(10);
        cache.insert(1, block(10, 1));
        cache.insert(2, block(11, 2));
        assert!(cache.get(1).is_some());
        assert!(cache.get(2).is_none());
        let mut disabled = BlockCache::new(0);
        disabled.insert(1, block(1, 1));
        assert!(disabled.get(1).is_none());
    }
}
