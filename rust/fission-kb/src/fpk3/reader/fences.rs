//! The strings that every `STRINGS` search compares first.
//!
//! A binary search always starts with the same few strings. Keeping them in
//! memory once they have been read saves more than half of the reads of a
//! repeated search.

use std::cmp::Ordering;
use std::sync::OnceLock;

/// Bisection steps answered from memory once they have been taken.
const LEVELS: u32 = 10;
/// Bytes kept of each string. Longer strings are read when a key agrees
/// with all of them.
const KEPT_BYTES: usize = 64;

struct Fence {
    start: Box<[u8]>,
    whole: bool,
}

/// The first levels of the implicit tree a binary search walks. Node 1 is
/// the root, and node `n` has the children `2n` and `2n + 1`.
pub(super) struct Fences(Box<[OnceLock<Fence>]>);

impl Fences {
    pub(super) fn new() -> Self {
        Self((0..1_usize << LEVELS).map(|_| OnceLock::new()).collect())
    }

    /// How the string at `node` compares with `key`, if that is known
    /// without reading it.
    pub(super) fn compare(&self, node: usize, key: &[u8]) -> Option<Ordering> {
        let fence = self.0.get(node)?.get()?;
        if fence.whole {
            return Some((*fence.start).cmp(key));
        }
        let key = key.get(..KEPT_BYTES).unwrap_or(key);
        Some((*fence.start).cmp(key)).filter(|order| order.is_ne())
    }

    pub(super) fn keep(&self, node: usize, string: &[u8]) {
        if let Some(slot) = self.0.get(node) {
            slot.get_or_init(|| Fence {
                start: string.get(..KEPT_BYTES).unwrap_or(string).into(),
                whole: string.len() <= KEPT_BYTES,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fence_answers_only_what_its_bytes_decide() {
        let long = [b'm'; KEPT_BYTES + 1];
        let fences = Fences::new();
        assert_eq!(fences.compare(1, b"m"), None);
        fences.keep(1, &long);
        fences.keep(2, b"mm");

        for (node, string) in [(1, &long[..]), (2, b"mm")] {
            for key in [&b""[..], b"a", b"m", b"mm", b"mmm", b"n"] {
                assert_eq!(fences.compare(node, key), Some(string.cmp(key)), "{key:?}");
            }
        }
        // These differ from the long string only after the kept bytes.
        for key in [&long[..], &long[..KEPT_BYTES], &[&long[..], b"m"].concat()] {
            assert_eq!(fences.compare(1, key), None);
        }
    }

    #[test]
    fn nodes_below_the_kept_levels_are_not_stored() {
        let fences = Fences::new();
        fences.keep(1 << LEVELS, b"m");
        assert_eq!(fences.compare(1 << LEVELS, b"m"), None);
        assert_eq!(fences.compare(usize::MAX, b"m"), None);
    }
}
