//! The part of Python's `random.Random` that the measurements used, so that
//! a seed still picks the archives and functions it picked before: the
//! MT19937 generator seeded with an integer, `shuffle` and `sample`.

use std::collections::HashSet;

const STATE: usize = 624;
const SHIFT: usize = 397;

/// A generator seeded as `random.Random(seed)` is.
pub(super) struct Random {
    state: [u32; STATE],
    next: usize,
}

impl Random {
    /// Python seeds with the 32-bit words of the absolute value.
    pub(super) fn new(seed: i64) -> Self {
        let seed = seed.unsigned_abs();
        let low = seed as u32;
        let high = (seed >> 32) as u32;
        let key: &[u32] = if high == 0 { &[low] } else { &[low, high] };

        let mut state = [0; STATE];
        state[0] = 19_650_218;
        for index in 1..STATE {
            state[index] = mixed(state[index - 1], 1_812_433_253).wrapping_add(index as u32);
        }
        let mut index = 1;
        let advance = |state: &mut [u32; STATE], at: &mut usize| {
            *at += 1;
            if *at == STATE {
                state[0] = state[STATE - 1];
                *at = 1;
            }
        };
        for step in 0..STATE.max(key.len()) {
            let word = step % key.len();
            state[index] = (state[index] ^ mixed(state[index - 1], 1_664_525))
                .wrapping_add(key[word])
                .wrapping_add(word as u32);
            advance(&mut state, &mut index);
        }
        for _ in 0..STATE - 1 {
            state[index] =
                (state[index] ^ mixed(state[index - 1], 1_566_083_941)).wrapping_sub(index as u32);
            advance(&mut state, &mut index);
        }
        state[0] = 0x8000_0000;
        Self { state, next: STATE }
    }

    fn word(&mut self) -> u32 {
        if self.next == STATE {
            for index in 0..STATE {
                let joined = (self.state[index] & 0x8000_0000)
                    | (self.state[(index + 1) % STATE] & 0x7fff_ffff);
                let twist = if joined & 1 == 0 { 0 } else { 0x9908_b0df };
                self.state[index] = self.state[(index + SHIFT) % STATE] ^ (joined >> 1) ^ twist;
            }
            self.next = 0;
        }
        let mut word = self.state[self.next];
        self.next += 1;
        word ^= word >> 11;
        word ^= (word << 7) & 0x9d2c_5680;
        word ^= (word << 15) & 0xefc6_0000;
        word ^ (word >> 18)
    }

    /// `getrandbits` of 1 to 32 bits.
    fn bits(&mut self, count: u32) -> u32 {
        self.word() >> (32 - count)
    }

    /// A number below `bound`, which is at least 1.
    fn below(&mut self, bound: usize) -> usize {
        // A population is a list of files or functions in memory.
        let bound = u32::try_from(bound).unwrap_or(u32::MAX);
        let count = u32::BITS - bound.leading_zeros();
        loop {
            let found = self.bits(count);
            if found < bound {
                return found as usize;
            }
        }
    }

    pub(super) fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let chosen = self.below(last + 1);
            items.swap(last, chosen);
        }
    }

    /// `sample(range(population), count)`; `count` is at most `population`.
    pub(super) fn sample(&mut self, population: usize, count: usize) -> Vec<usize> {
        // Python keeps a pool when that is smaller than a set of the chosen.
        let mut pooled = 21;
        if count > 5 {
            let mut power = 1;
            while power < 3 * count {
                power *= 4;
            }
            pooled += power;
        }
        if population <= pooled {
            let mut pool: Vec<usize> = (0..population).collect();
            (0..count)
                .map(|taken| {
                    let index = self.below(population - taken);
                    let chosen = pool[index];
                    pool[index] = pool[population - taken - 1];
                    chosen
                })
                .collect()
        } else {
            let mut seen = HashSet::new();
            (0..count)
                .map(|_| loop {
                    let chosen = self.below(population);
                    if seen.insert(chosen) {
                        break chosen;
                    }
                })
                .collect()
        }
    }
}

/// The recurrence of the two seeding passes.
fn mixed(previous: u32, factor: u32) -> u32 {
    (previous ^ (previous >> 30)).wrapping_mul(factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every expected value was printed by CPython.
    #[test]
    fn the_bits_are_those_of_the_python_generator() {
        let mut random = Random::new(1);
        assert_eq!(
            [(); 4].map(|()| random.bits(32)),
            [577090037, 2444712010, 3639700191, 3445702192]
        );
        let mut random = Random::new(20260101);
        assert_eq!([(); 6].map(|()| random.bits(5)), [1, 0, 9, 30, 0, 3]);
        assert_eq!(Random::new(0).bits(32), 3626764237);
        // A seed of more than one word, and the sign is ignored.
        assert_eq!(Random::new((1 << 40) + 3).bits(32), 943978446);
        assert_eq!(Random::new(-1).bits(32), 577090037);
    }

    #[test]
    fn shuffles_like_python() {
        for (seed, expected) in [
            (1, [7, 11, 0, 8, 5, 6, 3, 10, 4, 1, 9, 2]),
            (7, [7, 11, 3, 10, 8, 4, 9, 1, 0, 6, 2, 5]),
        ] {
            let mut items: [usize; 12] = std::array::from_fn(|index| index);
            Random::new(seed).shuffle(&mut items);
            assert_eq!(items, expected);
        }
    }

    #[test]
    fn samples_like_python() {
        let sample = |population, count| Random::new(1).sample(population, count);
        assert_eq!(sample(20, 6), [4, 18, 2, 8, 3, 7]);
        assert_eq!(sample(1000, 6), [137, 582, 867, 821, 782, 64]);
        // Around the size where Python changes its method.
        assert_eq!(sample(21, 5), [4, 18, 2, 8, 3]);
        assert_eq!(sample(22, 5), [4, 18, 2, 8, 3]);
        for (population, first, last, sum) in [
            (
                20145,
                [4402, 18651, 2067, 8358, 3863],
                [9264, 486, 4946, 3241, 1302],
                30_611_074,
            ),
            (
                15816,
                [2201, 9325, 13884, 13144, 12513],
                [3028, 3577, 3684, 2892, 4983],
                23_806_796,
            ),
        ] {
            let chosen = sample(population, 3000);
            assert_eq!(chosen.len(), 3000);
            assert_eq!(chosen[..5], first);
            assert_eq!(chosen[2995..], last);
            assert_eq!(chosen.iter().sum::<usize>(), sum);
        }
    }
}
