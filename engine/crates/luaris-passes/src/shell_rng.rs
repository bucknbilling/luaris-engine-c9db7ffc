//! Exact Rust counterpart of the TypeScript shell generator's xorshift64* PRNG.
//!
//! Core transforms intentionally use the independent SplitMix generator in
//! `rng.rs`.  Post-core shell generators use this implementation so a build
//! seed has stable, reproducible meaning while those generators move to Rust.

pub(crate) struct ShellRng {
    state: u64,
}

impl ShellRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    pub(crate) fn next_u32(&mut self) -> u32 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x.wrapping_shl(25);
        x ^= x >> 27;
        self.state = x;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }

    pub(crate) fn pick(&mut self, exclusive: usize) -> usize {
        assert!(exclusive > 0, "random selection requires a non-empty range");
        self.next_u32() as usize % exclusive
    }

    pub(crate) fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let other = self.pick(index + 1);
            values.swap(index, other);
        }
    }
}

pub(crate) fn base36(mut value: u32) -> String {
    if value == 0 {
        return "0".to_owned();
    }
    let mut reversed = Vec::new();
    while value > 0 {
        let digit = value % 36;
        reversed.push(if digit < 10 {
            (b'0' + digit as u8) as char
        } else {
            (b'a' + (digit - 10) as u8) as char
        });
        value /= 36;
    }
    reversed.into_iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_typescript_xorshift_sequence() {
        let mut rng = ShellRng::new(1);
        // Generated once from core/seed.ts and fixed here as a cross-language
        // compatibility vector.
        assert_eq!(rng.next_u32(), 1_206_177_355);
        assert_eq!(rng.next_u32(), 2_882_512_552);
        assert_eq!(rng.next_u32(), 3_117_485_455);
    }

    #[test]
    fn zero_seed_uses_the_documented_nonzero_state() {
        let mut zero = ShellRng::new(0);
        let mut one = ShellRng::new(1);
        assert_eq!(zero.next_u32(), one.next_u32());
    }

    #[test]
    fn renders_base36_without_allocation_tricks() {
        assert_eq!(base36(0), "0");
        assert_eq!(base36(35), "z");
        assert_eq!(base36(36), "10");
        assert_eq!(base36(u32::MAX), "1z141z3");
    }
}
