//! Content-defined chunking candidates for the binary diff (`app/compare/binary.py`).
//!
//! The hash of the window ending at byte `e` is
//! `sum(T[data[k]] * M^(e-k) for k in e-W+1..=e)` modulo 2^64, the same value the
//! NumPy prefix-sum code computes. Here it is rolled forward one byte at a time.

pub fn candidates(data: &[u8], first_end: usize, table: &[u64; 256], mult: u64, window: usize, shift: u32) -> Vec<i64> {
    let mut out = Vec::new();
    if data.len() < window || window == 0 {
        return out;
    }
    let first_end = first_end.max(window - 1);
    let mut drop = 1u64; // M^W
    for _ in 0..window {
        drop = drop.wrapping_mul(mult);
    }
    let mut h = 0u64;
    for (e, &byte) in data.iter().enumerate() {
        h = h.wrapping_mul(mult).wrapping_add(table[byte as usize]);
        if e >= window {
            h = h.wrapping_sub(table[data[e - window] as usize].wrapping_mul(drop));
        }
        if e >= first_end && (h >> shift) == 0 {
            out.push(e as i64);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(data: &[u8], e: usize, table: &[u64; 256], mult: u64, window: usize) -> u64 {
        let mut h = 0u64;
        for k in (e + 1 - window)..=e {
            let mut p = 1u64;
            for _ in 0..(e - k) {
                p = p.wrapping_mul(mult);
            }
            h = h.wrapping_add(table[data[k] as usize].wrapping_mul(p));
        }
        h
    }

    #[test]
    fn rolling_matches_direct() {
        let mut table = [0u64; 256];
        for (i, t) in table.iter_mut().enumerate() {
            *t = (i as u64 + 1).wrapping_mul(0x9E3779B97F4A7C15).rotate_left(17);
        }
        let data: Vec<u8> = (0..500u32).map(|i| (i * 31 % 251) as u8).collect();
        let mult = 0x9E3779B97F4A7C15u64;
        // shift 63: about half the windows qualify, so both outcomes are checked many times.
        let all = candidates(&data, 0, &table, mult, 48, 63);
        for e in 47..data.len() {
            let want = direct(&data, e, &table, mult, 48) >> 63 == 0;
            assert_eq!(all.contains(&(e as i64)), want, "end {e}");
        }
    }
}
