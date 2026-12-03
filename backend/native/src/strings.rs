//! Printable runs for the strings analyzer (`app/analysis/strings.py`).
//!
//! Each scanner reproduces, byte for byte, what Python's `re.finditer` returns
//! for the pattern named in its doc comment. Every pattern is a repetition of
//! units whose first byte decides the unit, so the regex never backtracks into
//! a different alternative and a single forward pass gives the same matches.

/// For each byte: 1 if printable on its own, 2 to 4 if it leads a UTF-8 sequence of that length, else 0.
const UNIT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut c = 0usize;
    while c < 256 {
        t[c] = match c as u8 {
            b'\t' | 0x20..=0x7e => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 0,
        };
        c += 1;
    }
    t
};

/// Length of the unit at `j` for `[\x20-\x7e\t] | UTF-8 2/3/4-byte sequence`, or 0.
#[inline(always)]
fn narrow_unit(b: &[u8], j: usize) -> usize {
    let unit = UNIT[b[j] as usize] as usize;
    if unit <= 1 {
        return unit;
    }
    match b.get(j + 1..j + unit) {
        Some(tail) if tail.iter().all(|&x| x & 0xc0 == 0x80) => unit,
        _ => 0,
    }
}

/// Matches of `(?:[\x20-\x7e\t]|<UTF-8 multi-byte>){min,}` that start in `[from, stop)`.
///
/// Returns `(start, end, ascii)` for each run and the position to resume from,
/// so a large buffer can be scanned in slices with the same result as one pass.
pub fn narrow_runs(b: &[u8], min: usize, from: usize, stop: usize) -> (Vec<(usize, usize, bool)>, usize) {
    let min = min.max(1);
    let stop = stop.min(b.len());
    let mut out = Vec::new();
    let mut i = from;
    while i < stop {
        let start = i;
        let mut j = i;
        let mut count = 0usize;
        let mut ascii = true;
        while j < b.len() {
            let unit = narrow_unit(b, j);
            if unit == 0 {
                break;
            }
            ascii &= unit == 1;
            j += unit;
            count += 1;
        }
        if count >= min {
            out.push((start, j, ascii));
        }
        // Every position inside [start, j) is a unit boundary or a continuation byte,
        // so no match can start there; the unit at j failed, so j itself starts nothing.
        i = if count == 0 { i + 1 } else { j + 1 };
    }
    (out, i)
}

#[inline]
fn wide_char(c: u8) -> bool {
    c == b'\t' || (0x20..=0x7e).contains(&c) || c >= 0xa0
}

/// Matches of `(?:[\x20-\x7e\t\xa0-\xff]\x00){min,}` (little-endian) or
/// `(?:\x00[\x20-\x7e\t\xa0-\xff]){min,}` (big-endian), before any adjustment.
pub fn utf16_runs(b: &[u8], min: usize, little: bool) -> Vec<(usize, usize)> {
    let min = min.max(1);
    let n = b.len();
    let pair = |j: usize| {
        j + 1 < n
            && if little {
                wide_char(b[j]) && b[j + 1] == 0
            } else {
                b[j] == 0 && wide_char(b[j + 1])
            }
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < n {
        // Fast skip: a little-endian pair needs a zero at i+1, a big-endian one at i.
        let zero_at = if little { i + 1 } else { i };
        if b[zero_at] != 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut count = 0usize;
        while pair(j) {
            j += 2;
            count += 1;
        }
        if count >= min {
            out.push((i, j));
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_basic() {
        let (runs, next) = narrow_runs(b"\x00abcd\x00ab\x00caf\xc3\xa9!\x01", 4, 0, 100);
        assert_eq!(runs, vec![(1, 5, true), (9, 15, false)]);
        assert_eq!(next, 16);
    }

    #[test]
    fn narrow_bad_utf8_splits() {
        // \xc2 followed by \xc2\xa9: the first \xc2 is not a unit, the second is.
        let (runs, _) = narrow_runs(b"ab\xc2\xc2\xa9xyz", 4, 0, 100);
        assert_eq!(runs, vec![(3, 8, false)]);
    }

    #[test]
    fn narrow_slices_match_one_pass() {
        let data: Vec<u8> = (0..20000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let (all, _) = narrow_runs(&data, 4, 0, data.len());
        let mut pieces = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let (r, next) = narrow_runs(&data, 4, pos, pos + 777);
            pieces.extend(r);
            pos = next.max(pos + 777);
        }
        assert_eq!(all, pieces);
    }

    #[test]
    fn utf16_both_orders() {
        let le = b"x\x00w\x00i\x00d\x00e\x00\x01";
        assert_eq!(utf16_runs(le, 4, true), vec![(0, 10)]);
        assert_eq!(utf16_runs(le, 4, false), vec![(1, 9)]);
    }
}
