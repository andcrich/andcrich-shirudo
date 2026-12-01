// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Row-by-row reference for Unicode Table 3-7. This does not call the
// production utf8_width(), which delegates to Rust's UTF-8 validator.
pub(super) fn utf8_width(s: &[u8]) -> usize {
    let in_cont = |i: usize| s.get(i).is_some_and(|c| (0x80..=0xbf).contains(c));
    let Some(&a) = s.first() else { return 0 };
    if a <= 0x7f {
        return 1;
    }
    if (0xc2..=0xdf).contains(&a) && in_cont(1) {
        return 2;
    }
    if in_cont(2)
        && match a {
            0xe0 => s.get(1).is_some_and(|c| (0xa0..=0xbf).contains(c)),
            0xe1..=0xec | 0xee..=0xef => in_cont(1),
            0xed => s.get(1).is_some_and(|c| (0x80..=0x9f).contains(c)),
            _ => false,
        }
    {
        return 3;
    }
    if in_cont(2)
        && in_cont(3)
        && match a {
            0xf0 => s.get(1).is_some_and(|c| (0x90..=0xbf).contains(c)),
            0xf1..=0xf3 => in_cont(1),
            0xf4 => s.get(1).is_some_and(|c| (0x80..=0x8f).contains(c)),
            _ => false,
        }
    {
        return 4;
    }
    0
}
