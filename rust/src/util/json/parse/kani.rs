// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Proofs for the reader in parse.rs.

use super::super::model::utf8_width as model_width;
use super::Cursor;
use crate::errno::EINVAL;

fn digit(n: u16, upper: bool) -> u8 {
    let d = (n & 15) as u8;
    if d < 10 {
        b'0' + d
    } else if upper {
        b'A' + d - 10
    } else {
        b'a' + d - 10
    }
}

fn spell(cu: u16, upper: [bool; 4]) -> [u8; 6] {
    [
        b'\\',
        b'u',
        digit(cu >> 12, upper[0]),
        digit(cu >> 8, upper[1]),
        digit(cu >> 4, upper[2]),
        digit(cu, upper[3]),
    ]
}

// ECMA-404 code points encoded by Table 3-6, independently of the
// reader's char::encode_utf8 call. Every caller supplies a scalar.
fn encode_scalar(cp: u32, out: &mut [u8; 8], len: &mut usize) {
    let bytes: [u8; 4];
    let n: usize;
    if cp < 0x80 {
        bytes = [cp as u8, 0, 0, 0];
        n = 1;
    } else if cp < 0x800 {
        bytes = [0xc0 | (cp >> 6) as u8, 0x80 | (cp & 0x3f) as u8, 0, 0];
        n = 2;
    } else if cp < 0x10000 {
        bytes = [
            0xe0 | (cp >> 12) as u8,
            0x80 | ((cp >> 6) & 0x3f) as u8,
            0x80 | (cp & 0x3f) as u8,
            0,
        ];
        n = 3;
    } else {
        bytes = [
            0xf0 | (cp >> 18) as u8,
            0x80 | ((cp >> 12) & 0x3f) as u8,
            0x80 | ((cp >> 6) & 0x3f) as u8,
            0x80 | (cp & 0x3f) as u8,
        ];
        n = 4;
    }
    out[*len..*len + n].copy_from_slice(&bytes[..n]);
    *len += n;
}

fn ordinary(cu: u16) -> bool {
    cu != 0 && !(0xd800..=0xdfff).contains(&cu)
}

// Port of main's util/json.c parse_string(), as carried in ec53570a8.
// The independent model follows the json-escape.c Table 3-6 contract:
// all 16-bit code-unit pairs, with each hex digit's case independent,
// lone surrogates. No input-domain assumption removes invalid pairs.
#[kani::proof]
#[kani::unwind(18)]
fn json_escape_two_code_units() {
    let hi: u16 = kani::any();
    let lo: u16 = kani::any();
    let upper_hi: [bool; 4] = kani::any();
    let upper_lo: [bool; 4] = kani::any();
    let mut text = [0u8; 14];
    text[0] = b'"';
    text[1..7].copy_from_slice(&spell(hi, upper_hi));
    text[7..13].copy_from_slice(&spell(lo, upper_lo));
    text[13] = b'"';

    let mut dst = [0xa5u8; 8];
    let mut cur = Cursor {
        data: &text,
        pos: 0,
    };
    let got = cur.string(Some(&mut dst));
    let pair = (0xd800..=0xdbff).contains(&hi) && (0xdc00..=0xdfff).contains(&lo);
    let valid = pair || (ordinary(hi) && ordinary(lo));
    if !valid {
        assert_eq!(got, Err(-EINVAL));
        kani::cover!(hi == 0);
        kani::cover!((0xd800..=0xdbff).contains(&hi) && !pair);
        kani::cover!((0xdc00..=0xdfff).contains(&hi));
        kani::cover!(ordinary(hi) && lo == 0);
        return;
    }

    let mut want = [0u8; 8];
    let mut len = 0;
    if pair {
        let cp = 0x10000 + ((u32::from(hi) - 0xd800) << 10) + u32::from(lo) - 0xdc00;
        encode_scalar(cp, &mut want, &mut len);
    } else {
        encode_scalar(u32::from(hi), &mut want, &mut len);
        encode_scalar(u32::from(lo), &mut want, &mut len);
    }
    assert_eq!(got, Ok(len));
    assert_eq!(cur.pos, text.len());
    assert_eq!(&dst[..len], &want[..len]);
    assert_eq!(dst[len], 0);
    kani::cover!(pair);
    kani::cover!(pair && upper_hi[0] != upper_hi[1] && (hi & 0x0f00) >= 0x0a00);
    kani::cover!(ordinary(hi) && ordinary(lo));
}

// The parser's UTF-8 width helper agrees with Table 3-7 on every
// possible first four bytes and every available length. This allows
// the parser proof to replace core::str validation with the table.
#[kani::proof]
#[kani::unwind(6)]
fn json_utf8_width_table() {
    let bytes: [u8; 5] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len <= 5);
    let s = &bytes[..usize::from(len)];
    assert_eq!(super::super::utf8_width(s), model_width(s));
}

// Port of main's json-roundtrip.c at its four-byte input bound.
// The strict writer may reject malformed UTF-8 and NUL. Every input
// it accepts must be decoded whole into the same bytes.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(super::super::utf8_width, model_width)]
fn json_roundtrip_len_4() {
    let input: [u8; 4] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len <= 4);
    let n = usize::from(len);
    let mut encoded = [0; 27];
    let mut writer = super::super::emit::JsonEmit::fixed(&mut encoded);
    writer.str_value(&input[..n]);
    if writer.err() != 0 {
        kani::cover!(writer.err() != 0);
        return;
    }
    let mut decoded = [0xa5; 5];
    let output = writer.output();
    let mut cur = Cursor {
        data: output,
        pos: 0,
    };
    assert_eq!(cur.string(Some(&mut decoded[..n + 1])), Ok(n));
    assert_eq!(cur.pos, output.len());
    assert_eq!(&decoded[..n], &input[..n]);
    assert_eq!(decoded[n], 0);
    kani::cover!(n > 0);
}
