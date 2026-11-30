// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    decode, decode_max, decode_pair, decode_sha256_digest, encode, encode_into, is_lower_hex,
    nibble,
};
use crate::util::attest::{name_digest_eligible, parse_name_digest};

// Shirudo.Hex.encodeByte in Hex.lean uses the high and low nibbles;
// this arithmetic spelling is independent of the production table.
fn model_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + nibble - 10
    }
}

#[kani::proof]
fn hex_roundtrip() {
    let bytes: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let mut digits = [0u8; 8];
    encode_into(&bytes[..len], &mut digits[..2 * len]);

    for i in 0..len {
        assert_eq!(digits[2 * i], model_digit(bytes[i] >> 4));
        assert_eq!(digits[2 * i + 1], model_digit(bytes[i] & 0x0f));
    }
    let mut decoded = [0u8; 4];
    assert_eq!(decode(&digits[..2 * len], &mut decoded[..len]), Ok(()));
    assert_eq!(&decoded[..len], &bytes[..len]);
}

// The ordered digits and case rule come from `table` and `nibble` in
// testing/proofs/lean4/Shirudo/Hex.lean. Compute table positions at
// compile time so Kani need not unfold a search for each digest digit.
const fn digit_values() -> [u8; 256] {
    let mut values = [u8::MAX; 256];
    let digits = *b"0123456789abcdef";
    let mut position = 0;
    while position < digits.len() {
        values[digits[position] as usize] = position as u8;
        position += 1;
    }
    values
}

const DIGIT_VALUES: [u8; 256] = digit_values();

pub(crate) fn model_value(c: u8) -> Option<u8> {
    let value = DIGIT_VALUES[usize::from(c.to_ascii_lowercase())];
    (value != u8::MAX).then_some(value)
}

#[kani::proof_for_contract(nibble)]
fn hex_nibble_contract() {
    let c: u8 = kani::any();
    nibble(c);
}

// A base-16 calculation from independent digit-table positions,
// rather than the match and bit operations in decode_pair().
pub(super) fn pair_model(high_digit: u8, low_digit: u8) -> Option<u8> {
    let high = model_value(high_digit)?;
    let low = model_value(low_digit)?;
    high.checked_mul(16)?.checked_add(low)
}

#[kani::proof_for_contract(decode_pair)]
#[kani::stub_verified(nibble)]
fn hex_decode_pair_contract() {
    let high_digit: u8 = kani::any();
    let low_digit: u8 = kani::any();
    decode_pair(high_digit, low_digit);
}

// Check the allocating wrapper as well as the slice writer.
#[kani::proof]
fn hex_encode_alloc() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let digits = encode(&bytes[..len]);
    assert_eq!(digits.len(), 2 * len);
    for i in 0..len {
        assert_eq!(digits[2 * i], model_digit(bytes[i] >> 4));
        assert_eq!(digits[2 * i + 1], model_digit(bytes[i] & 0x0f));
    }
}

#[kani::proof]
fn hex_decode() {
    let text: [u8; 16] = kani::any();
    let len: usize = kani::any();
    let capacity: usize = kani::any();
    kani::assume(len <= text.len() && capacity <= 8);
    let mut out = [0u8; 8];
    let actual = decode(&text[..len], &mut out[..capacity]);
    let mut valid = len == 2 * capacity;
    if valid {
        for i in 0..capacity {
            match (model_value(text[2 * i]), model_value(text[2 * i + 1])) {
                (Some(hi), Some(lo)) => {
                    if actual.is_ok() {
                        assert_eq!(out[i], (hi << 4) | lo);
                    }
                }
                _ => valid = false,
            }
        }
    }
    assert_eq!(actual.is_ok(), valid);
}

// Shirudo.Hex.decodeMax in Hex.lean accepts valid even runs within capacity.
#[kani::proof]
fn hex_decode_max() {
    let text: [u8; 17] = kani::any();
    let len: usize = kani::any();
    let capacity: usize = kani::any();
    kani::assume(len <= text.len() && capacity <= 8);
    let mut out = [0xa5u8; 8];
    let actual = decode_max(&text[..len], &mut out[..capacity]);
    let count = len / 2;
    let mut valid = len % 2 == 0 && count <= capacity;
    for i in 0..count {
        if model_value(text[2 * i]).is_none() || model_value(text[2 * i + 1]).is_none() {
            valid = false;
        }
    }
    assert_eq!(actual.is_ok(), valid);
    if valid {
        assert_eq!(actual, Ok(count));
        for i in 0..count {
            let hi = model_value(text[2 * i]).unwrap_or(0);
            let lo = model_value(text[2 * i + 1]).unwrap_or(0);
            assert_eq!(out[i], (hi << 4) | lo);
        }
        for &byte in &out[count..] {
            assert_eq!(byte, 0xa5);
        }
    }
}

// Main's hex_is_lower() contract: every byte in the selected run is a
// digit of the lowercase table in Shirudo.Hex, including an empty run.
// The table model and case check are independent of the production ranges.
#[kani::proof]
fn hex_is_lower() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());

    let actual = is_lower_hex(&bytes[..len]);
    let expected = bytes[..len]
        .iter()
        .all(|&byte| model_value(byte).is_some() && !byte.is_ascii_uppercase());
    assert_eq!(actual, expected);

    kani::cover!(len == 0 && actual);
    kani::cover!(len == 8 && bytes == *b"01234567" && actual);
    kani::cover!(len == 8 && bytes == *b"0123456g" && !actual);
    kani::cover!(len == 1 && bytes[0] == b'A' && !actual);
}

#[kani::proof]
fn hex_encode_model() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let mut digits = [0u8; 16];
    encode_into(&bytes[..len], &mut digits[..2 * len]);
    for i in 0..len {
        assert_eq!(digits[2 * i], model_digit(bytes[i] >> 4));
        assert_eq!(digits[2 * i + 1], model_digit(bytes[i] & 0x0f));
    }
}

#[kani::proof]
#[kani::unwind(35)]
fn hex_digest_one_digit() {
    let position: usize = kani::any();
    let digit: u8 = kani::any();
    kani::assume(position < 64);
    let mut text = [b'0'; 71];
    text[..7].copy_from_slice(b"sha256:");
    text[7 + position] = digit;
    let actual = decode_sha256_digest(&text);
    if let Some(value) = model_value(digit) {
        let mut expected = [0u8; 32];
        expected[position / 2] = if position % 2 == 0 { value << 4 } else { value };
        assert_eq!(actual, Ok(expected));
    } else {
        assert_eq!(actual, Err(-crate::errno::EINVAL));
    }
}

#[kani::proof]
#[kani::unwind(35)]
fn hex_digest_shape() {
    let boundary: usize = kani::any();
    let prefix_at: usize = kani::any();
    let prefix_byte: u8 = kani::any();
    kani::assume(boundary < 7 && prefix_at < 7);
    let lengths = [0, 6, 7, 8, 70, 71, 72];
    let len = lengths[boundary];
    let mut text = [b'0'; 72];
    text[..7].copy_from_slice(b"sha256:");
    text[prefix_at] = prefix_byte;
    let actual = decode_sha256_digest(&text[..len]);
    if len == 71 && prefix_byte == b"sha256:"[prefix_at] {
        assert_eq!(actual, Ok([0u8; 32]));
    } else {
        assert_eq!(actual, Err(-crate::errno::EINVAL));
    }
}

// This direct check uses the independent table model without a stub.
#[kani::proof]
fn hex_nibble_value() {
    let c: u8 = kani::any();
    assert_eq!(nibble(c), model_value(c));
}

// Compose the full 64-position decoder with the proved digit contract.
#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(67)]
fn hex_digest_verified_nibble() {
    let text: [u8; 72] = kani::any();
    let choice: u8 = kani::any();
    kani::assume(choice < 7);
    let lengths = [0, 6, 7, 8, 70, 71, 72];
    let len = lengths[usize::from(choice)];
    let good_prefix = text[..7] == *b"sha256:";
    let actual = decode_sha256_digest(&text[..len]);

    if len != 71 || !good_prefix {
        assert_eq!(actual, Err(-crate::errno::EINVAL));
        kani::cover!(len == 0);
        kani::cover!(len == 8 && good_prefix);
        kani::cover!(len == 70 && good_prefix);
        kani::cover!(len == 72 && good_prefix);
        kani::cover!(len == 71 && !good_prefix);
        return;
    }

    let digits = &text[7..71];
    let first_bad = digits.iter().position(|&c| model_value(c).is_none());
    assert_eq!(actual.is_ok(), first_bad.is_none());
    if first_bad.is_some() {
        assert_eq!(actual, Err(-crate::errno::EINVAL));
    }
    kani::cover!(actual.is_ok());
    kani::cover!(first_bad == Some(0));
    kani::cover!(first_bad == Some(63));
    if let Ok(decoded) = actual {
        let position: u8 = kani::any();
        kani::assume(position < 32);
        let i = usize::from(position);
        let hi = model_value(digits[2 * i]).unwrap_or(0);
        let lo = model_value(digits[2 * i + 1]).unwrap_or(0);
        assert_eq!(decoded[i], (hi << 4) | lo);
    }
}

// Join the real attestation parser and hex decoder with the proved
// nibble contract. The all_shapes proof and the parser length guard
// handle other separator positions; here the first separator leaves
// exactly 64 arbitrary digest bytes.
fn check_attest_name_digest_length<const LEN: usize>() {
    let raw: [u8; LEN] = kani::any();
    let spec = &raw[..];
    let name_len = LEN.saturating_sub(65);
    if LEN >= 66 {
        // Keep the separator shape visible to Kani while checking that
        // it implies the shared predicate used by the stubbed proofs.
        kani::assume(spec[name_len] == b'=' && !spec[..name_len].contains(&b'='));
        assert!(name_digest_eligible(spec, name_len));
    }
    let valid = LEN >= 66
        && !spec[..name_len].contains(&b'=')
        && spec[name_len] == b'='
        && spec[name_len + 1..]
            .iter()
            .all(|&digit| model_value(digit).is_some());

    let actual = parse_name_digest(spec);
    if valid {
        let Ok((name, digest)) = actual else {
            panic!("valid name and digest were refused");
        };
        assert!(core::ptr::eq(name, &spec[..name_len]));
        let position: u8 = kani::any();
        kani::assume(position < 32);
        let i = usize::from(position);
        let expected = pair_model(spec[name_len + 1 + 2 * i], spec[name_len + 2 + 2 * i]);
        assert_eq!(expected, Some(digest[i]));
    } else {
        assert_eq!(actual, Err(-crate::errno::EINVAL));
    }
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_64() {
    check_attest_name_digest_length::<64>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_65() {
    check_attest_name_digest_length::<65>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_66() {
    check_attest_name_digest_length::<66>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_67() {
    check_attest_name_digest_length::<67>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_68() {
    check_attest_name_digest_length::<68>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_69() {
    check_attest_name_digest_length::<69>();
}

#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_len_70() {
    check_attest_name_digest_length::<70>();
}

// Check the whole 64- to 70-byte attestation parser against the verified
// digit contract, including every possible first separator position.
#[kani::proof]
#[kani::stub_verified(nibble)]
#[kani::unwind(72)]
fn attest_name_digest_verified_nibble() {
    let raw: [u8; 70] = kani::any();
    let len: u8 = kani::any();
    kani::assume((64..=70).contains(&len));
    let spec = &raw[..usize::from(len)];

    let name_len = spec.len().saturating_sub(65);
    let shape_ok = spec.len() >= 66 && !spec[..name_len].contains(&b'=') && spec[name_len] == b'=';
    let valid = shape_ok
        && spec[name_len + 1..]
            .iter()
            .all(|&digit| model_value(digit).is_some());

    let actual = parse_name_digest(spec);
    assert_eq!(actual.is_ok(), valid);
    kani::cover!(valid);
    kani::cover!(spec.len() == 64);
    kani::cover!(spec.len() == 65 && spec[0] == b'=');
    kani::cover!(shape_ok && !valid);
    if valid {
        let Ok((name, digest)) = actual else {
            panic!("valid name and digest were refused");
        };
        assert!(core::ptr::eq(name, &spec[..name_len]));
        let index: u8 = kani::any();
        kani::assume(index < 32);
        let i = usize::from(index);
        assert!(
            pair_model(spec[name_len + 1 + 2 * i], spec[name_len + 2 + 2 * i])
                .is_some_and(|byte| digest[i] == byte)
        );
    } else {
        assert!(matches!(actual, Err(error) if error == -crate::errno::EINVAL));
    }
}
