// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    UPATCH_NAME_MAX, cstr, hex_into, name_digest_eligible, parse_name_digest, parse_pcr_value,
    parse_pcrs, record_word, store_pcr_value,
};
use crate::errno::EINVAL;
use crate::util::hex::decode;
use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicUsize, Ordering};

#[kani::proof]
fn attest_pcr_value() {
    let bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());

    let mut end = 0usize;
    while end < len && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let mut pcr = 0usize;
    for &digit in &bytes[..end] {
        pcr = pcr * 10 + usize::from(digit - b'0');
    }
    let expected = if end > 0 && end < len && bytes[end] == b'=' && pcr <= 23 {
        Ok((pcr, &bytes[end + 1..len]))
    } else {
        Err(-EINVAL)
    };
    assert_eq!(parse_pcr_value(&bytes[..len]), expected);
}

// The report stores one value only after both its index and digest pass.
#[kani::proof]
fn attest_pcr_bad_index() {
    let index: i64 = kani::any();
    kani::assume(!(0..24).contains(&index));
    let mut have: u32 = kani::any();
    let had = have;
    let mut value = [0u8; 65];
    value[..64].fill(b'0');
    let mut pcrs = [[0u8; 32]; 24];

    assert_eq!(
        store_pcr_value(index, &value, &mut have, &mut pcrs),
        Err(-EINVAL)
    );
    assert_eq!(have, had);
    kani::cover!(index < 0);
    kani::cover!(index >= 24);
}

// Model a successful decoder so the index and mark can vary without
// unfolding hex parsing for every possible PCR slot.
fn pcr_decode_success(_: &[u8], out: &mut [u8]) -> bool {
    out.fill(0x5a);
    true
}

// An arbitrary other slot and byte keep their old value, while the
// selected slot and mark change after decoding succeeds.
#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(hex_into, pcr_decode_success)]
fn attest_pcr_mark_and_isolation() {
    let index: u8 = kani::any();
    let other: u8 = kani::any();
    let byte: u8 = kani::any();
    kani::assume(index < 24 && other < 24 && other != index && byte < 32);
    let i = usize::from(index);
    let o = usize::from(other);
    let at = usize::from(byte);
    let mut have: u32 = kani::any();
    let had = have;
    let mut pcrs = [[0u8; 32]; 24];
    let mut value = [0u8; 65];
    value[..64].fill(b'0');
    let other_was: u8 = kani::any();
    pcrs[o][at] = other_was;

    assert_eq!(
        store_pcr_value(i64::from(index), &value, &mut have, &mut pcrs),
        Ok(())
    );
    assert_eq!(have, had | (1u32 << index));
    assert_eq!(pcrs[i][at], 0x5a);
    assert_eq!(pcrs[o][at], other_was);
    kani::cover!(index == 0);
    kani::cover!(index == 23);
    kani::cover!(other_was != 0);
}

fn pcr_digit_value(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => unreachable!("the proof admits only hex digits"),
    }
}

// The value proof uses this shorter view. Check it against the real
// C-string scan separately for the same 65-byte input shape.
fn pcr_fixed_text(buf: &[u8]) -> &[u8] {
    assert_eq!(buf.len(), 65);
    assert_eq!(buf[64], 0);
    &buf[..64]
}

// Every byte position can hold an arbitrary valid pair of hex digits.
// An independent byte position also checks that other output bytes stay zero.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(cstr, pcr_fixed_text)]
fn attest_pcr_value_bytes() {
    let changed: u8 = kani::any();
    let checked: u8 = kani::any();
    let high: u8 = kani::any();
    let low: u8 = kani::any();
    kani::assume(changed < 32 && checked < 32);
    kani::assume(high.is_ascii_hexdigit() && low.is_ascii_hexdigit());
    let changed = usize::from(changed);
    let checked = usize::from(checked);
    let mut value = [0u8; 65];
    value[..64].fill(b'0');
    value[2 * changed] = high;
    value[2 * changed + 1] = low;
    let mut have = 0u32;
    let mut pcrs = [[0u8; 32]; 24];

    assert_eq!(store_pcr_value(0, &value, &mut have, &mut pcrs), Ok(()));
    let expected = if changed == checked {
        (pcr_digit_value(high) << 4) | pcr_digit_value(low)
    } else {
        0
    };
    assert_eq!(pcrs[0][checked], expected);
    assert_eq!(have, 1);
    kani::cover!(changed == checked);
    kani::cover!(changed != checked);
}

// Every source byte and the case of each hex letter are arbitrary.
fn pcr_encoded_digest(expected: &[u8; 32], upper_bits: u64) -> [u8; 65] {
    let digits = *b"0123456789abcdef";
    let mut value = [0u8; 65];
    for (i, &byte) in expected.iter().enumerate() {
        let high = digits[usize::from(byte >> 4)];
        let low = digits[usize::from(byte & 0x0f)];
        value[2 * i] = if (upper_bits >> (2 * i)) & 1 != 0 {
            high.to_ascii_uppercase()
        } else {
            high
        };
        value[2 * i + 1] = if (upper_bits >> (2 * i + 1)) & 1 != 0 {
            low.to_ascii_uppercase()
        } else {
            low
        };
    }
    value
}

#[kani::proof]
#[kani::unwind(70)]
fn attest_pcr_cstr_full() {
    let expected: [u8; 32] = kani::any();
    let upper_bits: u64 = kani::any();
    let value = pcr_encoded_digest(&expected, upper_bits);
    let text = cstr(&value);
    assert_eq!(text.len(), 64);
    assert!(core::ptr::eq(text.as_ptr(), value.as_ptr()));
    kani::cover!(expected[0] == 0xff && upper_bits & 1 != 0);
}

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(cstr, pcr_fixed_text)]
fn attest_pcr_full_digest() {
    let expected: [u8; 32] = kani::any();
    let upper_bits: u64 = kani::any();
    let value = pcr_encoded_digest(&expected, upper_bits);
    let mut have = 0u32;
    let mut pcrs = [[0u8; 32]; 24];

    assert_eq!(store_pcr_value(0, &value, &mut have, &mut pcrs), Ok(()));
    assert_eq!(pcrs[0], expected);
    assert_eq!(have, 1);
    kani::cover!(expected[0] == 0xff && upper_bits & 1 != 0);
}

#[kani::proof]
#[kani::unwind(70)]
fn attest_pcr_bad_digit() {
    let at: u8 = kani::any();
    kani::assume(at < 64);
    let mut have: u32 = kani::any();
    let had = have;
    let mut value = [0u8; 65];
    value[..64].fill(b'0');
    value[usize::from(at)] = b'g';
    let mut pcrs = [[0u8; 32]; 24];

    assert_eq!(
        store_pcr_value(0, &value, &mut have, &mut pcrs),
        Err(-EINVAL)
    );
    assert_eq!(have, had);
    kani::cover!(at == 0);
    kani::cover!(at == 63);
}

#[kani::proof]
#[kani::unwind(70)]
fn attest_pcr_bad_length() {
    let len: u8 = kani::any();
    kani::assume(len <= 65 && len != 64);
    let mut have: u32 = kani::any();
    let had = have;
    let mut value = [b'0'; 65];
    if len < 65 {
        value[usize::from(len)] = 0;
    }
    let mut pcrs = [[0u8; 32]; 24];

    assert_eq!(
        store_pcr_value(0, &value, &mut have, &mut pcrs),
        Err(-EINVAL)
    );
    assert_eq!(have, had);
    kani::cover!(len == 0);
    kani::cover!(len == 63);
    kani::cover!(len == 65);
}

#[kani::proof]
#[kani::unwind(18)]
fn attest_fields() {
    let bytes: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let mut expected = true;
    for &c in &bytes[..len] {
        expected &= (b'a'..=b'z').contains(&c) || c == b'_';
    }
    assert_eq!(record_word(&bytes[..len]), expected);
}

// Reference grammar: one or more decimal PCR numbers, separated by commas.
// Parse each token separately, independent of the production character scan.
#[kani::proof]
fn attest_pcrs() {
    let bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());

    let mut mask = 0u32;
    let mut valid = len > 0;
    let mut start = 0usize;
    for end in 0..=len {
        if end != len && bytes[end] != b',' {
            continue;
        }
        if end == start {
            valid = false;
            break;
        }
        let mut value = 0u32;
        for &digit in &bytes[start..end] {
            if !digit.is_ascii_digit() {
                valid = false;
                break;
            }
            value = value * 10 + u32::from(digit - b'0');
        }
        if !valid || value > 23 {
            valid = false;
            break;
        }
        mask |= 1u32 << value;
        start = end + 1;
    }
    let expected = if valid { Ok(mask) } else { Err(-EINVAL) };
    assert_eq!(parse_pcrs(&bytes[..len]), expected);
}

// Shirudo.Hex.nibble in Hex.lean gives each ASCII hex digit its value.
fn digest_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[kani::proof]
#[kani::unwind(35)]
fn attest_name_digest_one_digit() {
    let position: usize = kani::any();
    let digit: u8 = kani::any();
    kani::assume(position < 64);
    let mut spec = [b'0'; 66];
    spec[0] = b'n';
    spec[1] = b'=';
    spec[2 + position] = digit;
    let actual = parse_name_digest(&spec);
    if let Some(value) = digest_digit(digit) {
        let mut expected = [0u8; 32];
        expected[position / 2] = if position % 2 == 0 { value << 4 } else { value };
        assert_eq!(actual, Ok((&b"n"[..], expected)));
    } else {
        assert_eq!(actual, Err(-EINVAL));
    }
}

#[kani::proof]
#[kani::unwind(35)]
fn attest_name_digest_short_shape() {
    let name_len: usize = kani::any();
    let digest_len: usize = kani::any();
    kani::assume(name_len <= 4 && (63..=65).contains(&digest_len));
    let mut spec = [b'0'; 70];
    spec[..name_len].fill(b'n');
    spec[name_len] = b'=';
    let actual = parse_name_digest(&spec[..name_len + 1 + digest_len]);
    if name_len > 0 && digest_len == 64 {
        assert_eq!(actual, Ok((&spec[..name_len], [0u8; 32])));
    } else {
        assert_eq!(actual, Err(-EINVAL));
    }
}

// Without an equals sign, no name/digest pair exists.
#[kani::proof]
fn attest_name_missing_equals() {
    let bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    if !bytes[..len].contains(&b'=') {
        assert_eq!(parse_name_digest(&bytes[..len]), Err(-EINVAL));
    }
}

// The stub includes every behavior of decode(): arbitrary output bytes
// and either an arbitrary error or success. These atomics record what
// the real parser passes to it; no C edge or unsafe operation is needed.
static NAME_DECODE_CALLS: AtomicUsize = AtomicUsize::new(0);
static NAME_DECODE_INPUT_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static NAME_DECODE_INPUT_LEN: AtomicUsize = AtomicUsize::new(0);
static NAME_DECODE_OUT_LEN: AtomicUsize = AtomicUsize::new(0);
static NAME_DECODE_OK: AtomicBool = AtomicBool::new(false);
static NAME_DECODE_POSITION: AtomicUsize = AtomicUsize::new(0);
static NAME_DECODE_BYTE: AtomicU8 = AtomicU8::new(0);

fn reset_decode_stub(position: usize) {
    NAME_DECODE_CALLS.store(0, Ordering::SeqCst);
    NAME_DECODE_INPUT_PTR.store(core::ptr::null_mut(), Ordering::SeqCst);
    NAME_DECODE_INPUT_LEN.store(0, Ordering::SeqCst);
    NAME_DECODE_OUT_LEN.store(0, Ordering::SeqCst);
    NAME_DECODE_OK.store(false, Ordering::SeqCst);
    NAME_DECODE_POSITION.store(position, Ordering::SeqCst);
    NAME_DECODE_BYTE.store(0, Ordering::SeqCst);
}

fn any_decode(hex: &[u8], out: &mut [u8]) -> Result<(), c_int> {
    assert_eq!(NAME_DECODE_CALLS.fetch_add(1, Ordering::SeqCst), 0);
    NAME_DECODE_INPUT_PTR.store(hex.as_ptr().cast_mut(), Ordering::SeqCst);
    NAME_DECODE_INPUT_LEN.store(hex.len(), Ordering::SeqCst);
    NAME_DECODE_OUT_LEN.store(out.len(), Ordering::SeqCst);
    assert_eq!(out.len(), 32);
    let bytes: [u8; 32] = kani::any();
    out.copy_from_slice(&bytes);
    let position = NAME_DECODE_POSITION.load(Ordering::SeqCst);
    NAME_DECODE_BYTE.store(bytes[position], Ordering::SeqCst);
    let ok: bool = kani::any();
    NAME_DECODE_OK.store(ok, Ordering::SeqCst);
    if ok { Ok(()) } else { Err(kani::any()) }
}

// All first-separator positions are checked on the real entry point.
// Its decoder stub can return any bytes or error, so refusal outside
// the shared eligible shape does not depend on decoder behavior.
fn check_name_digest_shape() -> (bool, bool) {
    let raw: [u8; 70] = kani::any();
    let len: u8 = kani::any();
    let position: u8 = kani::any();
    kani::assume((64..=70).contains(&len) && position < 32);
    let spec = &raw[..usize::from(len)];
    let first_equals = spec.iter().position(|&c| c == b'=');
    let eligible = name_digest_eligible(spec, spec.len().saturating_sub(65));
    reset_decode_stub(usize::from(position));

    let actual = parse_name_digest(spec);
    assert_eq!(
        NAME_DECODE_CALLS.load(Ordering::SeqCst),
        usize::from(eligible)
    );
    if eligible {
        let Some(at) = first_equals else {
            panic!("eligible name has no separator");
        };
        assert_eq!(
            NAME_DECODE_INPUT_PTR.load(Ordering::SeqCst),
            spec[at + 1..].as_ptr().cast_mut()
        );
        assert_eq!(NAME_DECODE_INPUT_LEN.load(Ordering::SeqCst), 64);
        assert_eq!(NAME_DECODE_OUT_LEN.load(Ordering::SeqCst), 32);
        if NAME_DECODE_OK.load(Ordering::SeqCst) {
            let Ok((name, digest)) = actual else {
                panic!("accepted decoder result was refused");
            };
            assert!(core::ptr::eq(name, &spec[..at]));
            assert_eq!(
                digest[usize::from(position)],
                NAME_DECODE_BYTE.load(Ordering::SeqCst)
            );
        } else {
            assert_eq!(actual, Err(-EINVAL));
        }
    } else {
        assert_eq!(actual, Err(-EINVAL));
    }
    (eligible, NAME_DECODE_OK.load(Ordering::SeqCst))
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_all_shapes() {
    let (eligible, ok) = check_name_digest_shape();
    kani::cover!(eligible && ok);
    kani::cover!(eligible && !ok);
    kani::cover!(!eligible);
}

// This proof joins the shared predicate to the exact shape checked by
// splitn in parse_name_digest_with, over every input of length 64 to 70.
#[kani::proof]
#[kani::unwind(72)]
fn attest_name_digest_eligible_equiv() {
    let raw: [u8; 70] = kani::any();
    let len: u8 = kani::any();
    kani::assume((64..=70).contains(&len));
    let spec = &raw[..usize::from(len)];
    let mut parts = spec.splitn(2, |&c| c == b'=');
    let parser_shape = match (parts.next(), parts.next()) {
        (Some(name), Some(hex)) => {
            !name.is_empty() && name.len() <= UPATCH_NAME_MAX && hex.len() == 64
        }
        _ => false,
    };
    let eligible = name_digest_eligible(spec, spec.len().saturating_sub(65));
    assert_eq!(eligible, parser_shape);
    kani::cover!(eligible);
    kani::cover!(!eligible);
}

// A fixed middle reaches the old name boundary while eight arbitrary
// leading bytes can introduce an earlier equals sign. Each length is
// a separate harness so Kani can bound the split iterator precisely.
fn check_long_name<const NAME_LEN: usize>() -> bool {
    let prefix: [u8; 8] = kani::any();
    let position: u8 = kani::any();
    kani::assume(position < 32);
    let mut raw = [b'n'; 322];
    raw[..8].copy_from_slice(&prefix);
    raw[NAME_LEN] = b'=';
    let tail: [u8; 64] = kani::any();
    raw[NAME_LEN + 1..NAME_LEN + 65].copy_from_slice(&tail);
    let spec = &raw[..NAME_LEN + 65];
    let early_equals = prefix.iter().position(|&c| c == b'=');
    let first_equals = early_equals.unwrap_or(NAME_LEN);
    let expected_call =
        first_equals > 0 && first_equals <= UPATCH_NAME_MAX && spec.len() - first_equals - 1 == 64;
    reset_decode_stub(usize::from(position));

    let actual = parse_name_digest(spec);
    assert_eq!(
        NAME_DECODE_CALLS.load(Ordering::SeqCst),
        usize::from(expected_call)
    );
    if expected_call {
        assert_eq!(
            NAME_DECODE_INPUT_PTR.load(Ordering::SeqCst),
            spec[first_equals + 1..].as_ptr().cast_mut()
        );
        assert_eq!(NAME_DECODE_INPUT_LEN.load(Ordering::SeqCst), 64);
        assert_eq!(NAME_DECODE_OUT_LEN.load(Ordering::SeqCst), 32);
    }
    let valid = early_equals.is_none() && NAME_LEN <= 256 && NAME_DECODE_OK.load(Ordering::SeqCst);
    if valid {
        let Ok((name, digest)) = actual else {
            panic!("valid name and digest were refused");
        };
        assert!(core::ptr::eq(name, &spec[..NAME_LEN]));
        assert_eq!(
            digest[usize::from(position)],
            NAME_DECODE_BYTE.load(Ordering::SeqCst)
        );
    } else {
        assert_eq!(actual, Err(-EINVAL));
    }
    kani::cover!(early_equals.is_none());
    kani::cover!(early_equals.is_some_and(|at| at > 0));
    kani::cover!(early_equals == Some(0));
    valid
}

#[kani::proof]
#[kani::unwind(330)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_name_255() {
    kani::cover!(check_long_name::<255>());
}

#[kani::proof]
#[kani::unwind(330)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_name_256() {
    kani::cover!(check_long_name::<256>());
}

#[kani::proof]
#[kani::unwind(330)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_name_257() {
    check_long_name::<257>();
}

// Match the eligible-separator assumption of each real-decoder proof.
// This cheap companion uses an arbitrary decoder result to show that
// the assumption admits both an accepted digest and a rejection.
fn check_eligible_name_digest_stub<const LEN: usize>() {
    let raw: [u8; LEN] = kani::any();
    let spec = &raw[..];
    let name_len = LEN.saturating_sub(65);
    kani::assume(name_digest_eligible(spec, name_len));
    reset_decode_stub(0);
    let actual = parse_name_digest(spec);
    assert_eq!(NAME_DECODE_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(
        NAME_DECODE_INPUT_PTR.load(Ordering::SeqCst),
        spec[name_len + 1..].as_ptr().cast_mut()
    );
    assert_eq!(NAME_DECODE_INPUT_LEN.load(Ordering::SeqCst), 64);
    let ok = NAME_DECODE_OK.load(Ordering::SeqCst);
    if ok {
        let Ok((name, digest)) = actual else {
            panic!("accepted decoder result was refused");
        };
        assert!(core::ptr::eq(name, &spec[..name_len]));
        assert_eq!(digest[0], NAME_DECODE_BYTE.load(Ordering::SeqCst));
    } else {
        assert_eq!(actual, Err(-EINVAL));
    }
    kani::cover!(ok && spec[name_len + 1..].iter().all(|&digit| digit == b'0') && actual.is_ok());
    kani::cover!(!ok && actual == Err(-EINVAL));
    kani::cover!(!matches!(
        spec[name_len + 1],
        b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'
    ));
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_len_66_reachable() {
    check_eligible_name_digest_stub::<66>();
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_len_67_reachable() {
    check_eligible_name_digest_stub::<67>();
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_len_68_reachable() {
    check_eligible_name_digest_stub::<68>();
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_len_69_reachable() {
    check_eligible_name_digest_stub::<69>();
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(decode, any_decode)]
fn attest_name_digest_len_70_reachable() {
    check_eligible_name_digest_stub::<70>();
}
