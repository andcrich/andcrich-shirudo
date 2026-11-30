// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::ffi::c_int;

use super::{
    ATTACH_UPROBE, ATTACH_UPROBE_MULTI, ATTACH_URETPROBE, ATTACH_URETPROBE_MULTI, BUILD_ID_MAX,
    PROG_ENTRY, PROG_MAGIC, PROG_METADATA, PROG_VERSION, ProgSpec, ROLE_ATTACH, Specs,
    UPROBE_OFFSETS_MAX, UPROBE_PATH_MAX, UPROBE_TARGET, UPROBE_TARGETS, UprobeRecordLayout,
    kind_has_uprobe_target, kind_is_uprobe_single, name_from_pin_into, pin_name, pin_name_into,
    policy_path_pattern, policy_path_valid, uprobe_record_layout,
};
use crate::errno::EINVAL;

// Shirudo.PinName.encodeByte in PinName.lean maps dot to tilde-d.
#[kani::proof]
fn pin_name_one() {
    let byte: u8 = kani::any();
    let actual = pin_name(&[byte]);
    if byte == b'.' {
        assert_eq!(actual.as_slice(), b"~d");
    } else {
        assert_eq!(actual.as_slice(), &[byte]);
    }
}

// Shirudo.PinName.encodeByte and encode in PinName.lean.
#[kani::proof]
fn pin_name_encode() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let mut out = [0u8; 16];
    let used = pin_name_into(&bytes[..len], &mut out);
    let mut pos = 0;
    for &byte in &bytes[..len] {
        if byte == b'.' {
            assert_eq!(out[pos], b'~');
            assert_eq!(out[pos + 1], b'd');
            pos += 2;
        } else {
            assert_eq!(out[pos], byte);
            pos += 1;
        }
    }
    assert_eq!(used, pos);
}

// Shirudo.PinName.decode in PinName.lean: a tilde must have a d after it.
#[kani::proof]
fn pin_name_decode() {
    let pin: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= pin.len());
    let mut out = [0u8; 8];
    let actual = name_from_pin_into(&pin[..len], &mut out);
    let mut model = [0u8; 8];
    let mut used = 0;
    let mut skip = false;
    let mut valid = true;
    for i in 0..len {
        if skip {
            skip = false;
        } else if pin[i] == b'~' {
            if i + 1 == len || pin[i + 1] != b'd' {
                valid = false;
                break;
            }
            model[used] = b'.';
            used += 1;
            skip = true;
        } else {
            model[used] = pin[i];
            used += 1;
        }
    }
    assert_eq!(actual.is_some(), valid);
    if valid {
        assert_eq!(actual, Some(used));
        assert_eq!(&out[..used], &model[..used]);
    }
}

// Shirudo.PinName.decode_encode in PinName.lean.
#[kani::proof]
fn pin_name_roundtrip() {
    let name: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len());
    kani::assume(!name[..len].contains(&b'~'));
    let mut pin = [0u8; 8];
    let pin_len = pin_name_into(&name[..len], &mut pin);
    let mut decoded = [0u8; 8];
    let decoded_len = name_from_pin_into(&pin[..pin_len], &mut decoded);
    assert_eq!(decoded_len, Some(len));
    assert_eq!(&decoded[..len], &name[..len]);
}

// The UPUT format fixes the four record words, the following counted
// fields, and the end reached by their lengths.
fn model_word(record: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = record.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn model_record_layout(m: &[u8], cursor: usize, specs: &[ProgSpec]) -> Option<UprobeRecordLayout> {
    let record = m.get(cursor..)?.get(..UPROBE_TARGET)?;
    let prog_idx = usize::try_from(model_word(record, 0)?).ok()?;
    let path_len = model_word(record, 4)?;
    let build_id_len = model_word(record, 8)?;
    let nr_offsets = model_word(record, 12)?;
    let spec = specs.get(prog_idx)?;
    if !kind_has_uprobe_target(spec.kind)
        || !spec.uprobe_path.is_empty()
        || !(1..UPROBE_PATH_MAX).contains(&path_len)
        || !(1..=BUILD_ID_MAX).contains(&usize::try_from(build_id_len).ok()?)
        || !(1..=UPROBE_OFFSETS_MAX).contains(&nr_offsets)
        || (kind_is_uprobe_single(spec.kind) && nr_offsets != 1)
    {
        return None;
    }
    let (path_len, build_id_len) = (
        usize::try_from(path_len).ok()?,
        usize::try_from(build_id_len).ok()?,
    );
    let payload_len = path_len
        .checked_add(build_id_len)?
        .checked_add(usize::try_from(nr_offsets).ok()?.checked_mul(8)?)?;
    let payload_start = cursor.checked_add(UPROBE_TARGET)?;
    let payload_end = payload_start.checked_add(payload_len)?;
    m.get(payload_start..payload_end)?;
    let path = m.get(payload_start..payload_start + path_len)?;
    if path.first() != Some(&b'/') || path.contains(&0) {
        return None;
    }
    Some(UprobeRecordLayout {
        prog_idx,
        path_len,
        build_id_len,
        nr_offsets,
        end: payload_end,
    })
}

pub(super) fn record_layout_model_matches(
    m: &[u8],
    cursor: usize,
    specs: &[ProgSpec],
    result: &Result<UprobeRecordLayout, c_int>,
) -> bool {
    match (model_record_layout(m, cursor, specs), result) {
        (None, Err(err)) => *err == -EINVAL,
        (Some(expected), Ok(actual)) => {
            actual.prog_idx == expected.prog_idx
                && actual.path_len == expected.path_len
                && actual.build_id_len == expected.build_id_len
                && actual.nr_offsets == expected.nr_offsets
                && actual.end == expected.end
        }
        _ => false,
    }
}

fn check_record_layout_contract<const N: usize>() {
    const RECORD: usize = PROG_METADATA + PROG_ENTRY + UPROBE_TARGETS;
    let mut metadata: [u8; N] = kani::any();
    metadata[RECORD + 4..RECORD + 8].copy_from_slice(&1u32.to_le_bytes());
    metadata[RECORD + 8..RECORD + 12].copy_from_slice(&1u32.to_le_bytes());
    let count = if kani::any::<bool>() { 1u32 } else { 2u32 };
    metadata[RECORD + 12..RECORD + 16].copy_from_slice(&count.to_le_bytes());
    let mut spec = ProgSpec::new();
    spec.kind = match kani::any::<u8>() & 3 {
        0 => ATTACH_UPROBE,
        1 => ATTACH_URETPROBE,
        2 => ATTACH_UPROBE_MULTI,
        _ => ATTACH_URETPROBE_MULTI,
    };
    let specs = [spec];
    let result = uprobe_record_layout(&metadata, RECORD, &specs);
    kani::cover!(result.is_ok());
    kani::cover!(result.is_err());
    let payload = RECORD + UPROBE_TARGET;
    let valid_prefix = model_word(&metadata, RECORD) == Some(0) && metadata[payload] == b'/';
    let single = kind_is_uprobe_single(specs[0].kind);
    kani::cover!(single && count == 2 && valid_prefix && result.is_err());
    kani::cover!(
        single
            && count == 1
            && result
                .as_ref()
                .is_ok_and(|layout| layout.end == payload + 10)
    );
    kani::cover!(
        !single
            && count == 2
            && valid_prefix
            && if N == 218 {
                result.is_err()
            } else {
                result.is_ok()
            }
    );
}

#[kani::proof_for_contract(uprobe_record_layout)]
#[kani::unwind(4)]
fn upatch_uprobe_record_one_contract() {
    check_record_layout_contract::<218>();
}

#[kani::proof_for_contract(uprobe_record_layout)]
#[kani::unwind(4)]
fn upatch_uprobe_record_two_contract() {
    check_record_layout_contract::<226>();
}

// The upatch policy path rule is the last component when it holds a wildcard.
#[kani::proof]
fn upatch_policy_path_pattern() {
    let bytes: [u8; 12] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len <= 12);
    let path = &bytes[..usize::from(len)];
    kani::assume(!path.contains(&0));
    if !policy_path_valid(path) {
        return;
    }

    let mut last_slash = 0;
    let mut slash_count = 0;
    let mut has_star = false;
    let mut has_question = false;
    for (i, &byte) in path.iter().enumerate() {
        if byte == b'/' {
            last_slash = i;
            slash_count += 1;
        } else if byte == b'*' {
            has_star = true;
        } else if byte == b'?' {
            has_question = true;
        }
    }

    let actual = policy_path_pattern(path);
    if has_star || has_question {
        let expected = &path[last_slash + 1..];
        match actual {
            Some(pattern) => {
                assert_eq!(pattern.len(), expected.len());
                assert!(core::ptr::eq(pattern.as_ptr(), expected.as_ptr()));
            }
            None => assert!(false),
        }
    } else {
        assert!(actual.is_none());
    }

    kani::cover!(!has_star && !has_question && actual.is_none());
    kani::cover!(has_star && !has_question && actual.is_some());
    kani::cover!(has_question && !has_star && actual.is_some());
    kani::cover!(has_star && has_question && actual.is_some());
    kani::cover!(slash_count >= 2 && (has_star || has_question) && actual.is_some());
}
