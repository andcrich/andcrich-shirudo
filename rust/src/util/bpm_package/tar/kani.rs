// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::{
    BLOCK, CHKSUM, UpatchMember, archive_rel_ok, header_matches_sum, header_ok, header_window_sum,
    octal, package_member_name_ok, package_member_parts_match, upatch_member, upatch_pair,
};
use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use crate::errno::{EINVAL, ENAMETOOLONG};

// A tar field has one run of octal digits, with only blanks around it.
// The reference trims both ends before it reads the digits.
fn expected_octal(field: &[u8]) -> Result<u64, c_int> {
    let blank = |&c: &u8| c == b' ' || c == 0;
    let Some(first) = field.iter().position(|c| !blank(c)) else {
        return Err(-EINVAL);
    };
    let last = field.iter().rposition(|c| !blank(c)).unwrap_or(first) + 1;
    let digits = &field[first..last];
    if !digits.iter().all(|&c| (b'0'..=b'7').contains(&c)) {
        return Err(-EINVAL);
    }
    let mut value = 0u64;
    for &digit in digits {
        value = value * 8 + u64::from(digit - b'0');
    }
    Ok(value)
}

#[kani::proof]
fn bpm_tar_octal_8() {
    let field: [u8; 8] = kani::any();
    assert_eq!(octal(&field), expected_octal(&field));
}

#[kani::proof]
fn bpm_tar_octal_12() {
    let field: [u8; 12] = kani::any();
    assert_eq!(octal(&field), expected_octal(&field));
}

// Reference: Shirudo.ArchivePath.relOk and relOk_iff in
// testing/proofs/lean4/Shirudo/ArchivePath.lean. Its plain-component
// rule is checked by looking at each possible start of a dot component,
// rather than by copying the Rust component walk under test.
fn dot_component(name: &[u8], at: usize) -> bool {
    if at > 0 && name[at - 1] != b'/' {
        return false;
    }
    let rest = &name[at..];
    (rest.starts_with(b".") && (rest.len() == 1 || rest[1] == b'/'))
        || (rest.starts_with(b"..") && (rest.len() == 2 || rest[2] == b'/'))
}

fn expected_relative(name: &[u8]) -> bool {
    if name.is_empty() || name[0] == b'/' {
        return false;
    }
    for at in 0..name.len() {
        if name[at] == b'/' && at + 1 < name.len() && name[at + 1] == b'/' {
            return false;
        }
        if dot_component(name, at) {
            return false;
        }
    }
    true
}

// An invalid octal checksum cannot be accepted, regardless of the
// remaining header bytes.
#[kani::proof]
fn bpm_tar_header_bad_checksum() {
    let header: [u8; BLOCK] = kani::any();
    let bad_checksum = expected_octal(&header[CHKSUM]).is_err();
    kani::cover!(bad_checksum);
    if bad_checksum {
        assert!(!header_ok(&header));
    }
}

// A checksum field contributes spaces, even when it overlaps the
// window. All 64 input bytes remain symbolic.
fn check_window_sum<const START: usize>() {
    let window: [u8; 64] = kani::any();
    let mut expected = 0u64;
    for (at, &byte) in window.iter().enumerate() {
        let absolute = START + at;
        expected += u64::from(if (148..156).contains(&absolute) {
            b' '
        } else {
            byte
        });
    }
    assert_eq!(header_window_sum(&window, START), expected);
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_0() {
    check_window_sum::<0>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_64() {
    check_window_sum::<64>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_116() {
    check_window_sum::<116>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_128() {
    check_window_sum::<128>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_192() {
    check_window_sum::<192>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_256() {
    check_window_sum::<256>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_320() {
    check_window_sum::<320>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_384() {
    check_window_sum::<384>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_window_sum_448() {
    check_window_sum::<448>();
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_header_field_bytes_ignored() {
    let field: [u8; 8] = kani::any();
    let mut header = [0u8; BLOCK];
    header[CHKSUM].copy_from_slice(&field);
    assert!(header_matches_sum(&header, 8 * u64::from(b' ')));
}

#[kani::proof]
#[kani::unwind(68)]
fn bpm_tar_header_field() {
    let field: [u8; 8] = kani::any();
    let mut header = [0u8; BLOCK];
    header[CHKSUM].copy_from_slice(&field);
    let expected = expected_octal(&field).is_ok_and(|want| want == 8 * u64::from(b' '));
    kani::cover!(expected);
    assert_eq!(header_ok(&header), expected);
}

#[kani::proof]
fn bpm_archive_relative() {
    let name: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len() && !name[..len].contains(&0));
    assert_eq!(
        archive_rel_ok(&name[..len]),
        expected_relative(&name[..len])
    );
}

// A member name is the suffix after the first slash in a non-dot
// directory. Count the suffix bytes directly, without slice comparison.
fn expected_member_parts(name: &[u8], member: &[u8]) -> bool {
    let mut slash = name.len();
    for (at, &byte) in name.iter().enumerate() {
        if byte == b'/' {
            slash = at;
            break;
        }
    }
    if slash == name.len() || slash == 0 || (slash == 1 && name[0] == b'.') {
        return false;
    }
    if name.len() - slash - 1 != member.len() {
        return false;
    }
    for at in 0..member.len() {
        if name[slash + 1 + at] != member[at] {
            return false;
        }
    }
    true
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_package_member_parts() {
    let name: [u8; 10] = kani::any();
    let member: [u8; 3] = kani::any();
    let name_len: usize = kani::any();
    let member_len: usize = kani::any();
    kani::assume(name_len <= name.len() && member_len <= member.len());
    let name = &name[..name_len];
    let member = &member[..member_len];
    let slash = name.iter().position(|&c| c == b'/');
    let match_parts = package_member_parts_match(name, member);
    kani::cover!(match_parts);
    kani::cover!(slash.is_none());
    kani::cover!(slash == Some(0));
    kani::cover!(name.starts_with(b"./"));
    kani::cover!(slash.is_some_and(|at| at > 0) && !name.starts_with(b"./") && !match_parts);
    assert_eq!(match_parts, expected_member_parts(name, member));
}

// The stubs record each decision and check that the wrapper passes its
// original slices. They exist only in Kani's proof build.
static EXPECTED_NAME: AtomicU32 = AtomicU32::new(0);
static EXPECTED_MEMBER: AtomicU8 = AtomicU8::new(0);
static REL_CALLS: AtomicUsize = AtomicUsize::new(0);
static PARTS_CALLS: AtomicUsize = AtomicUsize::new(0);
static NAME_RESULT: AtomicBool = AtomicBool::new(false);
static MEMBER_RESULT: AtomicBool = AtomicBool::new(false);
static PARTS_RESULT: AtomicBool = AtomicBool::new(false);

fn stub_relative(input: &[u8]) -> bool {
    let call = REL_CALLS.fetch_add(1, Ordering::SeqCst);
    let value: bool = kani::any();
    match call {
        0 => {
            let bytes = EXPECTED_NAME.load(Ordering::SeqCst).to_le_bytes();
            assert_eq!(input, &bytes[..3]);
            NAME_RESULT.store(value, Ordering::SeqCst);
        }
        1 => {
            let byte = EXPECTED_MEMBER.load(Ordering::SeqCst);
            assert_eq!(input, &[byte]);
            MEMBER_RESULT.store(value, Ordering::SeqCst);
        }
        _ => panic!("unexpected path check"),
    }
    value
}

fn stub_member_parts(name: &[u8], member: &[u8]) -> bool {
    let call = PARTS_CALLS.fetch_add(1, Ordering::SeqCst);
    assert_eq!(call, 0);
    let bytes = EXPECTED_NAME.load(Ordering::SeqCst).to_le_bytes();
    assert_eq!(name, &bytes[..3]);
    assert_eq!(member, &[EXPECTED_MEMBER.load(Ordering::SeqCst)]);
    let value: bool = kani::any();
    PARTS_RESULT.store(value, Ordering::SeqCst);
    value
}

fn reset_member_stubs(name: &[u8; 3], member: u8) {
    EXPECTED_NAME.store(
        u32::from_le_bytes([name[0], name[1], name[2], 0]),
        Ordering::SeqCst,
    );
    EXPECTED_MEMBER.store(member, Ordering::SeqCst);
    REL_CALLS.store(0, Ordering::SeqCst);
    PARTS_CALLS.store(0, Ordering::SeqCst);
    NAME_RESULT.store(false, Ordering::SeqCst);
    MEMBER_RESULT.store(false, Ordering::SeqCst);
    PARTS_RESULT.store(false, Ordering::SeqCst);
}

#[kani::proof]
#[kani::stub(archive_rel_ok, stub_relative)]
#[kani::stub(package_member_parts_match, stub_member_parts)]
fn bpm_package_member_wrapper_some() {
    let name: [u8; 3] = kani::any();
    let member: [u8; 1] = kani::any();
    reset_member_stubs(&name, member[0]);

    let actual = package_member_name_ok(&name, Some(&member));
    let name_ok = NAME_RESULT.load(Ordering::SeqCst);
    let parts_ok = PARTS_RESULT.load(Ordering::SeqCst);
    let member_ok = MEMBER_RESULT.load(Ordering::SeqCst);
    assert_eq!(actual, name_ok && parts_ok && member_ok);
    assert_eq!(PARTS_CALLS.load(Ordering::SeqCst), usize::from(name_ok));
    assert_eq!(
        REL_CALLS.load(Ordering::SeqCst),
        1 + usize::from(name_ok && parts_ok)
    );
    kani::cover!(actual);
    kani::cover!(!name_ok);
    kani::cover!(name_ok && !parts_ok);
    kani::cover!(name_ok && parts_ok && !member_ok);
}

#[kani::proof]
#[kani::stub(archive_rel_ok, stub_relative)]
#[kani::stub(package_member_parts_match, stub_member_parts)]
fn bpm_package_member_wrapper_none() {
    let name: [u8; 3] = kani::any();
    reset_member_stubs(&name, 0);
    assert!(!package_member_name_ok(&name, None));
    assert_eq!(REL_CALLS.load(Ordering::SeqCst), 0);
    assert_eq!(PARTS_CALLS.load(Ordering::SeqCst), 0);
}

// Model the suffix rule directly from the archive format, independent of
// name_has_suffix() used by the implementation.
fn expected_upatch_member(name: &[u8]) -> UpatchMember {
    if name.is_empty() || name[0] == b'.' || name.contains(&0) {
        return UpatchMember::Other;
    }
    const UNLOAD: &[u8] = b".unload.upatch";
    const LOAD: &[u8] = b".upatch";
    if name.len() > UNLOAD.len() && &name[name.len() - UNLOAD.len()..] == UNLOAD {
        UpatchMember::Unload
    } else if name.len() > LOAD.len() && &name[name.len() - LOAD.len()..] == LOAD {
        UpatchMember::Load
    } else {
        UpatchMember::Other
    }
}

#[kani::proof]
#[kani::unwind(21)]
fn bpm_upatch_member_kind() {
    let name: [u8; 18] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len());
    let name = &name[..len];
    assert!(upatch_member(name) == expected_upatch_member(name));
}

#[kani::proof]
#[kani::unwind(30)]
fn bpm_upatch_member_pair() {
    let name: [u8; 18] = kani::any();
    let len: usize = kani::any();
    let cap: usize = kani::any();
    kani::assume(len <= name.len() && cap <= 26);
    let name = &name[..len];
    let kind = expected_upatch_member(name);
    let mut out = [0xa5; 26];
    let rc = upatch_pair(name, &mut out[..cap]);
    kani::cover!(rc == 0);
    let (from_len, to): (usize, &[u8]) = match kind {
        UpatchMember::Load => (b".upatch".len(), b".unload.upatch"),
        UpatchMember::Unload => (b".unload.upatch".len(), b".upatch"),
        UpatchMember::Other => {
            assert_eq!(rc, -EINVAL);
            return;
        }
    };
    let base = len - from_len;
    let needed = base + to.len() + 1;
    if cap < needed {
        assert_eq!(rc, -ENAMETOOLONG);
        return;
    }
    assert_eq!(rc, 0);
    assert_eq!(&out[..base], &name[..base]);
    assert_eq!(&out[base..needed - 1], to);
    assert_eq!(out[needed - 1], 0);
    assert!(upatch_member(&out[..needed - 1]) != kind);

    let mut again = [0xa5; 26];
    assert_eq!(upatch_pair(&out[..needed - 1], &mut again), 0);
    assert_eq!(&again[..len], name);
    assert_eq!(again[len], 0);
}

#[kani::proof]
#[kani::unwind(16)]
fn bpm_package_member_full() {
    let raw_name: [u8; 10] = kani::any();
    let raw_member: [u8; 3] = kani::any();
    let name_len: u8 = kani::any();
    let member_len: u8 = kani::any();
    kani::assume(usize::from(name_len) <= raw_name.len());
    kani::assume(usize::from(member_len) <= raw_member.len());
    let name = &raw_name[..usize::from(name_len)];
    let member = &raw_member[..usize::from(member_len)];
    kani::assume(!name.contains(&0) && !member.contains(&0));
    let expected =
        expected_relative(name) && expected_member_parts(name, member) && expected_relative(member);
    let actual = package_member_name_ok(name, Some(member));
    assert_eq!(actual, expected);
    kani::cover!(actual);
    kani::cover!(!expected_relative(name));
    kani::cover!(expected_relative(name) && !expected_member_parts(name, member));
    kani::cover!(
        expected_relative(name)
            && expected_member_parts(name, member)
            && !expected_relative(member)
    );
}
