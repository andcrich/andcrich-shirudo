// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

const CLONE_NEWUSER: u64 = 0x1000_0000;

unsafe extern "C" {
    fn rust_userns_count() -> *mut u64;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";

/// # Safety
/// The fentry trampoline supplies the argument slots for `ksys_unshare`.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fentry/ksys_unshare")]
pub unsafe extern "C" fn count_userns_unshare(ctx: *const u64) -> i32 {
    let flags = unsafe { *ctx };
    if flags & CLONE_NEWUSER == 0 {
        return 0;
    }

    let count = unsafe { rust_userns_count() };
    if !count.is_null() {
        // The trampoline skips nested runs of this program on the same CPU.
        unsafe { *count = (*count).wrapping_add(1) };
    }
    0
}
