// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

const TEST_LEN: u64 = 1_234_567;

#[repr(u32)]
enum Seen {
    EntryCalls,
    EntryInode,
    ExitOk,
    ExitFailed,
    ExitErrno,
    ExitOffset,
}

unsafe extern "C" {
    fn rust_fallocate_seen(slot: u32) -> *mut u64;
    fn rust_fallocate_count(slot: u32);
    fn rust_file_inode(file: *const ()) -> u64;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";

#[inline(always)]
fn store(slot: Seen, last: u64) {
    let value = unsafe { rust_fallocate_seen(slot as u32) };
    if !value.is_null() {
        unsafe { AtomicU64::from_ptr(value) }.store(last, Ordering::Relaxed);
    }
}

/// # Safety
/// The fentry trampoline supplies the argument slots for `vfs_fallocate`.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fentry/vfs_fallocate")]
pub unsafe extern "C" fn see_entry(ctx: *const u64) -> i32 {
    let len = unsafe { *ctx.add(3) };
    if len == TEST_LEN {
        let file = unsafe { *ctx } as *const ();
        unsafe { rust_fallocate_count(Seen::EntryCalls as u32) };
        store(Seen::EntryInode, unsafe { rust_file_inode(file) });
    }
    0
}

/// # Safety
/// The fexit trampoline supplies the arguments and result of `vfs_fallocate`.
#[unsafe(no_mangle)]
#[unsafe(link_section = "fexit/vfs_fallocate")]
pub unsafe extern "C" fn see_exit(ctx: *const u64) -> i32 {
    let len = unsafe { *ctx.add(3) };
    if len != TEST_LEN {
        return 0;
    }

    let ret = unsafe { *ctx.add(4) } as i32;
    if ret == 0 {
        unsafe { rust_fallocate_count(Seen::ExitOk as u32) };
    } else {
        unsafe { rust_fallocate_count(Seen::ExitFailed as u32) };
        store(Seen::ExitErrno, ret.wrapping_neg() as u64);
        store(Seen::ExitOffset, unsafe { *ctx.add(2) });
    }
    0
}
