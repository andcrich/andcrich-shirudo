// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#![no_std]

const O_NOATIME: u32 = 0o1000000;
const EPERM: i32 = 1;

unsafe extern "C" {
    fn rust_file_flags(file: *const ()) -> u32;
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";

#[unsafe(no_mangle)]
#[unsafe(link_section = "lsm/file_open")]
pub unsafe extern "C" fn rust_noatime(ctx: *const u64) -> i32 {
    // The trampoline supplies the file pointer and the previous LSM return.
    let ret = unsafe { *ctx.add(1) } as i32;
    if ret != 0 {
        return ret;
    }

    let file = unsafe { *ctx } as *const ();
    let flags = unsafe { rust_file_flags(file) };
    if flags & O_NOATIME != 0 { -EPERM } else { 0 }
}
