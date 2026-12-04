// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#![no_std]

const AF_ALG: i32 = 38;
const EPERM: i32 = 1;

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";

#[unsafe(no_mangle)]
#[unsafe(link_section = "lsm/socket_create")]
pub unsafe extern "C" fn af_alg(ctx: *const u64) -> i32 {
    // Four hook arguments precede the previous BPF LSM decision.
    let ret = unsafe { *ctx.add(4) } as i32;
    if ret != 0 {
        return ret;
    }
    let family = unsafe { *ctx } as i32;
    if family == AF_ALG { -EPERM } else { 0 }
}
