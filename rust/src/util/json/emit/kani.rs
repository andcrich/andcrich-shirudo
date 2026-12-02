// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Proofs for the JSON writer in emit.rs.

use super::super::model::utf8_width as model_width;
use super::JsonEmit;
use crate::errno::{EILSEQ, ENOSPC};

// Port of main's util/json.c json_raw_value() buffer proof in the
// Rust emitter commit 8d210e45c. Every text through four bytes and
// every fixed room through seven bytes is written in two calls. The
// independent model is the longest prefix leaving room for its NUL.
#[kani::proof]
#[kani::unwind(9)]
fn json_emit_fixed_prefix() {
    let text: [u8; 4] = kani::any();
    let len: u8 = kani::any();
    let cap: u8 = kani::any();
    kani::assume(len <= 4 && cap <= 7);
    let len = usize::from(len);
    let cap = usize::from(cap);
    let cut = len / 2;
    let mut fixed = [0xa5; 7];
    let mut e = JsonEmit::fixed(&mut fixed[..cap]);
    e.value_pending = true;
    e.raw_value(&text[..cut]);
    e.value_pending = true;
    e.raw_value(&text[cut..len]);

    let expected_len = len.min(cap.saturating_sub(1));
    let expected_err = if len > expected_len { -ENOSPC } else { 0 };
    assert_eq!(e.err(), expected_err);
    assert_eq!(e.written(), expected_len);
    assert_eq!(e.output(), &text[..expected_len]);

    if expected_err != 0 {
        e.value_pending = true;
        e.raw_value(&text[..len]);
        assert_eq!(e.err(), expected_err);
        assert_eq!(e.written(), expected_len);
    }
    drop(e);
    if expected_len != 0 {
        assert_eq!(fixed[expected_len], 0);
    }
    assert!(fixed[cap..].iter().all(|b| *b == 0xa5));
    kani::cover!(expected_err == 0 && len > 0);
    kani::cover!(expected_err == -ENOSPC);
}

// The strict branch follows Shirudo.JsonString.writeBody in Lean and
// main's json-model.h. The lossy branch repeats the replacement rule;
// it is only a consistency check, not an independent decoder.
fn model_write(s: &[u8], out: &mut [u8; 27], lossy: bool) -> Result<usize, i32> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    let mut k = 0;
    out[k] = b'"';
    k += 1;
    while i < s.len() {
        let c = s[i];
        if c == b'"' || c == b'\\' {
            out[k] = b'\\';
            out[k + 1] = c;
            k += 2;
            i += 1;
        } else if c == b'\n' || c == b'\r' || c == b'\t' {
            out[k] = b'\\';
            out[k + 1] = if c == b'\n' {
                b'n'
            } else if c == b'\r' {
                b'r'
            } else {
                b't'
            };
            k += 2;
            i += 1;
        } else if c != 0 && c < 0x20 {
            out[k..k + 4].copy_from_slice(b"\\u00");
            out[k + 4] = HEX[usize::from(c >> 4)];
            out[k + 5] = HEX[usize::from(c & 15)];
            k += 6;
            i += 1;
        } else if c != 0 && c < 0x80 {
            out[k] = c;
            k += 1;
            i += 1;
        } else {
            let w = if c == 0 { 0 } else { model_width(&s[i..]) };
            if w == 0 {
                if !lossy {
                    return Err(-EILSEQ);
                }
                out[k..k + 6].copy_from_slice(b"\\ufffd");
                k += 6;
                i += 1;
                continue;
            }
            out[k..k + w].copy_from_slice(&s[i..i + w]);
            k += w;
            i += w;
        }
    }
    out[k] = b'"';
    Ok(k + 1)
}

// Port of main's json-emit-string-model.c at its 0..4-byte bound.
// The model follows Lean JsonString.write. One symbolic byte position
// checks all successful output positions without a long memcmp loop.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(super::super::utf8_width, model_width)]
fn json_emit_string_model_len_4() {
    let input: [u8; 4] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len <= 4);
    let len = usize::from(len);
    let cap = 6 * len + 3;
    let mut expected_buf = [0; 27];
    let expected = model_write(&input[..len], &mut expected_buf, false);
    let before: [u8; 27] = kani::any();
    let mut got_buf = before;
    let mut e = JsonEmit::fixed(&mut got_buf[..cap]);
    e.str_value(&input[..len]);
    let written = e.written();
    assert!(written < cap);
    let at: u8 = kani::any();
    let at = usize::from(at);
    kani::assume(at < 27);
    match expected {
        Err(err) => {
            assert_eq!(e.err(), err);
            kani::cover!(err == -EILSEQ);
        }
        Ok(n) => {
            assert_eq!(e.err(), 0);
            assert_eq!(written, n);
            if at < n {
                assert_eq!(e.output()[at], expected_buf[at]);
            }
            kani::cover!(n > 2);
        }
    }
    drop(e);
    if expected.is_ok() {
        assert_eq!(got_buf[written], 0);
    }
    let first_untouched = if written == 0 { 0 } else { written + 1 };
    if at >= first_untouched {
        assert_eq!(got_buf[at], before[at]);
    }
}

// The lossy half of main's json-emit-string.c. This hand model checks
// that the writer follows the chosen replacement rule. It does not
// prove the independent decoder and grammar properties of the C proof.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(super::super::utf8_width, model_width)]
fn json_emit_string_lossy_len_4() {
    let input: [u8; 4] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len <= 4);
    let mut expected_buf = [0; 27];
    let n = match model_write(&input[..usize::from(len)], &mut expected_buf, true) {
        Ok(n) => n,
        Err(_) => {
            assert!(false);
            return;
        }
    };
    let mut got_buf = [0xa5; 27];
    let mut e = JsonEmit::fixed(&mut got_buf);
    e.str_lossy(&input[..usize::from(len)]);
    assert_eq!(e.err(), 0);
    assert_eq!(e.written(), n);
    let at: u8 = kani::any();
    kani::assume(usize::from(at) < n);
    assert_eq!(e.output()[usize::from(at)], expected_buf[usize::from(at)]);
    drop(e);
    assert_eq!(got_buf[n], 0);
    kani::cover!(len > 0 && input[0] == 0);
    kani::cover!(len > 0 && input[0] >= 0x80);
}
