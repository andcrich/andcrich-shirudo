// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::sys::curl::{CURLOPT_URL, curl_version_info};

const CURLVERSION_SECOND: c_int = 1;

const CHILD: &str = "SHIRUDO_IMAGE_CACHE_TEST_CHILD";
static FETCH_THREAD: AtomicUsize = AtomicUsize::new(0);
static SENT_SIGINT: AtomicBool = AtomicBool::new(false);

/// Resolve only our fixture host here; send every other lookup to libc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getaddrinfo(
    host: *const c_char,
    service: *const c_char,
    hints: *const libc::addrinfo,
    result: *mut *mut libc::addrinfo,
) -> c_int {
    // SAFETY: libc and libcurl pass a null or a terminated host string.
    let fixture = !host.is_null() && unsafe { CStr::from_ptr(host) } == c"image-cancel.invalid";
    // A failed lookup also has a deterministic answer without the network.
    // SAFETY: libc and libcurl pass a null or a terminated host string.
    let failed = !host.is_null() && unsafe { CStr::from_ptr(host) } == c"image-fail.invalid";
    if failed {
        return libc::EAI_NONAME;
    }
    if fixture {
        std::thread::sleep(Duration::from_secs(1));
        let thread = FETCH_THREAD.load(Ordering::Relaxed);
        if thread != 0 && !SENT_SIGINT.swap(true, Ordering::Relaxed) {
            // SAFETY: the test thread remains live until this lookup completes.
            unsafe { libc::pthread_kill(thread as libc::pthread_t, SIGINT) };
        }
        std::thread::sleep(Duration::from_secs(8));
        return libc::EAI_AGAIN;
    }
    // SAFETY: dlsym returns libc's next getaddrinfo implementation.
    let next = unsafe { libc::dlsym(libc::RTLD_NEXT, c"getaddrinfo".as_ptr()) };
    if next.is_null() {
        return libc::EAI_FAIL;
    }
    type Resolve = unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const libc::addrinfo,
        *mut *mut libc::addrinfo,
    ) -> c_int;
    // SAFETY: dlsym found the function with this C signature.
    let resolve: Resolve = unsafe { core::mem::transmute(next) };
    // SAFETY: forward the caller's four arguments unchanged.
    unsafe { resolve(host, service, hints, result) }
}

fn in_child(name: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let status = Command::new(std::env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg(format!("util::image_cache::tests::{name}"))
        .arg("--nocapture")
        .env(CHILD, "1")
        .status()
        .expect("run isolated image cache test");
    assert!(status.success(), "isolated {name} failed: {status}");
    false
}

fn default_sigint() -> Sigaction {
    let mut action = Sigaction::zeroed();
    action.sa_sigaction = SIG_DFL;
    // SAFETY: a valid signal mask for the action.
    assert_eq!(unsafe { sigemptyset(&raw mut action.sa_mask) }, 0);
    // SAFETY: valid SIGINT action, and room for the inherited one.
    let ret = unsafe { sigaction(SIGINT, &raw const action, ptr::null_mut()) };
    assert_eq!(ret, 0);
    action
}

#[test]
#[cfg_attr(miri, ignore = "libcurl and POSIX signal calls are foreign")]
fn interrupted_dns_restores_sigint() {
    if !in_child("interrupted_dns_restores_sigint") {
        return;
    }
    // SAFETY: this child runs one test and sets the environment before curl starts.
    unsafe { std::env::set_var("no_proxy", "*") };
    default_sigint();
    let mut easy = Easy::new().expect("curl handle");
    assert_eq!(
        easy.set_str(CURLOPT_URL, c"https://image-cancel.invalid/config"),
        CURLE_OK
    );
    // SAFETY: libcurl owns the static version information.
    let version = unsafe { curl_version_info(CURLVERSION_SECOND).as_ref() };
    if version.is_none_or(|version| version.age < CURLVERSION_SECOND || !version.ares.is_null())
        || easy.enable_quick_exit().is_none()
    {
        eprintln!("skipped: requires libcurl threaded DNS and quick cleanup");
        return;
    }
    // SAFETY: the current test thread stays live through the download.
    FETCH_THREAD.store(unsafe { libc::pthread_self() } as usize, Ordering::Relaxed);
    let before = Instant::now();
    let result = download_perform(&mut easy);
    assert_eq!(result, Err(-EINTR));
    assert!(before.elapsed() < Duration::from_secs(6));
    let action = DownloadSignal::current().expect("current action");
    assert_eq!(action.sa_sigaction, SIG_DFL);
    assert!(SENT_SIGINT.load(Ordering::Relaxed));
}

#[test]
#[cfg_attr(miri, ignore = "libcurl and POSIX signal calls are foreign")]
fn failed_dns_reports_io_error() {
    if !in_child("failed_dns_reports_io_error") {
        return;
    }
    // SAFETY: this child runs one test and sets the environment before curl starts.
    unsafe { std::env::set_var("no_proxy", "*") };
    default_sigint();
    let dir = crate::testutil::TempDir::new();
    let file = std::fs::File::create(dir.join("download")).expect("download file");
    let mut download = Download {
        fd: std::os::fd::AsRawFd::as_raw_fd(&file),
        err: 0,
        limit: 65,
        written: 0,
    };
    assert_eq!(
        download_https(c"https://image-fail.invalid/config", &mut download),
        -EIO
    );
    let action = DownloadSignal::current().expect("current action");
    assert_eq!(action.sa_sigaction, SIG_DFL);
}
