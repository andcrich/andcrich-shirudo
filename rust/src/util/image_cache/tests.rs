// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use std::ffi::{CString, OsStr};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::sys::curl::{CURLOPT_URL, curl_version_info};
use crate::util::config_image::ConfigImage;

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
    // A child can inherit another test's flock until exec closes its fd.
    let _serial = crate::testutil::serial();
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
    assert_eq!(result, Err(IMAGE_FETCH_INTERRUPTED));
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

#[test]
#[cfg_attr(miri, ignore = "sealed directory operations call libc")]
fn stale_staging_waits_for_mapping_cleanup_then_is_removed() {
    let dir = crate::testutil::TempDir::new();
    let stale = dir.join("incoming-stale0");
    std::fs::create_dir(&stale).expect("stale directory");
    std::fs::write(stale.join("image.roothash"), b"x").expect("staged file");
    let foreign = dir.join("incoming-stale00");
    std::fs::create_dir(&foreign).expect("foreign directory");
    let cache = std::fs::File::open(dir.join("")).expect("cache directory");
    let mut seen = Vec::new();

    remove_stale_staging(cache.as_fd(), |name| {
        seen.push(name.to_owned());
        -EIO
    });
    assert_eq!(seen, [c"incoming-stale0"]);
    assert!(stale.join("image.roothash").exists());
    assert_eq!(
        incoming_mapping_name(c"incoming-stale0"),
        Ok(c"shirudo-verify-incoming-stale0".to_owned())
    );

    remove_stale_staging(cache.as_fd(), |name| {
        assert_eq!(name, c"incoming-stale0");
        0
    });
    assert!(!stale.exists());
    assert!(foreign.exists());
}

#[test]
#[cfg_attr(miri, ignore = "directory rename and sync call libc")]
fn publication_keeps_all_parts_and_reuses_existing_root() {
    let dir = crate::testutil::TempDir::new();
    let cache = std::fs::File::open(dir.join("")).expect("cache directory");
    let root = CString::new("a".repeat(64)).expect("root name");

    for (stage, bytes) in [
        ("incoming-abcdef", b"first".as_slice()),
        ("incoming-ghijkl", b"second".as_slice()),
    ] {
        let path = dir.join(stage);
        std::fs::create_dir(&path).expect("staging directory");
        for (suffix, _) in FILES {
            let name = format!("image{}", suffix.to_string_lossy());
            std::fs::write(path.join(name), bytes).expect("staged part");
        }
    }

    assert_eq!(publish_image(cache.as_fd(), c"incoming-abcdef", &root), 0);
    for (suffix, _) in FILES {
        let name = format!("image{}", suffix.to_string_lossy());
        assert_eq!(
            std::fs::read(dir.join(root.to_string_lossy().as_ref()).join(name)).expect("part"),
            b"first"
        );
    }
    assert_eq!(publish_image(cache.as_fd(), c"incoming-ghijkl", &root), 0);
    assert!(dir.join("incoming-ghijkl").exists());
    assert_eq!(remove_staging(cache.as_fd(), c"incoming-ghijkl"), 0);
    assert!(!dir.join("incoming-ghijkl").exists());
    assert_eq!(
        std::fs::read(dir.join(root.to_string_lossy().as_ref()).join("image.img")).expect("part"),
        b"first"
    );
}

/// Drive the entire cache fetch while replacing only kernel mapping,
/// seal-label and image-parser effects that need a privileged fixture.
#[derive(Default)]
struct FakeCacheIo {
    staging: Option<PathBuf>,
    mapping_error: c_int,
    removed: Vec<CString>,
    created: usize,
    verified: usize,
    opened: usize,
}

impl CacheIo for FakeCacheIo {
    fn label_dir(&mut self, path: &CStr) -> Result<(), c_int> {
        self.staging = Some(PathBuf::from(OsStr::from_bytes(path.to_bytes())));
        Ok(())
    }

    fn label_file(&mut self, _: c_int) -> c_int {
        0
    }

    fn open_image(&mut self, prefix: &CStr) -> Result<ConfigImageOpen, c_int> {
        let prefix = OsStr::from_bytes(prefix.to_bytes());
        let part = |suffix: &[u8]| {
            let mut name = prefix.as_bytes().to_vec();
            name.extend_from_slice(suffix);
            std::fs::File::open(OsStr::from_bytes(&name))
                .map_err(|e| -e.raw_os_error().unwrap_or(EIO))
        };
        let _root = part(b".roothash")?;
        let _signature = part(b".p7s")?;
        let data = part(b".img")?;
        let hash = part(b".verity")?;
        self.opened += 1;
        Ok(ConfigImageOpen {
            image: ConfigImage {
                data_blocks: 0,
                hash_blocks: 0,
                signed_root: false,
                salt: [0; 32],
                root_hash: [0; 32],
            },
            data,
            hash,
            signature: None,
        })
    }

    fn create_mapping(&mut self, _: &ConfigImageOpen, name: &CStr) -> Result<DmVerity, c_int> {
        let mut device = DmVerity::empty();
        strscpy(&mut device.name, name.to_bytes())?;
        self.created += 1;
        Ok(device)
    }

    fn verify_mapping(&mut self, _: &DmVerity, _: &ConfigImageOpen) -> c_int {
        self.verified += 1;
        0
    }

    fn remove_mapping(&mut self, device: &mut DmVerity, _: bool) -> c_int {
        self.removed
            .push(CString::new(crate::text::cstr(&device.name)).expect("mapping name"));
        self.mapping_error
    }
}

fn cache_dir(dir: &crate::testutil::TempDir) -> CString {
    std::fs::create_dir(dir.join("cache")).expect("cache directory");
    dir.cpath("cache")
}

#[test]
#[cfg_attr(
    miri,
    ignore = "libcurl, signals and sealed directory calls are foreign"
)]
fn whole_fetch_interrupt_removes_staging() {
    if !in_child("whole_fetch_interrupt_removes_staging") {
        return;
    }
    // SAFETY: this child sets its environment before curl starts.
    unsafe { std::env::set_var("no_proxy", "*") };
    default_sigint();
    let mut easy = Easy::new().expect("curl handle");
    // SAFETY: libcurl owns the static version information.
    let version = unsafe { curl_version_info(CURLVERSION_SECOND).as_ref() };
    if version.is_none_or(|version| version.age < CURLVERSION_SECOND || !version.ares.is_null())
        || easy.enable_quick_exit().is_none()
    {
        eprintln!("skipped: requires libcurl threaded DNS and quick cleanup");
        return;
    }
    // SAFETY: the current test thread stays live through the fetch.
    FETCH_THREAD.store(unsafe { libc::pthread_self() } as usize, Ordering::Relaxed);
    let dir = crate::testutil::TempDir::new();
    let cache = cache_dir(&dir);
    let mut target = ConfigUpdateTarget::zeroed();
    let mut ops = FakeCacheIo::default();
    let before = Instant::now();
    let ret = fetch_verified_with(
        &cache,
        c"https://image-cancel.invalid/config",
        &mut target,
        |_| panic!("verification must not run"),
        &mut ops,
    );
    assert_eq!(ret, IMAGE_FETCH_INTERRUPTED);
    assert!(before.elapsed() < Duration::from_secs(6));
    assert_eq!(
        DownloadSignal::current()
            .expect("current action")
            .sa_sigaction,
        SIG_DFL
    );
    assert!(SENT_SIGINT.load(Ordering::Relaxed));
    assert!(!ops.staging.expect("staging path").exists());
}

#[test]
#[cfg_attr(miri, ignore = "libcurl and sealed directory calls are foreign")]
fn whole_fetch_failed_dns_removes_staging() {
    if !in_child("whole_fetch_failed_dns_removes_staging") {
        return;
    }
    // SAFETY: this child sets its environment before curl starts.
    unsafe { std::env::set_var("no_proxy", "*") };
    default_sigint();
    let dir = crate::testutil::TempDir::new();
    let cache = cache_dir(&dir);
    let mut target = ConfigUpdateTarget::zeroed();
    let mut ops = FakeCacheIo::default();
    let ret = fetch_verified_with(
        &cache,
        c"https://image-fail.invalid/config",
        &mut target,
        |_| panic!("verification must not run"),
        &mut ops,
    );
    assert_eq!(ret, -EIO);
    assert!(!ops.staging.expect("staging path").exists());
}

#[test]
#[cfg_attr(miri, ignore = "sealed directory operations call libc")]
fn whole_fetch_retries_stale_cleanup_and_removes_its_own_staging() {
    let dir = crate::testutil::TempDir::new();
    let cache = cache_dir(&dir);
    let stale = dir.join("cache/incoming-stale0");
    std::fs::create_dir(&stale).expect("stale directory");
    std::fs::write(stale.join("image.roothash"), b"x").expect("stale part");
    let mut target = ConfigUpdateTarget::zeroed();
    let mut ops = FakeCacheIo {
        mapping_error: -EIO,
        ..Default::default()
    };
    let source = c"/dev/null/no-image";
    assert_eq!(
        fetch_verified_with(
            &cache,
            source,
            &mut target,
            |_| panic!("verification must not run"),
            &mut ops
        ),
        -crate::errno::ENOTDIR
    );
    assert!(stale.join("image.roothash").exists());
    assert_eq!(ops.removed, [c"shirudo-verify-incoming-stale0"]);
    assert!(!ops.staging.take().expect("first staging path").exists());
    ops.mapping_error = -ENXIO;
    assert_eq!(
        fetch_verified_with(
            &cache,
            source,
            &mut target,
            |_| panic!("verification must not run"),
            &mut ops
        ),
        -crate::errno::ENOTDIR
    );
    assert_eq!(
        ops.removed,
        [
            c"shirudo-verify-incoming-stale0",
            c"shirudo-verify-incoming-stale0"
        ]
    );
    assert!(!stale.exists());
    assert!(!ops.staging.expect("second staging path").exists());
}

#[test]
#[cfg_attr(miri, ignore = "sealed directory operations call libc")]
fn whole_fetch_publishes_reopens_and_reuses_image() {
    let dir = crate::testutil::TempDir::new();
    let cache = cache_dir(&dir);
    let source = dir.cpath("source");
    for (suffix, _) in FILES {
        let name = format!("source{}", suffix.to_string_lossy());
        std::fs::write(dir.join(&name), b"x").expect("source part");
    }
    let mut target = ConfigUpdateTarget::zeroed();
    let mut ops = FakeCacheIo::default();
    let mut callback_calls = 0;
    for _ in 0..2 {
        assert_eq!(
            fetch_verified_with(
                &cache,
                &source,
                &mut target,
                |_| {
                    callback_calls += 1;
                    0
                },
                &mut ops
            ),
            0
        );
    }
    assert_eq!(callback_calls, 2);
    assert_eq!(ops.created, 2);
    assert_eq!(ops.verified, 2);
    assert_eq!(ops.opened, 4);
    assert_eq!(ops.removed.len(), 2);
    let prefix = CStr::from_bytes_until_nul(&target.prefix).expect("target prefix");
    let prefix = OsStr::from_bytes(prefix.to_bytes());
    for (suffix, _) in FILES {
        let mut path = prefix.as_bytes().to_vec();
        path.extend_from_slice(suffix.to_bytes());
        assert_eq!(
            std::fs::read(OsStr::from_bytes(&path)).expect("published part"),
            b"x"
        );
    }
    let cache_entries: Vec<_> = std::fs::read_dir(dir.join("cache"))
        .expect("cache entries")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(cache_entries.len(), 1);
    assert_eq!(cache_entries[0].as_bytes(), b"0".repeat(64));
    assert!(!ops.staging.expect("last staging path").exists());
}
