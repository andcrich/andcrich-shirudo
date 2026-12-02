// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The config image cache: an image's four
//! parts fetched over HTTPS or copied from a local path into a sealed
//! staging directory, verified through a dm-verity mapping, and published
//! under the image's root hash.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::MaybeUninit;
use core::ptr;
use std::ffi::CString;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::errno::{EEXIST, EFBIG, EINTR, EINVAL, EIO, EKEYREJECTED, ENAMETOOLONG, text};
use crate::sys::curl::{
    CURLE_OK, CURLOPT_CONNECTTIMEOUT, CURLOPT_FAILONERROR, CURLOPT_FOLLOWLOCATION,
    CURLOPT_LOW_SPEED_LIMIT, CURLOPT_LOW_SPEED_TIME, CURLOPT_MAXREDIRS, CURLOPT_PROTOCOLS_STR,
    CURLOPT_REDIR_PROTOCOLS_STR, CURLOPT_URL,
};
use crate::sys::libc::Zeroed;
use crate::sys::libc::{
    AT_EMPTY_PATH, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY,
    O_WRONLY, PATH_MAX, S_IFMT, S_IFREG, SIG_DFL, SIGINT, STATX_BASIC_STATS, Sigaction, Statx,
    close, errno, fsetxattr, fsync, link, mkdtemp, open, read, rmdir, sigaction, sigemptyset,
    statx, unlink,
};
use crate::text::strscpy;
use crate::util::config_image::{ConfigImageOpen, MAX_BYTES, SIG_MAX};
use crate::util::config_update::ConfigUpdateTarget;
use crate::util::curl::Easy;
use crate::util::dm_verity::{self, DmVerity};
use crate::util::hex::encode;
use crate::util::io::write_complete;
use crate::util::seal;
pub(crate) use crate::util::seal::{LABEL as SEAL_LABEL, XATTR as XATTR_SEAL};
use crate::util::tls_openssl::tls_curl_policy;

/// `IMAGE_CACHE_DIR` of util/paths.h.
const IMAGE_CACHE_DIR: &CStr = c"/var/lib/shirudo/images";

/// The parts of an image, each with the most a fetch of it may write.
const FILES: [(&CStr, u64); 4] = [
    (c".roothash", 65),
    (c".p7s", SIG_MAX),
    (c".img", MAX_BYTES),
    (c".verity", MAX_BYTES),
];

/// `struct image_download`: the file a fetch writes, why its last write
/// was refused, and how much it may and did write.
struct Download {
    fd: c_int,
    err: c_int,
    limit: u64,
    written: u64,
}

/// A resolver thread may receive a process-directed SIGINT.
static DOWNLOAD_INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn download_sigint(_: c_int) {
    DOWNLOAD_INTERRUPTED.store(true, Ordering::Relaxed);
}

/// The inherited SIGINT action, restored after the transfer.
struct DownloadSignal {
    previous: Sigaction,
    active: bool,
}

impl DownloadSignal {
    fn current() -> Result<Sigaction, c_int> {
        let mut previous = Sigaction::zeroed();
        // SAFETY: room for the current action; a null new action queries it.
        if unsafe { sigaction(SIGINT, ptr::null(), &raw mut previous) } != 0 {
            return Err(-errno());
        }
        Ok(previous)
    }

    fn install(previous: Sigaction) -> Result<Self, c_int> {
        let mut action = Sigaction::zeroed();
        action.sa_sigaction = download_sigint as *const () as usize;
        // SAFETY: room for the empty signal mask.
        if unsafe { sigemptyset(&raw mut action.sa_mask) } != 0 {
            return Err(-errno());
        }
        // SAFETY: the complete action and a handler that only sets an atomic.
        if unsafe { sigaction(SIGINT, &raw const action, ptr::null_mut()) } != 0 {
            return Err(-errno());
        }
        Ok(DownloadSignal {
            previous,
            active: true,
        })
    }

    fn restore(&mut self) -> Result<(), c_int> {
        if self.active {
            // SAFETY: the action saved before the handler was installed.
            if unsafe { sigaction(SIGINT, &raw const self.previous, ptr::null_mut()) } != 0 {
                return Err(-errno());
            }
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for DownloadSignal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Run one transfer while a stalled DNS resolver cannot hold SIGINT
/// cleanup indefinitely. A nondefault inherited action keeps its owner.
fn download_perform(easy: &mut Easy<'_>) -> Result<c_int, c_int> {
    let previous = DownloadSignal::current()?;
    if previous.sa_sigaction != SIG_DFL {
        return Ok(easy.perform());
    }
    let Some(version) = easy.enable_quick_exit() else {
        return Ok(easy.perform());
    };
    DOWNLOAD_INTERRUPTED.store(false, Ordering::Relaxed);
    let mut signal = DownloadSignal::install(previous)?;
    let result = easy.perform_polling(version, &DOWNLOAD_INTERRUPTED);
    signal.restore()?;
    if DOWNLOAD_INTERRUPTED.load(Ordering::Relaxed) {
        Err(-EINTR)
    } else {
        result
    }
}

/// `data` written to the download's file: all of it, or 0 with why into
/// `err`.
fn download_write(data: &[u8], d: &mut Download) -> usize {
    let bytes = data.len();
    if bytes as u64 > d.limit - d.written {
        d.err = -EFBIG;
        return 0;
    }
    // SAFETY: the download's fd, which fetch_file() opened and holds
    // open through the transfer.
    let fd = unsafe { BorrowedFd::borrow_raw(d.fd) };
    if let Err(err) = write_complete(fd, data) {
        d.err = err;
        return 0;
    }
    d.written += bytes as u64;
    bytes
}

/// download_write() as curl's write callback.
///
/// # Safety
///
/// `data` holds `size * count` bytes and `ctx` is the download.
unsafe extern "C" fn curl_write(
    data: *mut c_char,
    size: usize,
    count: usize,
    ctx: *mut c_void,
) -> usize {
    // SAFETY: the download handed to curl, which nothing else touches
    // during the transfer.
    let d = unsafe { &mut *ctx.cast::<Download>() };
    let Some(bytes) = size.checked_mul(count) else {
        d.err = -EFBIG;
        return 0;
    };
    // SAFETY: the bytes curl hands over.
    download_write(unsafe { crate::ffi::slice(data.cast::<u8>(), bytes) }, d)
}

/// The file at the HTTPS URL `source` into the download.
fn download_https(source: &CStr, d: &mut Download) -> c_int {
    let mut easy = match Easy::new() {
        Ok(easy) => easy,
        Err(err) => return err,
    };
    if let Err(err) = tls_curl_policy(&mut easy, None) {
        return err;
    }
    if easy.set_str(CURLOPT_URL, source) != CURLE_OK
        || easy.set_str(CURLOPT_PROTOCOLS_STR, c"https") != CURLE_OK
        || easy.set_str(CURLOPT_REDIR_PROTOCOLS_STR, c"https") != CURLE_OK
        || easy.set_long(CURLOPT_FOLLOWLOCATION, 1) != CURLE_OK
        || easy.set_long(CURLOPT_MAXREDIRS, 5) != CURLE_OK
        || easy.set_long(CURLOPT_FAILONERROR, 1) != CURLE_OK
        || easy.set_long(CURLOPT_CONNECTTIMEOUT, 30) != CURLE_OK
        || easy.set_long(CURLOPT_LOW_SPEED_LIMIT, 1024) != CURLE_OK
        || easy.set_long(CURLOPT_LOW_SPEED_TIME, 60) != CURLE_OK
    {
        return -EINVAL;
    }
    // SAFETY: curl_write() takes its data for the download, which
    // outlives the handle and which nothing else touches while the
    // transfer runs.
    if unsafe { easy.set_write(curl_write, ptr::from_mut(d)) } != CURLE_OK {
        return -EINVAL;
    }
    match download_perform(&mut easy) {
        Ok(CURLE_OK) => 0,
        Ok(_) => {
            if d.err != 0 {
                d.err
            } else {
                -EIO
            }
        }
        Err(err) => err,
    }
}

/// The regular file at `source`, no larger than the download may be,
/// into the download.
///
/// # Safety
///
/// `source` is a C string.
unsafe fn copy_local(source: *const c_char, d: &mut Download) -> c_int {
    let mut buffer = [0u8; 65536];
    let mut st = Statx::zeroed();
    let mut ret = 0;

    // SAFETY: the caller's C string.
    let fd = unsafe { open(source, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) };
    if fd < 0 {
        return -errno();
    }
    // SAFETY: the file's fd, and room for its state.
    if unsafe { statx(fd, c"".as_ptr(), AT_EMPTY_PATH, STATX_BASIC_STATS, &mut st) } != 0 {
        ret = -errno();
    } else if st.stx_mode & S_IFMT != S_IFREG || (st.stx_size as i64) < 0 || st.stx_size > d.limit {
        ret = -EINVAL;
    } else {
        loop {
            // SAFETY: the file's fd, and the buffer's room.
            let n = unsafe { read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };

            if n == 0 {
                break;
            }
            if n < 0 {
                if errno() == EINTR {
                    continue;
                }
                ret = -errno();
                break;
            }
            if download_write(&buffer[..n as usize], d) != n as usize {
                ret = d.err;
                break;
            }
        }
    }
    // SAFETY: the file's fd, closed once.
    unsafe { close(fd) };
    ret
}

/// The part at `source` into a new sealed file at `destination`, of at
/// most `max` bytes.
///
/// # Safety
///
/// `source` and `destination` are C strings.
unsafe fn fetch_file(source: *const c_char, destination: *const c_char, max: u64) -> c_int {
    let mut d = Download {
        fd: 0,
        err: 0,
        limit: max,
        written: 0,
    };

    // SAFETY: the caller's C string, and a mode for the file it creates.
    let fd = unsafe {
        open(
            destination,
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        return -errno();
    }
    d.fd = fd;
    // SAFETY: the file's fd, the attribute's name, and its value.
    let mut ret = if unsafe {
        fsetxattr(
            fd,
            XATTR_SEAL.as_ptr(),
            SEAL_LABEL.as_ptr().cast(),
            SEAL_LABEL.to_bytes().len(),
            0,
        )
    } != 0
    {
        -errno()
    } else {
        0
    };
    if ret == 0 {
        // SAFETY: the caller's C string.
        let url = unsafe { CStr::from_ptr(source) };
        ret = if url.to_bytes().starts_with(b"https://") {
            download_https(url, &mut d)
        } else {
            // SAFETY: as above.
            unsafe { copy_local(source, &mut d) }
        };
    }
    // SAFETY: the file's fd.
    if ret == 0 && unsafe { fsync(fd) } != 0 {
        ret = -errno();
    }
    // SAFETY: the file's fd, closed once.
    unsafe { close(fd) };
    ret
}

/// Remove the four known files and then their staging directory.
fn remove_staging(staging: &CStr) -> c_int {
    for (suffix, _) in FILES {
        let bytes = [staging.to_bytes(), b"/image", suffix.to_bytes()].concat();
        let Ok(path) = CString::new(bytes) else {
            return -EINVAL;
        };
        // SAFETY: a complete staging file name; absence is harmless here.
        unsafe { unlink(path.as_ptr()) };
    }
    // SAFETY: the staging directory, after its known files are removed.
    if unsafe { rmdir(staging.as_ptr()) } != 0 {
        -errno()
    } else {
        0
    }
}

/// The mapping used to check an incoming image is named after staging.
fn incoming_mapping_name(staging: &CStr) -> Result<CString, c_int> {
    let base = staging
        .to_bytes()
        .rsplit(|&byte| byte == b'/')
        .next()
        .unwrap_or_default();
    let bytes = [b"shirudo-verify-".as_slice(), base].concat();
    if bytes.len() >= 128 {
        return Err(-ENAMETOOLONG);
    }
    CString::new(bytes).map_err(|_| -EINVAL)
}

/// The image opened from the staging directory checked through a
/// dm-verity mapping of its own, which is removed after.
fn verify_incoming(opened: &ConfigImageOpen, staging: &CStr) -> c_int {
    // SAFETY: a structure of integers and arrays, zeroed as `= {}` does.
    let mut device: DmVerity = unsafe { MaybeUninit::zeroed().assume_init() };
    let name = match incoming_mapping_name(staging) {
        Ok(name) => name,
        Err(err) => return err,
    };

    device.data_loop_fd = -1;
    device.hash_loop_fd = -1;
    let ret = dm_verity::place(dm_verity::create(opened, &name), &mut device);
    if ret != 0 {
        return ret;
    }
    let ret = dm_verity::verify(&device, opened);
    let cleanup = dm_verity::remove(&mut device, true);
    if cleanup != 0 {
        crate::log::warn(
            format!("image: cannot remove incoming mapping: {}", text(cleanup)).as_bytes(),
        );
    }
    dm_verity::close_loops(&mut device);
    if ret != 0 { ret } else { cleanup }
}

/// image_cache_fetch(): the image at `source` fetched, verified and
/// published under its root hash, which with its cache prefix goes into
/// `target`.
///
/// # Safety
///
/// `source` is a C string.
unsafe fn fetch(
    source: *const c_char,
    target: &mut ConfigUpdateTarget,
    verify: &mut dyn FnMut(&ConfigImageOpen) -> c_int,
) -> c_int {
    let mut staging = *b"/var/lib/shirudo/images/incoming-XXXXXX\0";
    let mut incoming = [0u8; PATH_MAX];
    let mut from = [0u8; PATH_MAX];
    let mut to = [0u8; PATH_MAX];
    let mut hex = [0u8; 65];
    let mut dir = -1;
    let mut ret;
    let staging_p = staging.as_mut_ptr().cast::<c_char>();

    // SAFETY: the template, which mkdtemp() fills in.
    if unsafe { mkdtemp(staging_p) }.is_null() {
        return -errno();
    }
    // SAFETY: C strings, and rooms with their sizes and the C's formats
    // with what they convert.
    unsafe {
        'out: {
            ret = seal::label(CStr::from_ptr(staging_p)).err().unwrap_or(0);
            if ret != 0 {
                break 'out;
            }
            if crate::text::csprintf!(
                incoming.as_mut_ptr().cast(),
                incoming.len(),
                c"%s/image".as_ptr(),
                staging_p,
            ) < 0
            {
                ret = -ENAMETOOLONG;
                break 'out;
            }
            for (suffix, max) in FILES {
                if crate::text::csprintf!(
                    from.as_mut_ptr().cast(),
                    from.len(),
                    c"%s%s".as_ptr(),
                    source,
                    suffix.as_ptr(),
                ) < 0
                    || crate::text::csprintf!(
                        to.as_mut_ptr().cast(),
                        to.len(),
                        c"%s%s".as_ptr(),
                        incoming.as_ptr(),
                        suffix.as_ptr(),
                    ) < 0
                {
                    ret = -ENAMETOOLONG;
                    break 'out;
                }
                ret = fetch_file(from.as_ptr().cast(), to.as_ptr().cast(), max);
                if ret != 0 {
                    break 'out;
                }
            }
            let opened = match ConfigImageOpen::open(
                CStr::from_bytes_until_nul(&incoming).unwrap_or_default(),
                None,
            ) {
                Ok(opened) => opened,
                Err(err) => {
                    ret = err;
                    break 'out;
                }
            };
            ret = verify(&opened);
            if ret == 0 {
                ret = verify_incoming(&opened, CStr::from_ptr(staging_p));
            }
            if ret == 0 {
                target.root_hash = opened.image.root_hash;
                let _ = strscpy(&mut hex, &encode(&target.root_hash));
                if crate::text::csprintf!(
                    target.prefix.as_mut_ptr().cast(),
                    target.prefix.len(),
                    c"%s/%s".as_ptr(),
                    IMAGE_CACHE_DIR.as_ptr(),
                    hex.as_ptr(),
                ) < 0
                {
                    ret = -ENAMETOOLONG;
                }
            }
            drop(opened);
            if ret != 0 {
                break 'out;
            }
            for (suffix, _) in FILES {
                if crate::text::csprintf!(
                    from.as_mut_ptr().cast(),
                    from.len(),
                    c"%s%s".as_ptr(),
                    incoming.as_ptr(),
                    suffix.as_ptr(),
                ) < 0
                    || crate::text::csprintf!(
                        to.as_mut_ptr().cast(),
                        to.len(),
                        c"%s%s".as_ptr(),
                        target.prefix.as_ptr(),
                        suffix.as_ptr(),
                    ) < 0
                {
                    ret = -ENAMETOOLONG;
                    break 'out;
                }
                if link(from.as_ptr().cast(), to.as_ptr().cast()) != 0 && errno() != EEXIST {
                    ret = -errno();
                    break 'out;
                }
            }
            dir = open(
                IMAGE_CACHE_DIR.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
            );
            if dir < 0 || fsync(dir) != 0 {
                ret = -errno();
                break 'out;
            }
            ret = match ConfigImageOpen::open(
                CStr::from_bytes_until_nul(&target.prefix).unwrap_or_default(),
                None,
            ) {
                Ok(published) if published.image.root_hash != target.root_hash => -EKEYREJECTED,
                Ok(_) => 0,
                Err(err) => err,
            };
        }
        if dir >= 0 {
            close(dir);
        }
        let _ = remove_staging(CStr::from_ptr(staging_p));
    }
    ret
}

#[cfg(test)]
mod tests;

/// Fetches the config image at `source` into the cache, as `target`
/// then names it, `verify` authenticating its root before a kernel
/// mapping is made of it.
pub(crate) fn fetch_verified(
    source: &CStr,
    target: &mut ConfigUpdateTarget,
    mut verify: impl FnMut(&ConfigImageOpen) -> c_int,
) -> c_int {
    // SAFETY: a C string.
    unsafe { fetch(source.as_ptr(), target, &mut verify) }
}
