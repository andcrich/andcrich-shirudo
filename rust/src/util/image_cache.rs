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
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::errno::{
    EEXIST, EFBIG, EINTR, EINVAL, EIO, EKEYREJECTED, ENAMETOOLONG, ENOENT, ENXIO, text,
};
use crate::sys::curl::{
    CURLE_OK, CURLOPT_CONNECTTIMEOUT, CURLOPT_FAILONERROR, CURLOPT_FOLLOWLOCATION,
    CURLOPT_LOW_SPEED_LIMIT, CURLOPT_LOW_SPEED_TIME, CURLOPT_MAXREDIRS, CURLOPT_PROTOCOLS_STR,
    CURLOPT_REDIR_PROTOCOLS_STR, CURLOPT_URL,
};
use crate::sys::libc::Zeroed;
use crate::sys::libc::{
    AT_EMPTY_PATH, AT_REMOVEDIR, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK,
    O_RDONLY, O_WRONLY, PATH_MAX, RENAME_NOREPLACE, S_IFMT, S_IFREG, SIG_DFL, SIGINT,
    STATX_BASIC_STATS, Sigaction, Statx, close, errno, fsetxattr, fsync, mkdtemp, open, read,
    renameat2, sigaction, sigemptyset, statx, unlinkat,
};
use crate::text::strscpy;
use crate::util::config_image::{ConfigImageOpen, MAX_BYTES, SIG_MAX};
use crate::util::config_update::ConfigUpdateTarget;
use crate::util::curl::Easy;
use crate::util::dm_verity::{self, DmVerity};
use crate::util::hex::encode;
use crate::util::io::{DirStream, write_complete};
use crate::util::seal;
pub(crate) use crate::util::seal::{LABEL as SEAL_LABEL, XATTR as XATTR_SEAL};
use crate::util::tls_openssl::tls_curl_policy;

/// Returned only when the HTTPS transfer caught SIGINT.
pub(crate) const IMAGE_FETCH_INTERRUPTED: c_int = 1;

/// The parts of an image, each with the most a fetch of it may write.
const FILES: [(&CStr, u64); 4] = [
    (c".roothash", 65),
    (c".p7s", SIG_MAX),
    (c".img", MAX_BYTES),
    (c".verity", MAX_BYTES),
];

/// The external effects a cache fetch needs. Tests substitute these so
/// they can exercise the complete fetch without a device-mapper target.
trait CacheIo {
    fn label_dir(&mut self, path: &CStr) -> Result<(), c_int>;
    fn label_file(&mut self, fd: c_int) -> c_int;
    fn open_image(&mut self, prefix: &CStr) -> Result<ConfigImageOpen, c_int>;
    fn create_mapping(&mut self, image: &ConfigImageOpen, name: &CStr) -> Result<DmVerity, c_int>;
    fn verify_mapping(&mut self, device: &DmVerity, image: &ConfigImageOpen) -> c_int;
    fn remove_mapping(&mut self, device: &mut DmVerity, deferred: bool) -> c_int;
}

struct RealCacheIo;

impl CacheIo for RealCacheIo {
    fn label_dir(&mut self, path: &CStr) -> Result<(), c_int> {
        seal::label(path)
    }

    fn label_file(&mut self, fd: c_int) -> c_int {
        // SAFETY: the newly opened destination fd and the fixed seal attribute.
        if unsafe {
            fsetxattr(
                fd,
                XATTR_SEAL.as_ptr(),
                SEAL_LABEL.as_ptr().cast(),
                SEAL_LABEL.to_bytes().len(),
                0,
            )
        } == 0
        {
            0
        } else {
            -errno()
        }
    }

    fn open_image(&mut self, prefix: &CStr) -> Result<ConfigImageOpen, c_int> {
        ConfigImageOpen::open(prefix, None)
    }

    fn create_mapping(&mut self, image: &ConfigImageOpen, name: &CStr) -> Result<DmVerity, c_int> {
        dm_verity::create(image, name)
    }

    fn verify_mapping(&mut self, device: &DmVerity, image: &ConfigImageOpen) -> c_int {
        dm_verity::verify(device, image)
    }

    fn remove_mapping(&mut self, device: &mut DmVerity, deferred: bool) -> c_int {
        dm_verity::remove(device, deferred)
    }
}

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
        Err(IMAGE_FETCH_INTERRUPTED)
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
unsafe fn fetch_file(
    source: *const c_char,
    destination: *const c_char,
    max: u64,
    ops: &mut impl CacheIo,
) -> c_int {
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
    let mut ret = ops.label_file(fd);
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

/// Remove a known staging directory through its open cache parent.
fn remove_staging(cache: BorrowedFd<'_>, staging: &CStr) -> c_int {
    let dir = match seal::open_child(cache, staging, O_RDONLY | O_DIRECTORY) {
        Ok(dir) => dir,
        Err(err) if err == -ENOENT => return 0,
        Err(err) => return err,
    };
    let mut ret = 0;
    for (suffix, _) in FILES {
        let Ok(name) = CString::new([b"image".as_slice(), suffix.to_bytes()].concat()) else {
            return -EINVAL;
        };
        // SAFETY: the held staging directory and one known relative file name.
        if unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0
            && errno() != ENOENT
            && ret == 0
        {
            ret = -errno();
        }
    }
    drop(dir);
    // SAFETY: the held cache directory and the known staging child.
    if unsafe { unlinkat(cache.as_raw_fd(), staging.as_ptr(), AT_REMOVEDIR) } != 0 && ret == 0 {
        ret = -errno();
    }
    ret
}

/// The mapping used to check an incoming image is named after staging.
fn incoming_mapping_name(staging: &CStr) -> Result<CString, c_int> {
    let bytes = [b"shirudo-verify-".as_slice(), staging.to_bytes()].concat();
    if bytes.len() >= 128 {
        return Err(-ENAMETOOLONG);
    }
    CString::new(bytes).map_err(|_| -EINVAL)
}

/// Remove a leftover mapping of an earlier staging directory.
fn remove_stale_mapping(staging: &CStr, ops: &mut impl CacheIo) -> c_int {
    let mut device = DmVerity::empty();
    let name = match incoming_mapping_name(staging) {
        Ok(name) => name,
        Err(err) => return err,
    };
    if strscpy(&mut device.name, name.to_bytes()).is_err() {
        return -ENAMETOOLONG;
    }
    let ret = ops.remove_mapping(&mut device, true);
    if ret == -ENXIO { 0 } else { ret }
}

fn staging_name(name: &[u8]) -> bool {
    name.strip_prefix(b"incoming-")
        .is_some_and(|suffix| suffix.len() == 6 && suffix.iter().all(u8::is_ascii_alphanumeric))
}

/// Reap only staging names this cache creates. A failed mapping removal
/// leaves the directory for a later retry.
fn remove_stale_staging(cache: BorrowedFd<'_>, mut remove_mapping: impl FnMut(&CStr) -> c_int) {
    let Ok(mut stream) = DirStream::open_at(cache) else {
        return;
    };
    while let Ok(Some(bytes)) = stream.next_name() {
        if !staging_name(&bytes) {
            continue;
        }
        let Ok(name) = CString::new(bytes) else {
            continue;
        };
        let Ok(dir) = seal::open_child(cache, &name, O_RDONLY | O_DIRECTORY) else {
            continue;
        };
        drop(dir);
        let mut ret = remove_mapping(&name);
        if ret == 0 {
            ret = remove_staging(cache, &name);
        }
        if ret != 0 {
            crate::log::warn(
                format!(
                    "image: cannot remove stale staging {}: {}",
                    name.to_string_lossy(),
                    text(ret)
                )
                .as_bytes(),
            );
        }
    }
}

/// Publish all four files in one rename, or use an existing root directory.
fn publish_image(cache: BorrowedFd<'_>, staging: &CStr, root: &CStr) -> c_int {
    let dir = match seal::open_child(cache, staging, O_RDONLY | O_DIRECTORY) {
        Ok(dir) => dir,
        Err(err) => return err,
    };
    // SAFETY: the held staging directory.
    let ret = if unsafe { fsync(dir.as_raw_fd()) } != 0 {
        -errno()
    } else {
        0
    };
    drop(dir);
    if ret != 0 {
        return ret;
    }
    // SAFETY: both names belong to the held cache directory.
    if unsafe {
        renameat2(
            cache.as_raw_fd(),
            staging.as_ptr(),
            cache.as_raw_fd(),
            root.as_ptr(),
            RENAME_NOREPLACE,
        )
    } != 0
        && errno() != EEXIST
    {
        return -errno();
    }
    // SAFETY: the held cache directory after the rename.
    if unsafe { fsync(cache.as_raw_fd()) } != 0 {
        return -errno();
    }
    0
}

/// The image opened from the staging directory checked through a
/// dm-verity mapping of its own, which is removed after.
fn verify_incoming(
    opened: &ConfigImageOpen,
    staging: &CStr,
    keep_staging: &mut bool,
    ops: &mut impl CacheIo,
) -> c_int {
    // SAFETY: a structure of integers and arrays, zeroed as `= {}` does.
    let mut device: DmVerity = unsafe { MaybeUninit::zeroed().assume_init() };
    let name = match incoming_mapping_name(staging) {
        Ok(name) => name,
        Err(err) => return err,
    };

    device.data_loop_fd = -1;
    device.hash_loop_fd = -1;
    *keep_staging = true;
    let ret = dm_verity::place(ops.create_mapping(opened, &name), &mut device);
    if ret != 0 {
        return ret;
    }
    let ret = ops.verify_mapping(&device, opened);
    let cleanup = ops.remove_mapping(&mut device, true);
    if cleanup != 0 {
        crate::log::warn(
            format!("image: cannot remove incoming mapping: {}", text(cleanup)).as_bytes(),
        );
    } else {
        *keep_staging = false;
    }
    dm_verity::close_loops(&mut device);
    if ret != 0 { ret } else { cleanup }
}

/// Join trusted path components within PATH_MAX.
fn joined(parts: &[&[u8]]) -> Result<CString, c_int> {
    let len = parts
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len()))
        .ok_or(-ENAMETOOLONG)?;
    if len >= PATH_MAX {
        return Err(-ENAMETOOLONG);
    }
    let mut bytes = Vec::with_capacity(len);
    for part in parts {
        bytes.extend_from_slice(part);
    }
    CString::new(bytes).map_err(|_| -EINVAL)
}

/// Fetch, verify, then publish one whole staging directory.
fn fetch_into(
    cache: BorrowedFd<'_>,
    cache_path: &CStr,
    source: &CStr,
    staging: &CStr,
    target: &mut ConfigUpdateTarget,
    verify: &mut dyn FnMut(&ConfigImageOpen) -> c_int,
    ops: &mut impl CacheIo,
) -> c_int {
    let Some(name) = staging
        .to_bytes()
        .strip_prefix(cache_path.to_bytes())
        .and_then(|rest| rest.strip_prefix(b"/"))
    else {
        return -EINVAL;
    };
    let Ok(name) = CString::new(name) else {
        return -EINVAL;
    };
    let mut keep_staging = false;
    let result = (|| -> Result<(), c_int> {
        ops.label_dir(staging)?;
        let incoming = joined(&[staging.to_bytes(), b"/image"])?;
        for (suffix, max) in FILES {
            let from = joined(&[source.to_bytes(), suffix.to_bytes()])?;
            let to = joined(&[incoming.to_bytes(), suffix.to_bytes()])?;
            // SAFETY: complete paths, with the destination inside staging.
            let ret = unsafe { fetch_file(from.as_ptr(), to.as_ptr(), max, ops) };
            if ret != 0 {
                return Err(ret);
            }
        }
        let opened = ops.open_image(&incoming)?;
        let ret = verify(&opened);
        if ret != 0 {
            return Err(ret);
        }
        let ret = verify_incoming(&opened, &name, &mut keep_staging, ops);
        if ret != 0 {
            return Err(ret);
        }
        target.root_hash = opened.image.root_hash;
        let root = CString::new(encode(&target.root_hash)).map_err(|_| -EINVAL)?;
        let prefix = joined(&[cache_path.to_bytes(), b"/", root.to_bytes(), b"/image"])?;
        strscpy(&mut target.prefix, prefix.to_bytes()).map_err(|_| -ENAMETOOLONG)?;
        drop(opened);
        let ret = publish_image(cache, &name, &root);
        if ret != 0 {
            return Err(ret);
        }
        let published = ops.open_image(&prefix)?;
        if published.image.root_hash != target.root_hash {
            return Err(-EKEYREJECTED);
        }
        Ok(())
    })();
    if !keep_staging {
        let cleanup = remove_staging(cache, &name);
        if cleanup != 0 {
            crate::log::warn(
                format!(
                    "image: cannot remove staging {}: {}",
                    name.to_string_lossy(),
                    text(cleanup)
                )
                .as_bytes(),
            );
        }
    }
    result.err().unwrap_or(0)
}

#[cfg(test)]
mod tests;

/// Fetch into the sealed cache while the caller holds the update lock.
pub(crate) fn fetch_verified(
    cache_path: &CStr,
    source: &CStr,
    target: &mut ConfigUpdateTarget,
    verify: impl FnMut(&ConfigImageOpen) -> c_int,
) -> c_int {
    fetch_verified_with(cache_path, source, target, verify, &mut RealCacheIo)
}

fn fetch_verified_with(
    cache_path: &CStr,
    source: &CStr,
    target: &mut ConfigUpdateTarget,
    mut verify: impl FnMut(&ConfigImageOpen) -> c_int,
    ops: &mut impl CacheIo,
) -> c_int {
    let template = match joined(&[cache_path.to_bytes(), b"/incoming-XXXXXX"]) {
        Ok(template) => template,
        Err(err) => return err,
    };
    // SAFETY: an existing directory, opened without following a link.
    let fd = unsafe {
        open(
            cache_path.as_ptr(),
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return -errno();
    }
    // SAFETY: the fd just opened, with no other owner.
    let cache = unsafe { OwnedFd::from_raw_fd(fd) };
    remove_stale_staging(cache.as_fd(), |name| remove_stale_mapping(name, ops));
    let mut staging = template.into_bytes_with_nul();
    // SAFETY: a writable, terminated mkdtemp template.
    if unsafe { mkdtemp(staging.as_mut_ptr().cast()) }.is_null() {
        return -errno();
    }
    let Ok(staging) = CStr::from_bytes_until_nul(&staging) else {
        return -EINVAL;
    };
    fetch_into(
        cache.as_fd(),
        cache_path,
        source,
        staging,
        target,
        &mut verify,
        ops,
    )
}
