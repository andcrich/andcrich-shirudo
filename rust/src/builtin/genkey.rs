// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! `shirudo genkey`: the operator's ML-DSA-87 signing key and the
//! self-signed X.509 certificate of its public half.

use core::ffi::{CStr, c_int};
use core::ptr;
use std::ffi::CString;
use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;

use foreign_types::ForeignType;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private};
use openssl::x509::{X509, X509Extension, X509NameBuilder, X509Ref};

use crate::errno::{
    EINVAL, ENAMETOOLONG, ENOENT, ENOSYS, EOPNOTSUPP, EPERM, EUCLEAN, describe, last_errno, text,
};
use crate::ffi::c_splice;
use crate::log;
use crate::sys::libc::Zeroed;
use crate::sys::libc::{
    AT_SYMLINK_NOFOLLOW, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY,
    O_WRONLY, RENAME_NOREPLACE, S_IFMT, S_IFREG, STATX_BASIC_STATS, Statx, errno, fsync, geteuid,
    linkat, open, openat, renameat, renameat2, statx, unlinkat,
};
use crate::util::crypto_openssl::{complain_stack, openssl_complain};
use crate::util::help::{Help, HelpSection};
use crate::util::identity;
use crate::util::io::{lock_exclusive, stat_fd};
use crate::util::options::{EXIT_USAGE, OPT_ARG, OPT_DONE, OPT_END, OptParser, OptSpec};
use crate::util::paths::{CERT_FILE, SIGNING_KEY_FILE, key_files, keys_dir};
use crate::util::seal;

const CERT_CN: &str = "shirudo";
const CERT_NO_EXPIRY: &str = "99991231235959Z";

/// ML-DSA-87 (FIPS 204, NIST category 5) is the only key type: the
/// kernel verifies it natively (CONFIG_CRYPTO_MLDSA) and the largest
/// parameter set gives a fleet-wide trust anchor that must outlive
/// hardware generations the most margin for about 2 KiB per signature.
/// Neither the smaller sets nor a classical algorithm are offered.
const GENKEY_ALG: &CStr = c"ML-DSA-87";

/// KEYS_DIR and the paths of `util/paths.h` the help names.
const KEYS_DIR_TEXT: &str = "/var/lib/shirudo/keys";
const KEYS_DIR: &CStr = c_splice!(KEYS_DIR_TEXT);
const KEYS_DIR_ENV: &str = "SHIRUDO_KEYS_DIR";
const NAME_MAX: usize = 255;
const NEW_KEY: &CStr = c"signing_key.pem.new";
const NEW_CERT: &CStr = c"cert.der.new";
const OLD_KEY: &CStr = c"signing_key.pem.old";

const USAGE: &CStr = c"shirudo genkey [--force] [--keys-dir <dir>]";
const SUMMARY: &CStr = c"Generate a self-signed X.509 certificate and an ML-DSA-87 (FIPS 204) \
    private key\nfor signing .upatch loader bytes. Operator-only; needs OpenSSL >= 3.5.";
const FOOTER: &CStr = c_splice!(
    "Default output paths:\n  ",
    KEYS_DIR_TEXT,
    "/signing_key.pem\n  ",
    KEYS_DIR_TEXT,
    "/cert.der\nIf unset on the command line, the ",
    KEYS_DIR_ENV,
    " environment variable\noverrides the default directory.",
);

/// A failure, logged from its parts.
fn err(parts: &[&[u8]]) {
    log::err(&parts.concat());
}

/// Make and open the keys directory, checking the default path for a
/// non-root user. The returned descriptor is the one installation locks.
fn open_keys_dir(keys_dir: &CStr) -> Result<OwnedFd, ()> {
    if keys_dir.to_bytes() == b"/" {
        err(&[b"keys dir cannot be /"]);
        return Err(());
    }
    let dir = seal::mkdir_open(keys_dir.to_bytes(), 0o700).map_err(|ret| {
        err(&[b"mkdir ", keys_dir.to_bytes(), b": ", text(ret).as_bytes()]);
    })?;
    if euid() == 0 || keys_dir.to_bytes() != KEYS_DIR.to_bytes() {
        return Ok(dir);
    }
    drop(dir);
    check_user_keys_dir(keys_dir.to_bytes()).map_err(|ret| {
        err(&[
            b"genkey: default keys dir ",
            KEYS_DIR.to_bytes(),
            b" is not safe for user key generation: ",
            text(ret).as_bytes(),
        ]);
        err(&[b"it must be owned by the current user and not writable by group or others"]);
        err(&[b"rerun with sudo or pass --keys-dir <dir>"]);
    })
}

/// The effective uid, asked each time the C's conditions asked it.
fn euid() -> u32 {
    // SAFETY: a call that takes nothing.
    unsafe { geteuid() }
}

/// The directory `name` under `dir`, a link not followed, or / for no
/// `dir`; and its status.
fn open_dir(dir: Option<&OwnedFd>, name: &[u8]) -> Result<(OwnedFd, Statx), c_int> {
    let name = CString::new(name).map_err(|_| -EINVAL)?;
    let fd = match dir {
        // SAFETY: a C string and flags.
        None => unsafe { open(name.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) },
        // SAFETY: an open directory, a C string and flags.
        Some(dir) => unsafe {
            openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
            )
        },
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: the fd just opened, owned from here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = stat_fd(fd.as_fd())?;
    Ok((fd, st))
}

/// Whether the default keys directory may take a user's key: every
/// directory from / down root's or the user's, the last the user's, and
/// none writable by group or others.
fn check_user_keys_dir(keys_dir: &[u8]) -> Result<OwnedFd, c_int> {
    let Some(rest) = keys_dir.strip_prefix(b"/") else {
        return Err(-EINVAL);
    };
    let (mut dir, st) = open_dir(None, b"/")?;
    if st.stx_uid != 0 || st.stx_mode & 0o022 != 0 {
        return Err(-EPERM);
    }
    let names: Vec<&[u8]> = rest
        .split(|&c| c == b'/')
        .filter(|n| !n.is_empty())
        .collect();
    for (i, name) in names.iter().enumerate() {
        if name.len() > NAME_MAX {
            return Err(-ENAMETOOLONG);
        }
        let (next, st) = open_dir(Some(&dir), name)?;
        let last = i + 1 == names.len();
        if (st.stx_uid != 0 && st.stx_uid != euid())
            || (last && st.stx_uid != euid())
            || st.stx_mode & 0o022 != 0
        {
            return Err(-EPERM);
        }
        dir = next;
    }
    Ok(dir)
}

/// A new ML-DSA-87 key; none, logged, when libcrypto cannot make one.
fn gen_keypair() -> Option<PKey<Private>> {
    // SAFETY: no library context, no properties, and an algorithm.
    let k = unsafe {
        openssl_sys::EVP_PKEY_Q_keygen(ptr::null_mut(), ptr::null(), GENKEY_ALG.as_ptr())
    };

    if !k.is_null() {
        // SAFETY: the key EVP_PKEY_Q_keygen() made, owned from here.
        return Some(unsafe { PKey::from_ptr(k) });
    }
    openssl_complain(c"EVP_PKEY_Q_keygen");
    let version = openssl::version::number();
    let (major, minor) = (version >> 28, (version >> 20) & 0xff);
    if major < 3 || (major == 3 && minor < 5) {
        err(&[
            b"genkey: ",
            GENKEY_ALG.to_bytes(),
            b" needs OpenSSL 3.5 or newer (running ",
            openssl::version::version().as_bytes(),
            b"); upgrade libcrypto",
        ]);
    }
    None
}

/// The certificate of `pkey`, self-signed: X.509 v3, serial 1, the name
/// CN=shirudo as subject and issuer, an end entity's extensions.
///
/// Neither shirudo nor the kernel compares a certificate's validity with
/// the clock; a key is retired by revoking it. notAfter therefore holds
/// the value RFC 5280 4.1.2.5 gives a certificate with no well-defined
/// expiration, not a date that reads as the end of the key's trust.
///
/// ML-DSA hashes the message internally; OpenSSL requires a NULL digest.
fn build_cert(pkey: &PKeyRef<Private>) -> Option<X509> {
    let failed = |what: &'static CStr| move |e: ErrorStack| complain_stack(what, &e);
    let mut cert = X509::builder().map_err(failed(c"X509_new")).ok()?;

    // X.509 v3.
    cert.set_version(2)
        .map_err(failed(c"X509_set_version"))
        .ok()?;
    let serial = BigNum::from_u32(1)
        .and_then(|n| Asn1Integer::from_bn(&n))
        .and_then(|n| cert.set_serial_number(&n))
        .map_err(failed(c"ASN1_INTEGER_set"));
    serial.ok()?;
    let not_before = Asn1Time::days_from_now(0)
        .and_then(|t| cert.set_not_before(&t))
        .map_err(failed(c"X509_gmtime_adj notBefore"));
    not_before.ok()?;
    let not_after = Asn1Time::from_str_x509(CERT_NO_EXPIRY)
        .and_then(|t| cert.set_not_after(&t))
        .map_err(failed(c"ASN1_TIME_set_string_X509 notAfter"));
    not_after.ok()?;
    cert.set_pubkey(pkey)
        .map_err(failed(c"X509_set_pubkey"))
        .ok()?;
    // OpenSSL 4.0 returns the certificate's own names const, so the name
    // is built apart and set as both, which copies it.
    let mut name = X509NameBuilder::new()
        .map_err(failed(c"X509_NAME_new"))
        .ok()?;
    name.append_entry_by_text("CN", CERT_CN)
        .map_err(failed(c"X509_NAME_add_entry_by_txt"))
        .ok()?;
    let name = name.build();
    cert.set_subject_name(&name)
        .map_err(failed(c"X509_set_subject_name"))
        .ok()?;
    cert.set_issuer_name(&name)
        .map_err(failed(c"X509_set_issuer_name"))
        .ok()?;
    for (nid, value) in [
        (Nid::BASIC_CONSTRAINTS, "critical,CA:FALSE"),
        (Nid::KEY_USAGE, "digitalSignature"),
        (Nid::SUBJECT_KEY_IDENTIFIER, "hash"),
        (Nid::AUTHORITY_KEY_IDENTIFIER, "keyid:always"),
    ] {
        // The certificate as issuer and subject, no configuration.
        let ext = {
            let ctx = cert.x509v3_context(None, None);
            #[allow(deprecated)]
            X509Extension::new_nid(None, Some(&ctx), nid, value)
        };
        let ext = ext.map_err(failed(c"X509V3_EXT_conf_nid")).ok()?;
        cert.append_extension(ext)
            .map_err(failed(c"X509_add_ext"))
            .ok()?;
    }
    // SAFETY: no digest, which X509_sign() takes as the key's own.
    let none = unsafe { MessageDigest::from_ptr(ptr::null()) };
    cert.sign(pkey, none).map_err(failed(c"X509_sign")).ok()?;
    Some(cert.build())
}

/// What goes into a new file: the key or the certificate.
enum Payload<'a> {
    Key(&'a PKeyRef<Private>),
    Cert(&'a X509Ref),
}

/// Write one staged member under the held directory. Remove only the
/// new file if writing it fails.
fn write_new(payload: Payload<'_>, dir: BorrowedFd<'_>, name: &CStr) -> Result<(), ()> {
    // SAFETY: an open directory, a terminated child name and a file mode.
    let fd = unsafe {
        openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        err(&[
            b"open ",
            name.to_bytes(),
            b": ",
            text(last_errno()).as_bytes(),
        ]);
        return Err(());
    }
    // SAFETY: openat gave this descriptor and nothing else owns it.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let fail = |what: &[u8], e: &io::Error| {
        err(&[what, b" ", name.to_bytes(), b": ", describe(e).as_bytes()]);
    };
    let written = fill(&file, payload, &fail);
    drop(file);
    if written.is_err() {
        let _ = unlink_child(dir, name);
    }
    written
}

/// The new file is 0600 whatever the umask. OpenSSL clears its own
/// key buffer; the Rust allocator zeroes the serialized copy on free.
fn fill(file: &File, payload: Payload<'_>, fail: &dyn Fn(&[u8], &io::Error)) -> Result<(), ()> {
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|e| fail(b"fchmod", &e))?;
    let (text, what, sync): (_, _, &[u8]) = match payload {
        Payload::Key(k) => (
            k.private_key_to_pem_pkcs8(),
            c"PEM_write_bio_PrivateKey",
            b"flush",
        ),
        Payload::Cert(c) => (c.to_der(), c"i2d_X509_bio", b"fsync"),
    };
    let text = text.map_err(|e| complain_stack(what, &e))?;
    let mut out = file;
    out.write_all(&text).map_err(|_| openssl_complain(what))?;
    file.sync_all().map_err(|e| fail(sync, &e))
}

/// The entry itself, without following a symbolic link.
fn entry_stat(dir: BorrowedFd<'_>, name: &CStr) -> Result<Option<Statx>, c_int> {
    let mut st = Statx::zeroed();
    // SAFETY: an open directory, a terminated child name and status room.
    if unsafe {
        statx(
            dir.as_raw_fd(),
            name.as_ptr(),
            AT_SYMLINK_NOFOLLOW,
            STATX_BASIC_STATS,
            &mut st,
        )
    } == 0
    {
        return Ok(Some(st));
    }
    let ret = last_errno();
    if ret == -ENOENT { Ok(None) } else { Err(ret) }
}

/// Whether a child exists, without following a symbolic link.
fn key_entry_exists(dir: BorrowedFd<'_>, name: &CStr) -> Result<bool, c_int> {
    entry_stat(dir, name).map(|entry| entry.is_some())
}

/// An installed name must be a regular file before a replacement begins.
fn pair_target_regular(dir: BorrowedFd<'_>, name: &CStr) -> Result<(), c_int> {
    let Some(st) = entry_stat(dir, name)? else {
        return Ok(());
    };
    if st.stx_mode & S_IFMT == S_IFREG {
        Ok(())
    } else {
        Err(-EINVAL)
    }
}

fn sync_dir(dir: BorrowedFd<'_>) -> Result<(), c_int> {
    // SAFETY: a held directory descriptor.
    if unsafe { fsync(dir.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn unlink_child(dir: BorrowedFd<'_>, name: &CStr) -> Result<(), c_int> {
    // SAFETY: a held directory descriptor and a terminated child name.
    if unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 || errno() == ENOENT {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn link_child(dir: BorrowedFd<'_>, from: &CStr, to: &CStr) -> Result<(), c_int> {
    // SAFETY: both names belong to the held directory.
    if unsafe {
        linkat(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            0,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn rename_child(dir: BorrowedFd<'_>, from: &CStr, to: &CStr) -> Result<(), c_int> {
    // SAFETY: both names belong to the held directory.
    if unsafe { renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

fn rename_noreplace(dir: BorrowedFd<'_>, from: &CStr, to: &CStr) -> Result<(), c_int> {
    // SAFETY: both names belong to the held directory.
    if unsafe {
        renameat2(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    } == 0
    {
        return Ok(());
    }
    let ret = last_errno();
    if ret == -EINVAL || ret == -EOPNOTSUPP || ret == -ENOSYS {
        link_child(dir, from, to)
    } else {
        Err(ret)
    }
}

/// One candidate file opened without a link and accepted only if the
/// calling user owns a regular 0600 file.
fn open_pair_member(dir: BorrowedFd<'_>, name: &CStr) -> Option<Vec<u8>> {
    // SAFETY: a held directory and one terminated child name.
    let fd = unsafe {
        openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: openat gave this descriptor and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = stat_fd(fd.as_fd()).ok()?;
    if st.stx_mode & S_IFMT != S_IFREG || st.stx_uid != euid() || st.stx_mode & 0o777 != 0o600 {
        return None;
    }
    let mut file = File::from(fd);
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).ok()?;
    Some(contents)
}

/// Compare the public half, without asking for a password on a key that
/// an interrupted operation or another user left in the directory.
fn key_matches_cert(dir: BorrowedFd<'_>, key: &CStr, cert: &CStr) -> bool {
    let matches = (|| {
        let key = open_pair_member(dir, key)?;
        let cert = open_pair_member(dir, cert)?;
        let private = PKey::private_key_from_pem_callback(&key, |_| Ok(0)).ok()?;
        let cert = X509::from_der(&cert).ok()?;
        Some(private.public_eq(cert.public_key().ok()?.as_ref()))
    })()
    .unwrap_or(false);
    let _ = ErrorStack::get();
    matches
}

fn clear_pair_staging(dir: BorrowedFd<'_>) -> Result<(), c_int> {
    for name in [NEW_CERT, NEW_KEY, OLD_KEY] {
        unlink_child(dir, name)?;
    }
    sync_dir(dir)
}

/// Whether the staged key and installed key are the same inode.
fn staged_key_is_installed(dir: BorrowedFd<'_>) -> bool {
    let (Ok(Some(staged)), Ok(Some(installed))) =
        (entry_stat(dir, NEW_KEY), entry_stat(dir, SIGNING_KEY_FILE))
    else {
        return false;
    };
    stx_regular(&staged)
        && staged.stx_dev_major == installed.stx_dev_major
        && staged.stx_dev_minor == installed.stx_dev_minor
        && staged.stx_ino == installed.stx_ino
}

fn stx_regular(st: &Statx) -> bool {
    st.stx_mode & S_IFMT == S_IFREG
}

/// Finish the pair after the staged key was linked into place.
fn complete_linked_pair(dir: BorrowedFd<'_>) -> Result<(), c_int> {
    if !key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE) {
        if !key_matches_cert(dir, SIGNING_KEY_FILE, NEW_CERT) {
            return Err(-EUCLEAN);
        }
        link_child(dir, NEW_CERT, CERT_FILE)?;
    }
    sync_dir(dir)
}

/// Recover a stopped install before generating another pair. True means
/// recovery finished a pair, so the caller reports success at once.
fn recover_pair(dir: BorrowedFd<'_>) -> Result<bool, c_int> {
    let states = [
        key_entry_exists(dir, NEW_KEY),
        key_entry_exists(dir, NEW_CERT),
        key_entry_exists(dir, OLD_KEY),
    ];
    if let Some(ret) = states
        .iter()
        .filter_map(|state| state.as_ref().err().copied())
        .min()
    {
        return Err(ret);
    }
    let [key, cert, backup] = states.map(|state| state.unwrap_or(false));
    if !key && !cert && !backup {
        return Ok(false);
    }
    let finished = if key && staged_key_is_installed(dir) {
        complete_linked_pair(dir)?;
        true
    } else if !key && cert && key_matches_cert(dir, SIGNING_KEY_FILE, NEW_CERT) {
        rename_child(dir, NEW_CERT, CERT_FILE)?;
        sync_dir(dir)?;
        true
    } else if backup && !key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE) {
        if !key_matches_cert(dir, OLD_KEY, CERT_FILE) {
            return Err(-EUCLEAN);
        }
        rename_child(dir, OLD_KEY, SIGNING_KEY_FILE)?;
        sync_dir(dir)?;
        false
    } else if !key
        && cert
        && !key_matches_cert(dir, SIGNING_KEY_FILE, CERT_FILE)
        && !matches!(key_entry_exists(dir, SIGNING_KEY_FILE), Ok(false))
    {
        return Err(-EUCLEAN);
    } else {
        !key && !cert && backup
    };
    clear_pair_staging(dir)?;
    Ok(finished)
}

fn install_pair_member(
    dir: BorrowedFd<'_>,
    staged: &CStr,
    name: &CStr,
    force: bool,
) -> Result<(), c_int> {
    if force {
        rename_child(dir, staged, name)?;
    } else {
        rename_noreplace(dir, staged, name)?;
    }
    sync_dir(dir)
}

fn replace_pair(dir: BorrowedFd<'_>, force: bool) -> Result<(), c_int> {
    if force
        && let Err(ret) = link_child(dir, SIGNING_KEY_FILE, OLD_KEY)
        && ret != -ENOENT
    {
        return Err(ret);
    }
    sync_dir(dir)?;
    install_pair_member(dir, NEW_KEY, SIGNING_KEY_FILE, force)?;
    install_pair_member(dir, NEW_CERT, CERT_FILE, force)?;
    clear_pair_staging(dir)
}

const GENKEY_FORCE: c_int = 0;
const GENKEY_KEYS_DIR: c_int = 1;

static OPTS: [OptSpec; 2] = [
    OptSpec::new(
        c"--force",
        b'f',
        0,
        None,
        c"overwrite an existing key/cert (refused otherwise)",
    ),
    OptSpec::new(
        c"--keys-dir",
        0,
        0,
        Some(c"<dir>"),
        c"write signing_key.pem and cert.der under <dir> instead of the default",
    ),
];

static SECTIONS: [HelpSection; 1] = [HelpSection::options(c"options:", &OPTS)];

static HELP: Help = Help::new(USAGE, Some(SUMMARY), &SECTIONS, Some(FOOTER));

/// Stage both members before installing either one.
fn write_pair(
    pkey: &PKeyRef<Private>,
    cert: &X509Ref,
    dir: BorrowedFd<'_>,
    keys_dir: &CStr,
    force: bool,
) -> Result<(), ()> {
    write_new(Payload::Key(pkey), dir, NEW_KEY)?;
    write_new(Payload::Cert(cert), dir, NEW_CERT)?;
    replace_pair(dir, force).map_err(|ret| {
        err(&[
            b"genkey: cannot install the keypair in ",
            keys_dir.to_bytes(),
            b": ",
            text(ret).as_bytes(),
        ]);
    })
}

/// Report a completed pair, including one resumed from staging.
fn recorded(pkey_path: &CStr, cert_path: &CStr, keys_dir: &CStr) -> c_int {
    let alg = GENKEY_ALG.to_bytes();
    log::info(&[b"wrote ", pkey_path.to_bytes(), b" (", alg, b", mode 0600)"].concat());
    log::info(
        &[
            b"wrote ",
            cert_path.to_bytes(),
            b" (X.509 self-signed, no expiration date)",
        ]
        .concat(),
    );
    log::audit(
        &[
            b"genkey: created shirudo ",
            alg,
            b" signing material at ",
            keys_dir.to_bytes(),
        ]
        .concat(),
    );
    0
}

/// The command on `args`, its name first.
pub(super) fn cmd_genkey(args: &[&CStr]) -> c_int {
    let mut keys_dir_arg = None;
    let mut force = false;
    let mut p = OptParser::new(c"genkey", &OPTS, Some(&HELP), args, 1);

    loop {
        match p.next() {
            OPT_END => break,
            GENKEY_FORCE => force = true,
            GENKEY_KEYS_DIR => keys_dir_arg = p.value(),
            OPT_DONE => return 0,
            OPT_ARG => {
                p.usage_arg(b"takes no argument, got ");
                return EXIT_USAGE;
            }
            _ => return EXIT_USAGE,
        }
    }

    // A target never holds a private key, and its task has the authority
    // the seal denies root, which would write the pair wherever root
    // asks.
    if identity::enforcement_active() != 0 {
        err(&[b"genkey: refusing on a target: the signing key belongs on the operator host"]);
        return 1;
    }

    let keys_dir = keys_dir(keys_dir_arg);
    let dir_name = keys_dir.to_bytes();
    let (pkey_path, cert_path) = match key_files(dir_name) {
        Ok(paths) => paths,
        Err(ret) => {
            err(&[
                b"genkey: invalid keys dir ",
                dir_name,
                b": ",
                text(ret).as_bytes(),
            ]);
            return 1;
        }
    };
    let dir = match open_keys_dir(keys_dir) {
        Ok(dir) => dir,
        Err(()) => return 1,
    };
    let recovered = lock_exclusive(dir.as_fd()).and_then(|()| recover_pair(dir.as_fd()));
    match recovered {
        Err(ret) => {
            err(&[
                b"genkey: cannot recover the keypair in ",
                dir_name,
                b": ",
                text(ret).as_bytes(),
            ]);
            return 1;
        }
        Ok(true) => return recorded(&pkey_path, &cert_path, keys_dir),
        Ok(false) => {}
    }
    let targets = pair_target_regular(dir.as_fd(), SIGNING_KEY_FILE)
        .and_then(|()| pair_target_regular(dir.as_fd(), CERT_FILE));
    if let Err(ret) = targets {
        err(&[
            b"genkey: cannot replace the keypair in ",
            dir_name,
            b": ",
            text(ret).as_bytes(),
        ]);
        return 1;
    }
    if !force
        && (!matches!(key_entry_exists(dir.as_fd(), SIGNING_KEY_FILE), Ok(false))
            || !matches!(key_entry_exists(dir.as_fd(), CERT_FILE), Ok(false)))
    {
        err(&[
            b"genkey: ",
            pkey_path.to_bytes(),
            b" or ",
            cert_path.to_bytes(),
            b" already exists; pass --force",
        ]);
        return 1;
    }

    let Some(pkey) = gen_keypair() else {
        return 1;
    };
    let Some(cert) = build_cert(&pkey) else {
        return 1;
    };
    if write_pair(&pkey, &cert, dir.as_fd(), keys_dir, force).is_err() {
        return 1;
    }
    recorded(&pkey_path, &cert_path, keys_dir)
}
