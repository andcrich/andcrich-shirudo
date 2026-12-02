// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Installed packages: installing one from a repository or an OCI
//! reference, upgrading to newer cached versions, uninstalling and
//! listing them.

use core::ffi::c_int;
use std::ffi::CString;
use std::os::fd::AsRawFd;

use super::cleanup;
use super::fetch;
use super::install::{self, MemberAction};
use super::source::{self, Source};
use super::{
    PACKAGE_MEDIA, PACKAGES_DIR, Result, curl_ready, error, fail, finish, lock, needs_enforcement,
    path, print, strerr,
};
use crate::errno::{E2BIG, EINVAL, EIO, EKEYREJECTED, ENAMETOOLONG, ENOENT, ESTALE};
use crate::text::{cstr, strscpy};
use crate::util::bpm_oci::{
    Client, MAX_NAME, digest_matches, manifest_layers, name_ok, version_ok,
};
use crate::util::bpm_package::{IndexEntry, semver_compare};
use crate::util::bpm_state::{self, BpmStateEntry, PendingPhase};
use crate::util::format::name_column_width;
use crate::util::identity;
use crate::util::json::JsonEmit;

/// `BPM_MAX_STATE`: the most packages the state records.
const MAX_STATE: usize = 256;

/// Fetch and install the package version through one opened archive and
/// directories beneath this boot's checked state root.
pub(super) fn package_install(s: &Source, entry: &IndexEntry, next: &BpmStateEntry) -> Result {
    let mut c = Client::new();
    let name = cstr(&entry.name);
    let version = cstr(&entry.version);
    let repository = if entry.repository[0] != 0 {
        cstr(&entry.repository)
    } else {
        name
    };
    let reference = cstr(&entry.manifest_digest);

    c.parse_endpoint(s.endpoint())?;
    let body = fetch::manifest(&mut c, repository, reference)?;
    if reference.starts_with(b"sha256:")
        && !fetch::sha256_of(body.bytes()).is_ok_and(|hex| digest_matches(reference, &hex))
    {
        return Err(-EKEYREJECTED);
    }
    let (layers, _) = manifest_layers(body.bytes(), 8, false)?;
    let Some(layer) = layers
        .iter()
        .find(|l| l.media() == PACKAGE_MEDIA.to_bytes())
    else {
        return Err(-EINVAL);
    };
    if entry.package_digest[0] != 0 && cstr(&entry.package_digest) != layer.digest() {
        return Err(-EKEYREJECTED);
    }
    if entry.package_size > 0 && entry.package_size != layer.size() {
        return Err(-EKEYREJECTED);
    }
    let url = c.url(repository, b"blobs", layer.digest())?;
    let mut install = super::install::Install::open(name, version)?;
    let result = (|| {
        install.version_absent()?;
        bpm_state::pending_write(next, PendingPhase::Prepare)?;
        c.get_file(
            &url,
            PACKAGE_MEDIA,
            install.archive().as_raw_fd(),
            layer.size(),
        )?;
        if !fetch::sha256_fd(install.archive())
            .is_ok_and(|hex| digest_matches(layer.digest(), &hex))
        {
            return Err(-EKEYREJECTED);
        }
        install.extract()?;
        install.check_cert()?;
        install.publish()?;
        bpm_state::pending_advance(PendingPhase::Prepare, PendingPhase::Unload)
    })();
    install.keep_extracted();
    install.finish(result)
}

/// Detach the current version and remove its package through the state
/// directory init recorded for this boot.
fn package_uninstall(st: &BpmStateEntry) -> Result {
    cleanup::uninstall(st)
}

fn package_next(source: &[u8], selected: &IndexEntry) -> Result<BpmStateEntry> {
    let mut next = BpmStateEntry::new();
    set(&mut next.name, cstr(&selected.name));
    set(&mut next.version, cstr(&selected.version));
    set(&mut next.source, source);
    let path = package_path(cstr(&next.name), cstr(&next.version))?;
    set(&mut next.path, &path);
    Ok(next)
}

fn package_resume_rollback(
    old: Option<&BpmStateEntry>,
    next: &BpmStateEntry,
    phase: PendingPhase,
) -> Result {
    if phase == PendingPhase::Undo {
        install::apply(next, MemberAction::Undo)?;
        bpm_state::pending_advance(phase, PendingPhase::Restore)?;
    }
    if let Some(old) = old {
        install::apply(old, MemberAction::Load)?;
    }
    bpm_state::pending_advance(PendingPhase::Restore, PendingPhase::Prepare)?;
    install::discard(next)?;
    bpm_state::pending_clear(PendingPhase::Prepare)
}

fn package_rollback(
    old: Option<&BpmStateEntry>,
    next: &BpmStateEntry,
    phase: PendingPhase,
    error_code: c_int,
) -> Result {
    let rollback = if phase == PendingPhase::Unload {
        PendingPhase::Restore
    } else {
        PendingPhase::Undo
    };
    let ret = bpm_state::pending_advance(phase, rollback)
        .and_then(|()| package_resume_rollback(old, next, rollback));
    if let Err(err) = ret {
        error(&[
            b"bpm: rollback of ",
            cstr(&next.name),
            b" ",
            cstr(&next.version),
            b" is pending: ",
            strerr(-err),
        ]);
    }
    Err(error_code)
}

fn package_resume_install(
    state: &mut Vec<BpmStateEntry>,
    next: &BpmStateEntry,
    phase: PendingPhase,
    index: usize,
) -> Result {
    let old = state.get(index).copied();
    if old
        .as_ref()
        .is_some_and(|old| cstr(&old.version) == cstr(&next.version))
    {
        return bpm_state::pending_clear(phase);
    }
    if index == MAX_STATE {
        return Err(-E2BIG);
    }
    if phase == PendingPhase::Unload {
        if let Some(ref old) = old
            && let Err(err) = install::apply(old, MemberAction::Unload)
        {
            return package_rollback(Some(old), next, phase, err);
        }
        bpm_state::pending_advance(phase, PendingPhase::Load)?;
    }
    if let Err(err) = install::apply(next, MemberAction::Load) {
        return package_rollback(old.as_ref(), next, PendingPhase::Load, err);
    }
    if index == state.len() {
        state.push(*next);
    } else {
        state[index] = *next;
    }
    bpm_state::write(state)?;
    bpm_state::pending_clear(PendingPhase::Load)
}

fn package_resume_remove(
    state: &mut Vec<BpmStateEntry>,
    entry: &BpmStateEntry,
    index: usize,
) -> Result {
    let Some(current) = state.get(index) else {
        return bpm_state::pending_clear(PendingPhase::Remove);
    };
    if cstr(&current.version) != cstr(&entry.version) {
        return Err(-ESTALE);
    }
    package_uninstall(entry)?;
    state.remove(index);
    bpm_state::write(state)?;
    bpm_state::pending_clear(PendingPhase::Remove)
}

/// Recover one pending package change before another command begins.
/// True means an interrupted removal of `uninstall` completed.
fn package_resume(state: &mut Vec<BpmStateEntry>, uninstall: Option<&[u8]>) -> Result<bool> {
    let Some((next, phase)) = bpm_state::pending_read()? else {
        return Ok(false);
    };
    package_resume_entry(state, uninstall, &next, phase)
}

fn package_resume_entry(
    state: &mut Vec<BpmStateEntry>,
    uninstall: Option<&[u8]>,
    next: &BpmStateEntry,
    phase: PendingPhase,
) -> Result<bool> {
    let index = state
        .iter()
        .position(|st| cstr(&st.name) == cstr(&next.name))
        .unwrap_or(state.len());
    match phase {
        PendingPhase::Prepare => {
            if state
                .get(index)
                .is_some_and(|st| cstr(&st.version) == cstr(&next.version))
            {
                return Err(-ESTALE);
            }
            install::discard(next)?;
            bpm_state::pending_clear(phase)?;
            Ok(false)
        }
        PendingPhase::Remove => {
            package_resume_remove(state, next, index)?;
            Ok(uninstall.is_some_and(|name| name == cstr(&next.name)))
        }
        PendingPhase::Undo | PendingPhase::Restore => {
            package_resume_rollback(state.get(index), next, phase)?;
            Ok(false)
        }
        PendingPhase::Unload | PendingPhase::Load => {
            package_resume_install(state, next, phase, index)?;
            Ok(false)
        }
    }
}

/// `<source>/<name>[@<version>]`.
fn parse_ref(raw: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let slash = raw
        .iter()
        .position(|&c| c == b'/')
        .filter(|&slash| slash > 0)
        .ok_or(-EINVAL)?;
    let (source, rest) = (&raw[..slash], &raw[slash + 1..]);
    let (name, version) = match rest.iter().position(|&c| c == b'@') {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => (rest, &b""[..]),
    };

    if source.len() >= MAX_NAME || name.len() >= MAX_NAME || version.len() >= MAX_NAME {
        return Err(-ENAMETOOLONG);
    }
    if name_ok(source) && name_ok(name) && (version.is_empty() || version_ok(version)) {
        Ok((source, name, version))
    } else {
        Err(-EINVAL)
    }
}

fn package_path(name: &[u8], version: &[u8]) -> Result<Vec<u8>> {
    path(&[PACKAGES_DIR.as_bytes(), b"/", name, b"/", version]).map(CString::into_bytes)
}

fn set(field: &mut [u8], value: &[u8]) {
    let _ = strscpy(field, value);
}

/// `shirudo bpm install <package>`: idempotent by package name, so that
/// an active package is not even looked up; `bpm upgrade` changes
/// versions.
pub(super) fn install(reference: &[u8]) -> c_int {
    let ret = needs_enforcement(b"install");
    if ret != 0 {
        return ret;
    }
    if !curl_ready() {
        return fail(b"initialize curl", -EIO);
    }
    let held = match lock() {
        Ok(held) => held,
        Err(err) => return finish(None, Err(err), b"lock"),
    };
    let mut state = match bpm_state::read_all().and_then(|mut state| {
        package_resume(&mut state, None)?;
        Ok(state)
    }) {
        Ok(state) => state,
        Err(err) => return finish(Some(held), Err(err), b"resume package change"),
    };
    let direct = reference.starts_with(b"oci://");
    let picked = if direct {
        fetch::direct(reference).map(|(s, e)| (Some((s, e)), None))
    } else {
        parse_ref(reference).map(|r| (None, Some(r)))
    };
    let (prepared, named) = match picked {
        Ok(p) => p,
        Err(err) => return finish(Some(held), Err(err), b"install"),
    };
    let name: Vec<u8> = match (&prepared, named) {
        (Some((_, entry)), _) => cstr(&entry.name).to_vec(),
        (None, Some((_, name, _))) => name.to_vec(),
        (None, None) => unreachable!(),
    };
    if state.iter().any(|st| cstr(&st.name) == name) {
        return finish(Some(held), Ok(()), b"install");
    }
    let chosen = match (prepared, named) {
        (Some(p), _) => Ok(p),
        (None, Some((src, name, version))) => source::load(src).and_then(|s| {
            let entries = fetch::cached_index(src)?;
            let entry =
                fetch::find_entry(&entries, name, (!version.is_empty()).then_some(version))?;
            Ok((s, entry))
        }),
        (None, None) => unreachable!(),
    };
    let (source, selected) = match chosen {
        Ok(c) => c,
        Err(err) => return finish(Some(held), Err(err), b"install"),
    };
    if state.len() >= MAX_STATE {
        return finish(Some(held), Err(-E2BIG), b"install");
    }
    let source_name = named.map_or(&b"direct"[..], |(source, _, _)| source);
    let ret = package_next(source_name, &selected).and_then(|next| {
        package_install(&source, &selected, &next)?;
        package_resume(&mut state, None)?;
        Ok(())
    });
    finish(Some(held), ret, b"install")
}

/// `shirudo bpm upgrade`: each package of a repository to the newest
/// version its cached index lists. Packages upgraded before a failure
/// stay on record.
pub(super) fn upgrade() -> c_int {
    let ret = needs_enforcement(b"upgrade");
    if ret != 0 {
        return ret;
    }
    if !curl_ready() {
        return fail(b"initialize curl", -EIO);
    }
    let held = match lock() {
        Ok(held) => held,
        Err(err) => return finish(None, Err(err), b"lock"),
    };
    let mut state = match bpm_state::read_all().and_then(|mut state| {
        package_resume(&mut state, None)?;
        Ok(state)
    }) {
        Ok(state) => state,
        Err(err) => return finish(Some(held), Err(err), b"resume package change"),
    };
    let mut ret = Ok(());
    for i in 0..state.len() {
        let st = &state[i];
        if cstr(&st.source) == b"direct" {
            continue;
        }
        let src = cstr(&st.source).to_vec();
        let newest = source::load(&src).and_then(|s| {
            let entries = fetch::cached_index(&src)?;
            Ok((s, fetch::find_entry(&entries, cstr(&st.name), None)?))
        });
        let (source, selected) = match newest {
            Ok(found) => found,
            Err(err) if err == -ENOENT => continue,
            Err(err) => {
                ret = Err(err);
                break;
            }
        };
        if semver_compare(cstr(&selected.version), cstr(&st.version)) <= 0 {
            continue;
        }
        ret = package_next(&src, &selected).and_then(|next| {
            package_install(&source, &selected, &next)?;
            package_resume(&mut state, None)?;
            Ok(())
        });
        if ret.is_err() {
            break;
        }
    }
    finish(Some(held), ret, b"upgrade")
}

/// `s` left-justified in `width` bytes, as printf's "%-*s".
fn padded(s: &[u8], width: usize) -> Vec<u8> {
    let mut out = s.to_vec();

    out.resize(width.max(s.len()), b' ');
    out
}

/// `shirudo bpm list [--json]`.
pub(super) fn list(json: bool) -> c_int {
    let state = match bpm_state::read_all() {
        Ok(state) => state,
        Err(err) => return fail(b"list", err),
    };
    let pending = if identity::enforcement_active() > 0 {
        match bpm_state::pending_read() {
            Ok(pending) => pending,
            Err(err) => return fail(b"list", err),
        }
    } else {
        None
    };
    if json {
        let mut buf = vec![0u8; 512 + (state.len() + 1) * 3 * MAX_NAME];
        let mut e = JsonEmit::fixed(&mut buf);

        e.obj_open();
        e.kv_int(b"schema", 1);
        e.arr_open(b"packages");
        for st in &state {
            e.obj_open();
            e.kv_string(b"name", cstr(&st.name));
            e.kv_string(b"version", cstr(&st.version));
            e.kv_string(b"source", cstr(&st.source));
            e.obj_close();
        }
        e.arr_close();
        if let Some((entry, phase)) = pending {
            e.obj_open_key(b"pending");
            e.kv_string(b"name", cstr(&entry.name));
            e.kv_string(b"version", cstr(&entry.version));
            e.kv_string(
                b"operation",
                if phase == PendingPhase::Remove {
                    b"uninstall"
                } else {
                    b"install"
                },
            );
            e.obj_close();
        }
        e.obj_close();
        if e.err() != 0 {
            return fail(b"list", e.err());
        }
        print(&[e.output(), b"\n"].concat());
        return 0;
    }
    let width = name_column_width(state.iter().map(|st| cstr(&st.name)));
    print(b"Installed packages:\n");
    if state.is_empty() {
        print(b"  none\n");
    } else {
        print(
            &[
                b"  ",
                &padded(b"NAME", width)[..],
                b"  ",
                &padded(b"VERSION", 12),
                b"  SOURCE\n",
            ]
            .concat(),
        );
    }
    for st in &state {
        print(
            &[
                b"  ",
                &padded(cstr(&st.name), width)[..],
                b"  ",
                &padded(cstr(&st.version), 12),
                b"  ",
                cstr(&st.source),
                b"\n",
            ]
            .concat(),
        );
    }
    if let Some((entry, phase)) = pending {
        let operation: &[u8] = if phase == PendingPhase::Remove {
            b"uninstall"
        } else {
            b"install"
        };
        print(
            &[
                b"\nPending package: ",
                cstr(&entry.name),
                b" ",
                cstr(&entry.version),
                b" (",
                operation,
                b")\n",
            ]
            .concat(),
        );
    }
    0
}

/// `shirudo bpm uninstall <package>`.
pub(super) fn uninstall(name: &[u8]) -> c_int {
    if !name_ok(name) {
        return fail(b"uninstall", -EINVAL);
    }
    let ret = needs_enforcement(b"uninstall");
    if ret != 0 {
        return ret;
    }
    let held = match lock() {
        Ok(held) => held,
        Err(err) => return finish(None, Err(err), b"lock"),
    };
    let ret = bpm_state::read_all().and_then(|mut state| {
        if package_resume(&mut state, Some(name))? {
            return Ok(());
        }
        let i = state
            .iter()
            .position(|st| cstr(&st.name) == name)
            .ok_or(-ENOENT)?;
        bpm_state::pending_write(&state[i], PendingPhase::Remove)?;
        package_resume(&mut state, None)?;
        Ok(())
    });
    finish(Some(held), ret, b"uninstall")
}

#[cfg(test)]
mod tests;
