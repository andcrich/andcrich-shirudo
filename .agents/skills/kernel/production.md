# The production kernel

- The configuration and its rules
- Decisions that are fixed
- Check and build

The production kernel is part of the target's TCB together with shirudo,
so every option in its configuration is a security decision. Change it
only on a frontier model at high reasoning effort; a lower tier may read
the files and answer questions about them, never change them.

| File | What it holds |
|---|---|
| `kernel/kernel.conf` | Architecture-independent base: what `shirudo init` and upatches need, the hardening set, the platform baseline |
| `kernel/kernel.x86-64.conf`, `kernel.arm64.conf`, `kernel.riscv64.conf` | Architecture additions, merged after `kernel.conf` (later files win) |
| `kernel/blacklist.conf` | Symbols that must be off in the final build, applied last and verified |

`build-kernel.sh --profile full` starts from the architecture's
`defconfig`, merges `kernel.conf` and the architecture file, disables
every entry of `blacklist.conf`, runs `olddefconfig` and verifies the
result.

## The configuration and its rules

- Every enabled option has a justification comment above it, one
  comment for a group at most, citing shirudo's documentation `[S]`, the
  NDSS 2026 kernel hardening SoK `[P]` (with its `#n` hardening and `@n`
  attack-vector numbers) or KSPP `[K]` where one applies. An option
  without a reason does not go in. The header of `kernel.conf` lists the
  references.
- Every blacklist entry has a reason, phrased as the security or
  hardening argument, and the `Fixes:` figures where they were the
  motivation. The figures in the file are four-year counts from bpf-next
  history as of 2026-10-19; recompute one rather than guess it when
  adding an entry.
- Fragment syntax is `.config` syntax. Only `# CONFIG_X is not set`
  disables; any other `#` line is prose. Never write that exact pattern
  inside a comment.
- A symbol goes into `kernel.conf` only if every architecture can set
  it, otherwise into the architecture's file.
- A symbol the pinned tree and clang 23 cannot give one architecture is
  listed in that architecture's `ALLOW_DROP` in `build-kernel.sh` with
  the reason, and is dropped there with a warning; every other symbol
  must land exactly as written on every architecture or the build
  stops. A drop that only an older clang causes gets no entry. Do not weaken that check to make a run
  pass.
- No choice member goes in `blacklist.conf`, where Kconfig reselects the
  default: set the wanted member in a fragment instead.
- Keep the files free of symbols the patched tree at the pin does not
  have; the `lint:` lines report them.
- A requirement of shirudo goes into both profiles, `kernel-ci.conf` and
  `kernel.conf`, each under its own comment.

## Decisions that are fixed

These were made deliberately. Do not reopen one in a change; raise it
with the user instead.

- The BPF LSM is the only LSM: `CONFIG_LSM="bpf"`. SELinux, AppArmor,
  Smack, TOMOYO, Yama, SafeSetID, LoadPin, Landlock, IPE, lockdown, IMA
  and EVM stay blacklisted. Policy another LSM would provide is an lsm
  upatch.
- Traffic control is fq, fq_codel and the built-in mq, nothing else.
- SCTP, AF_ALG and crypto_user, io_uring, legacy kexec_load, audit and
  every 32-bit userspace ABI stay off.
- No KCFI on arm64 and riscv: it removes
  `DYNAMIC_FTRACE_WITH_CALL_OPS` and with it the ftrace direct calls
  shirudo's trampolines need. KCFI with FineIBT stays on for x86-64,
  where direct calls do not depend on it.
- `build-kernel.sh` checks `DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y` and
  `CONFIG_LSM="bpf"` on the final `.config` of both profiles, whatever
  the fragments say; never remove those checks.
- Modules load only when signed with the build's key
  (`MODULE_SIG_FORCE`), and the key type is ML-DSA-87 with the
  `PKCS7_WAIVE_AUTHATTRS_REJECTION_FOR_MLDSA` waiver that OpenSSL 3.x
  signatures need. Do not fall back to RSA or ECDSA because a build host
  lacks OpenSSL 3.5; use `--openssl` or `--module-key`.
- The preemption model is lazy with `PREEMPT_DYNAMIC`; `PREEMPT_NONE`
  cannot be selected on these architectures since 7dadeaa6e851.
- cgroup v2 only: the v1-only controllers stay blacklisted, and no
  v1-only feature comes back for a tool that could use v2.
- The release string is `<CONFIG_LOCALVERSION>-<YYYYMMDD>`, the build
  day appended by the script; keep `CONFIG_LOCALVERSION` a plain prefix.
- `init_on_free` is on. A node that cannot afford it passes
  `init_on_free=0` on its command line; the configuration stays.

## Check and build

Check the configuration on all three architectures before handing a
change over. Each run after the first, which fetches bpf-next, takes
well under a minute, and needs no cross toolchain:

```sh
kernel/build-kernel.sh --profile full --arch x86-64 --config-only
kernel/build-kernel.sh --profile full --arch arm64 --config-only
kernel/build-kernel.sh --profile full --arch riscv64 --config-only
```

A change that adds or removes a symbol is done when all three pass with
no new error, and every new warning is a symbol of that architecture's
`ALLOW_DROP`.

- The ML-DSA module key needs an `openssl` with ML-DSA-87, OpenSSL 3.5
  or later, on `PATH` even for `--config-only`, because Kconfig offers
  the key type only when its probe finds one; a build also needs its
  `libcrypto` through `pkg-config` for `sign-file`. `--openssl <prefix>`
  puts the programs, libraries and pkg-config files of an OpenSSL 3.5
  install first, shared or static.
- `--module-key <pem>` takes one PEM file with an ML-DSA-87 private key
  and its certificate; the full profile refuses any other key type.
- Without `--module-key <pem>`, a build generates the signing key in
  `build/test-kernel/obj-<arch>-full/certs/`, and no module can be
  signed for that kernel once the directory is gone. The packages carry
  the certificate, and `BUILD-INFO` says `module_key=generated` or
  `supplied`.
- A full build needs more than 15 GB of free disk, and takes 70 to 130
  minutes per architecture on a CI runner. Its packages land in
  `build/test-kernel/pkgs/<arch>-full/`, beside the test kernel's, from
  the same `src/`.
- Run `--config-only` with `--profile ci` too when a change touches
  `build-kernel.sh`: both profiles share it.
