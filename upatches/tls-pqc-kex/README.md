# tls-pqc-kex

The `tls-pqc-kex` package installs the `tls-pqc-kex` upatch, which makes
nginx and Apache httpd refuse a TLS handshake whose key exchange has no
ML-KEM. The servers keep their configuration and keep running: the
first handshake after the load is the first one the upatch decides. It
counts, by server and key exchange, the handshakes that passed and the
ones it blocked.

A session whose key exchange rests on an elliptic curve or a finite
field alone can be recorded today and decrypted once a quantum computer
breaks that exchange. A group with ML-KEM (FIPS 203) closes that for
the session keys. With the upatch loaded, a server completes a
handshake only in TLS 1.3 and only with one of these groups:

| Group | TLS group |
|---|---|
| `X25519MLKEM768` | 0x11ec |
| `SecP256r1MLKEM768` | 0x11eb |
| `SecP384r1MLKEM1024` | 0x11ed |
| `MLKEM512`, `MLKEM768`, `MLKEM1024` | 0x0200, 0x0201, 0x0202 |

It refuses every other group, X25519, X448, the NIST curves and the
finite-field groups among them, and TLS 1.2 and older, which has none
of the groups above.

The package is written for one build of OpenSSL, the `libssl.so.3` of
Ubuntu 26.04 on x86-64 (`libssl3t64` 3.5.5-1ubuntu3.7), and was tried
there with nginx 1.28.3 and Apache httpd 2.4.66. "Build and publish"
says how to take it to another build.

Each server can be configured to the same policy: nginx with
`ssl_protocols TLSv1.3` and `ssl_ecdh_curve X25519MLKEM768`, Apache
httpd with `SSLProtocol TLSv1.3` and `SSLOpenSSLConfCmd Groups
X25519MLKEM768`. A configuration does not depend on the build of libssl
and costs nothing per handshake. The upatch is for the machines that do
not have that configuration yet: it takes effect in running servers, on
every virtual host, its load is measured like that of every upatch, and
its counters show the key exchanges it turns away.

The upatch removes key exchanges and adds none: a server whose OpenSSL
has no ML-KEM completes no handshake once it is loaded. Certificates
and their signatures stay as they are. See "Limits".

## How it works

OpenSSL asks a security callback before it uses a protocol version, a
group, a cipher or a key, and leaves out what the callback refuses.
nginx and `mod_ssl` set no callback of their own, so both run the
default one of OpenSSL, `ssl_security_default_callback()`.

The upatch attaches a `uprobe` program to the entry of that function.
For a question about a protocol version other than TLS 1.3, or about a
group without ML-KEM, the program sets the result register to 0 and the
instruction pointer to the function's own `ret`. The kernel continues
the task there, so OpenSSL gets a refusal from a callback that never
ran. Every other question reaches the callback unchanged.

OpenSSL then answers the client as a server configured that way does:

- A client that offers no group the server still accepts gets the
  alert `handshake_failure`.
- A client that offers only TLS 1.2 or older gets the alert
  `protocol_version`.
- A client that sends a key share for X25519 and lists `X25519MLKEM768`
  among its groups is asked for another key share, with a
  `HelloRetryRequest`, and completes with ML-KEM.

The program acts in the tasks named `nginx` and `apache2`, the
`servers` array of the source, on every port and virtual host they
serve. Other programs that load the same library keep their behavior.

A second program, at the entry of `ossl_statem_fatal()`, where OpenSSL
ends a handshake, counts the handshakes that ended on a refusal.

## What the servers need

- OpenSSL 3.5 or later, the first release with ML-KEM in TLS.
- A group with ML-KEM in the server's list of groups. The default list
  of OpenSSL 3.5 has `X25519MLKEM768`, and a server without an
  `ssl_ecdh_curve` directive (nginx) or an `SSLOpenSSLConfCmd Groups`
  or `Curves` line (Apache httpd) uses that list. A server whose list
  names classical groups alone completes no handshake once the upatch
  is loaded.
- Clients with TLS 1.3 and one of the groups above. A client on OpenSSL
  3.5 offers `X25519MLKEM768` unless told otherwise.

## Build and publish

Five constants at the top of `tls-pqc-kex.bpf.c` belong to the build of
libssl:

| Constant | Value | Holds |
|---|---|---|
| `LIBSSL` | `/usr/lib/x86_64-linux-gnu/libssl.so.3` | the path of the library |
| `SECURITY_CALLBACK` | `0x35920` | the file offset of `ssl_security_default_callback()` |
| `STATEM_FATAL` | `0xbaa40` | the file offset of `ossl_statem_fatal()` |
| `CALLBACK_RET` | `0x8b` | the distance from the entry of the callback to its `ret` |
| `SSL_CONNECTION_SERVER` | `0x78` | the offset of `server` in `struct ssl_connection_st` |

Both functions are static, so no symbol of the library names them and
the sections give file offsets.

The builder opens `LIBSSL` on the machine it runs on and signs the
build ID of the file it finds there into the upatch. A target loads the
upatch only when its own file has that build ID, and fails with
`binary_mismatch` otherwise. Build where that path holds the library of
the targets, and check it first:

```console
operator$ readelf -n /usr/lib/x86_64-linux-gnu/libssl.so.3 | grep 'Build ID'
    Build ID: 9512711d8b820c749301e4109ee03871a32a8404
```

The builder cannot tell that the constants belong to another build. On
a machine with another libssl the build succeeds, and the upatch then
loads on targets with that other library and puts its probes at
whatever instructions lie at those offsets, which can crash the
servers. Do not sign a build whose ID differs from the one above before
you have read the constants again.

Build the package in a directory that holds shirudo's BPF headers and a
`vmlinux.h` (see `Documentation/start/guides/publish-package.rst`):

```sh
shirudo bpm build upatches/tls-pqc-kex --version 1.0.0 --keys-dir <keys>
shirudo bpm push tls-pqc-kex-1.0.0.bee oci://<registry>/<namespace>/tls-pqc-kex --keys-dir <keys>
```

A target installs it with `shirudo bpm install <source>/tls-pqc-kex`.
`shirudo build upatches/tls-pqc-kex/tls-pqc-kex.bpf.c` builds the upatch
alone, to load by hand as under "Try it".

The Beefile has no `[upatches.tree]` entry, so `tools/put-shields`
leaves the package out: it would build it against the libssl of its own
host. To roll the package out through a upatch tree, add an entry with
a selector for the nodes that run this build of libssl.

### Another build of libssl

The constants of another build of OpenSSL 3.5 on x86-64 come from its
debug symbols, which a distribution serves by build ID, Ubuntu at
`https://debuginfod.ubuntu.com/buildid/<build ID>/debuginfo`:

```sh
nm libssl.debug | grep -E ' (ssl_security_default_callback|ossl_statem_fatal)$'
readelf -SW libssl.so.3 | grep ' \.text '
objdump -d --start-address=0x<callback> libssl.so.3 | grep -m1 -w ret
llvm-dwarfdump --name=ssl_connection_st --show-children libssl.debug |
	grep -m1 -A6 '("server")'
```

- `nm` prints the address of each function. `readelf` prints the
  address and the file offset of `.text`: where they are equal, as in
  the build above, the address of a function is its file offset, and
  where they differ, subtract the difference.
- `objdump` prints the first `ret` after the entry of the callback.
  `CALLBACK_RET` is its address minus that of the entry: 0x359ab minus
  0x35920 in the build above. Check that it lies before the next
  function.
- `SSL_CONNECTION_SERVER` is the `DW_AT_data_member_location` that
  `llvm-dwarfdump` prints for `server`.

Then try the upatch on a test machine as below. A wrong
`SSL_CONNECTION_SERVER` leaves the counters wrong and the refusals
right.

The program names registers of x86-64. Another architecture needs
its own, in a kernel that lets a `uprobe` program write them.

## Try it

A machine with both servers as Ubuntu 26.04 packages them, nginx on
port 443 and Apache httpd on port 8443, each with a self-signed RSA
certificate. Before the load, both complete a handshake on X25519 and
in TLS 1.2:

```console
target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
target# curl -vsk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 / x25519 / RSASSA-PSS
```

Load the upatch. The servers keep running:

```console
target# shirudo upatch load tls-pqc-kex.upatch
upatch load: signed loader accepted, keyring 956370747, 272 instructions
upatch load: loader ran, 3 maps and 2 programs
upatch load: program 0 (uprobe) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/link_0
upatch load: program 1 (uprobe) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/link_1
upatch load: map 0 (handshakes) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/maps/handshakes
upatch load: map 1 (kex) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/maps/kex
upatch load: tls-pqc-kex loaded, 2 programs, keyring 956370747
upatch load: tls-pqc-kex measured, register 77e4f02d956002c650886a4505eaeefc5dbef063300a573101a04e03895e1e6d
```

nginx completes a handshake with ML-KEM and refuses the others:

```console
target# curl -vsk -o /dev/null https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

So does Apache httpd:

```console
target# curl -vsk -o /dev/null https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

The counters show the eight handshakes:

```console
target# shirudo upatch map tls-pqc-kex kex --json |
	jq -r '.[0].sum.dataPoints[] | [.attributes[].value.stringValue, .asInt] | join("|")' |
	column -t -s '|'
apache2  secp384r1         blocked  1
apache2  x25519            blocked  1
apache2  X25519MLKEM768    passed   1
apache2  TLS 1.2 or older  blocked  1
nginx    secp384r1         blocked  1
nginx    x25519            blocked  1
nginx    X25519MLKEM768    passed   1
nginx    TLS 1.2 or older  blocked  1
```

After `shirudo upatch unload tls-pqc-kex.unload.upatch` the servers
accept X25519 and TLS 1.2 again.

## Counters

`kex` is a per-CPU hash map. Its key is a key exchange and the name of
the server task, its value the handshakes that passed and the ones the
upatch blocked. The decoder `decoders/kex.lua` sums the CPUs and names
the key exchange, so `shirudo upatch map tls-pqc-kex kex --json` prints
one metric, `tls_pqc_kex.handshakes`, with a data point for each
`server`, `key_exchange` and `verdict`. The map export sends the same
metric to an OTLP collector (`Documentation/reference/cli/upatch-map.rst`).

| Verdict | Counts |
|---|---|
| `passed` | handshakes in which the server took a group with ML-KEM from the client, under the first such group. One that fails later for another reason, a certificate the client rejects for instance, stays counted. |
| `blocked` | handshakes OpenSSL ended because the upatch refused: under the first group of the client it refused, which is the client's first key share where the server supports that group, or under `TLS 1.2 or older` for a client that offered no TLS 1.3. |

A handshake with a `HelloRetryRequest` counts once, as passed. A group
the server does not list never reaches the callback, so a handshake
that fails for it is not counted. The counters cover the handshakes a
server answers, not the connections it opens itself, and start at 0
with each load.

In a run of 800 handshakes against each server, 16 at a time, the
counters matched what the clients sent: 400 passed, 300 blocked under
the first key share and 100 under `TLS 1.2 or older`.

## Limits

- The upatch removes and never adds. Without what "What the servers
  need" lists, the servers complete no handshake.
- It decides the key exchange alone. The servers keep their RSA or
  ECDSA certificates, so the authentication of a handshake is as
  before. It was tried with an RSA-2048 certificate on both servers and
  an ECDSA P-256 one on nginx.
- A connection that was open at the load keeps its keys. A session
  ticket from before the load resumes only in a handshake with a key
  share of a group above.
- A connection a server opens as a TLS client, to an upstream for
  instance, falls under the same policy: nginx then offers TLS 1.3 with
  the groups above alone, and `proxy_pass` to an upstream without them
  answers 502.
- It has no mode that counts without refusing.
- The probes are in the file the load found at `LIBSSL`. A package
  upgrade that replaces the file leaves them in the old one: a server
  restarted onto the new file runs without the policy, while `shirudo
  status` still lists the upatch as loaded. After an upgrade of
  libssl, read the constants of the new build, build the package for
  it and load that.
- It selects tasks by name. Another program named `nginx` or `apache2`
  that loads the library falls under the policy, and a server under
  another name, `httpd` for instance, does not: add it to `servers`. A
  server linked statically with OpenSSL or built on another TLS library
  does not run this code at all.
- It is no boundary against whoever administers the server. Root
  cannot detach the programs, but a server started with another copy of
  libssl, through `LD_LIBRARY_PATH` for instance, runs without them.
- The counters assume TLS over TCP. HTTP/3 was not tried.

## Kernels and cost

A target needs `CONFIG_UPROBE_EVENTS` and a kernel that lets a `uprobe`
program write the registers of the task, on x86-64.

The upatch is written for preemptible RCU, so it is right on every
preemption model. Under that model a run of another task can come
between on the same CPU, so the programs update the per-CPU counters
with atomic adds. What a program remembers of a handshake is in task
storage, which only runs of that task reach.

The probe at the callback costs a breakpoint trap for every question
OpenSSL asks, those about ciphers, signature algorithms and keys
included, for which the program returns after one comparison. In the
test VM, a KVM guest with two CPUs, a client that opened full
handshakes one after another got about 6,850 in 9 seconds from nginx
without the upatch and about 6,100 with it, and about 6,600 and 5,900
from Apache httpd: a tenth fewer. The cost falls on handshakes. A
request on a connection that is open asks the callback nothing.

`kex` holds 128 entries of 16 bytes for every possible CPU, taken at
the load. A server task that ran a handshake holds 16 bytes of task
storage.
