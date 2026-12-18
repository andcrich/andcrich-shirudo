#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Prepare static target dependencies in the LVH guest, reusing the host cache.
# The packages that CI publishes link these libraries, so each source is
# checked against its pin from Makefile.target-deps.

set -eu

OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
TSS_VERSION=4.2.1
TSS_SHA256=d4aadbc1610876385a370494bbfd7d994356f446dff60cd09eea5933befb1471
TSS_SIGNER_FINGERPRINT=DF46949295D2AA0F3479BF4A965B305B2BFAB54E

cache=/host/build/lvh-target-deps
openssl=/tmp/shirudo-openssl
curl_prefix=/tmp/shirudo-curl
tss=/tmp/shirudo-target-deps

install_distro_archives()
{
	install -m 0644 /usr/lib/x86_64-linux-gnu/libelf.a "$tss/lib/libelf.a"
	install -m 0644 /usr/lib/x86_64-linux-gnu/libz.a "$tss/lib/libz.a"
	install -m 0644 /usr/lib/x86_64-linux-gnu/libzstd.a "$tss/lib/libzstd.a"
	install -m 0644 /usr/lib/x86_64-linux-gnu/libluajit-5.1.a \
		"$tss/lib/libluajit-5.1.a"
}

if [ -s "$cache/openssl/lib/libcrypto.a" ] &&
	[ -s "$cache/curl/lib/libcurl.a" ] &&
	[ -s "$cache/lib/libtss2-esys.a" ] &&
	[ -s "$cache/lib/libelf.a" ]; then
	rm -rf "$openssl" "$curl_prefix" "$tss"
	cp -a "$cache/openssl" "$openssl"
	cp -a "$cache/curl" "$curl_prefix"
	mkdir -p "$tss"
	cp -a "$cache/lib" "$tss/"
	install_distro_archives
	exit 0
fi

rm -rf "$openssl" "$curl_prefix" "$tss" \
	/tmp/openssl-3.5.10 /tmp/curl-8.24.0 "/tmp/tpm2-tss-$TSS_VERSION"
mkdir -p "$tss/lib"

curl -fsSL https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz \
	-o /tmp/openssl-3.5.10.tar.gz
printf '%s  %s\n' "$OPENSSL_SHA256" /tmp/openssl-3.5.10.tar.gz |
	sha256sum -c --quiet
tar -C /tmp -xf /tmp/openssl-3.5.10.tar.gz
cd /tmp/openssl-3.5.10
./Configure --prefix="$openssl" --openssldir=/etc/ssl \
	--libdir=lib no-shared no-module no-docs no-tests no-apps
make -j4
make install_sw

curl -fsSL https://curl.se/download/curl-8.24.0.tar.xz \
	-o /tmp/curl-8.24.0.tar.xz
printf '%s  %s\n' "$CURL_SHA256" /tmp/curl-8.24.0.tar.xz |
	sha256sum -c --quiet
tar -C /tmp -xf /tmp/curl-8.24.0.tar.xz
cd /tmp/curl-8.24.0
PKG_CONFIG_PATH="$openssl/lib/pkgconfig" \
CPPFLAGS="-I$openssl/include" \
LDFLAGS="-L$openssl/lib" \
./configure \
	--prefix="$curl_prefix" \
	--with-openssl="$openssl" \
	--with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
	--with-ca-path=/etc/ssl/certs \
	--enable-static \
	--disable-shared \
	--disable-alt-svc --disable-bearer-auth --disable-digest-auth \
	--disable-kerberos-auth --disable-negotiate-auth --disable-cookies \
	--disable-dateparse --disable-doh \
	--disable-form-api --disable-get-easy-options --disable-headers-api \
	--disable-hsts --disable-ipfs --disable-mime --disable-netrc \
	--enable-websockets --disable-ares --enable-threaded-resolver \
	--without-libpsl --without-brotli --without-zstd \
	--without-nghttp2 --without-nghttp3 --without-ngtcp2 \
	--without-libidn2 --without-librtmp --without-libssh2 \
	--without-libssh --without-libgsasl --without-winidn \
	--disable-ldap --disable-ldaps --disable-rtsp --disable-dict \
	--disable-telnet --disable-tftp --disable-pop3 --disable-imap \
	--disable-smtp --disable-gopher --disable-mqtt \
	--disable-ftp --disable-file --disable-manual --disable-docs
make -j4
make install

TSS_TARBALL="/tmp/tpm2-tss-$TSS_VERSION.tar.gz"
TSS_SIGNATURE="$TSS_TARBALL.asc"
TSS_SIGNER_KEY=/tmp/tpm2-tss-release-key.asc
TSS_KEYRING=/tmp/tpm2-tss-release-key.gpg
curl -fsSL --retry 3 \
	"https://github.com/tpm2-software/tpm2-tss/releases/download/$TSS_VERSION/tpm2-tss-$TSS_VERSION.tar.gz" \
	-o "$TSS_TARBALL"
printf '%s  %s\n' "$TSS_SHA256" "$TSS_TARBALL" | sha256sum -c --quiet
curl -fsSL --retry 3 \
	"https://github.com/tpm2-software/tpm2-tss/releases/download/$TSS_VERSION/tpm2-tss-$TSS_VERSION.tar.gz.asc" \
	-o "$TSS_SIGNATURE"
curl -fsSL --retry 3 https://github.com/moritzbuhl.gpg \
	-o "$TSS_SIGNER_KEY"
fingerprint=$(gpg --batch --with-colons --show-keys "$TSS_SIGNER_KEY" |
	awk -F: '$1 == "fpr" { print $10; exit }')
[ "$fingerprint" = "$TSS_SIGNER_FINGERPRINT" ] || {
	printf 'tpm2-tss signing key has fingerprint %s, not the pinned key\n' \
		"$fingerprint" >&2
	exit 1
}
gpg --batch --yes --dearmor --output "$TSS_KEYRING" "$TSS_SIGNER_KEY"
gpgv --keyring "$TSS_KEYRING" "$TSS_SIGNATURE" "$TSS_TARBALL"
tar -C /tmp -xf "$TSS_TARBALL"
cd "/tmp/tpm2-tss-$TSS_VERSION"
PKG_CONFIG_PATH="$openssl/lib/pkgconfig" \
./configure \
	--prefix="$tss" \
	--libdir="$tss/lib" \
	--enable-static \
	--disable-shared \
	--enable-nodl \
	--disable-fapi \
	--disable-policy \
	--disable-tcti-cmd \
	--disable-tcti-i2c-ftdi \
	--disable-tcti-i2c-helper \
	--disable-tcti-libtpms \
	--disable-tcti-pcap \
	--disable-tcti-spi-ftdi \
	--disable-tcti-spi-helper \
	--disable-tcti-spi-ltt2go \
	--disable-tcti-spidev \
	--disable-tcti-mssim \
	--disable-tcti-swtpm
make -j4
make install

install -m 0644 "$openssl/lib/libcrypto.a" "$tss/lib/libcrypto.a"
install -m 0644 "$openssl/lib/libssl.a" "$tss/lib/libssl.a"
install_distro_archives

rm -rf "$cache"
mkdir -p "$cache"
cp -a "$openssl" "$cache/openssl"
cp -a "$curl_prefix" "$cache/curl"
cp -a "$tss/lib" "$cache/lib"
