#!/bin/sh
# Build stock c-icap 0.6.5 (an ICAP server) with c-icap-modules 0.5.7 (its
# virus_scan service and clamd_mod engine connector) as the independent ICAP
# antivirus service for the S-ICAP journey. Both are the unmodified upstream
# release tags, checked against pinned SHA-256 values. The server runs as
# the task user on loopback; TLS uses the platform OpenSSL. virus_scan hands
# each body to a stock ClamAV clamd over its local socket; the ClamAV
# library module is not built (--without-clamav), so this build never loads
# a signature database itself.
#
# Needs a C toolchain, autoconf, automake, libtool and OpenSSL headers.
#
# Output: .cache/freightctl-c-icap-0.6.5-nonroot/{bin/c-icap,lib/c_icap/*.so}
set -eu
server=0.6.5
server_pin=6ac51b6dd39690a6ccc62e807f065e92131498687d4201a69ae9570b68bab1e5
modules=0.5.7
modules_pin=a7ea38d09888920da12167d4f26669bbc454401561570e24a63af52f9f17cadc
root=$(cd "$(dirname "$0")/.." && pwd)
prefix="$root/.cache/freightctl-c-icap-$server-nonroot"
work="$root/.cache/freightctl-c-icap-$server-build"
stamp="$server_pin $modules_pin"
if [ -x "$prefix/bin/c-icap" ] && [ -f "$prefix/lib/c_icap/virus_scan.so" ] && [ -f "$prefix/lib/c_icap/clamd_mod.so" ] &&
	[ -f "$prefix/build.txt" ] && [ "$(cat "$prefix/build.txt")" = "$stamp" ]; then
	echo "$prefix"
	exit 0
fi
rm -rf "$work" "$prefix"
mkdir -p "$work/src"
fetch() { # name tag pin
	curl -fsSL --proto '=https' --tlsv1.2 -o "$work/$1.tar.gz" "https://codeload.github.com/c-icap/$1/tar.gz/refs/tags/$2"
	actual=$( (sha256sum "$work/$1.tar.gz" 2>/dev/null || shasum -a 256 "$work/$1.tar.gz") | cut -d' ' -f1)
	if [ "$actual" != "$3" ]; then
		echo "$1 $2 source SHA-256 differs: $actual" >&2
		exit 1
	fi
	tar -xzf "$work/$1.tar.gz" -C "$work/src"
}
fetch c-icap-server "C_ICAP_$server" "$server_pin"
fetch c-icap-modules "C_ICAP_MODULES_$modules" "$modules_pin"
openssl="--with-openssl"
libtoolize=libtoolize
if command -v brew >/dev/null 2>&1; then
	libtoolize=glibtoolize
	for formula in openssl@3 openssl@4; do
		if dir=$(brew --prefix "$formula" 2>/dev/null) && [ -f "$dir/include/openssl/ssl.h" ]; then
			openssl="--with-openssl=$dir"
			break
		fi
	done
fi
cd "$work/src/c-icap-server-C_ICAP_$server"
LIBTOOLIZE=$libtoolize autoreconf -fi >"$work/server-autoreconf.log" 2>&1
./configure --quiet --prefix="$prefix" --localstatedir="$prefix/var" --without-bdb --without-zlib --without-bzlib --without-brotli \
	--without-zstd --without-ldap --without-memcached "$openssl" >"$work/server-configure.log" 2>&1
make -s >"$work/server-make.log" 2>&1
make -s install SOCKDIR="$prefix/var/run/c-icap" >"$work/server-install.log" 2>&1
cd "$work/src/c-icap-modules-C_ICAP_MODULES_$modules"
LIBTOOLIZE=$libtoolize autoreconf -fi >"$work/modules-autoreconf.log" 2>&1
./configure --quiet --prefix="$prefix" --with-c-icap="$prefix" --without-clamav --without-bdb >"$work/modules-configure.log" 2>&1
make -s >"$work/modules-make.log" 2>&1
make -s install >"$work/modules-install.log" 2>&1
test -f "$prefix/lib/c_icap/virus_scan.so" && test -f "$prefix/lib/c_icap/clamd_mod.so"
echo "$stamp" >"$prefix/build.txt"
cd "$root"
rm -rf "$work"
echo "$prefix"
