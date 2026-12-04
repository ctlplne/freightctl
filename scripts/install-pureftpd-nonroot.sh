#!/bin/sh
# Build stock pure-ftpd 1.0.54 as an independent FTPS partner server for
# the AS3 sending journey. The source is the unmodified upstream release,
# checked against a pinned SHA-256 (the same pin Homebrew uses). Upstream's
# own --with-nonroot option lets the server run as the task user on
# loopback, and --with-virtualchroot confines each account to its home
# folder in user space, so no root, chroot(2), PAM or system account is
# needed. --with-throttling lets a journey slow one upload down enough to
# cut it mid-transfer. TLS uses the platform OpenSSL; virtual users live in
# a task-owned PureDB file.
#
# pure-ftpd chooses explicit (AUTH TLS) or implicit FTPS at build time, so
# "implicit" builds a second copy with upstream's --with-implicittls.
#
# Output: .cache/freightctl-pureftpd-1.0.54-nonroot[-implicit]/{sbin/pure-ftpd,bin/pure-pw}
set -eu
version=1.0.54
pin=dc9140420ec44f7829579591ff378aa6396b4604b9c6aeae847368e0f35bd7b2
root=$(cd "$(dirname "$0")/.." && pwd)
options="--with-nonroot --with-virtualchroot --with-throttling --with-tls --with-puredb --without-inetd --without-humor --without-banner"
suffix=""
case "${1:-explicit}" in
explicit) ;;
implicit) suffix="-implicit" options="$options --with-implicittls" ;;
*)
	echo "usage: $0 [explicit|implicit]" >&2
	exit 2
	;;
esac
prefix="$root/.cache/freightctl-pureftpd-$version-nonroot$suffix"
work="$root/.cache/freightctl-pureftpd-$version-build$suffix"
if [ -x "$prefix/sbin/pure-ftpd" ] && [ -x "$prefix/bin/pure-pw" ] && [ -f "$prefix/build.txt" ] &&
	[ "$(cat "$prefix/build.txt")" = "$pin $options" ]; then
	echo "$prefix/sbin/pure-ftpd"
	exit 0
fi
rm -rf "$work" "$prefix"
mkdir -p "$work"
tarball="$work/pure-ftpd-$version.tar.gz"
# Reuse a Homebrew-cached copy of the same release when present; otherwise
# download it from upstream. Either way the pin decides.
cached=""
if command -v brew >/dev/null 2>&1; then
	cached=$(ls "$(brew --cache)"/downloads/*--pure-ftpd-$version.tar.gz 2>/dev/null | head -1 || true)
fi
if [ -n "$cached" ]; then
	cp "$cached" "$tarball"
else
	curl -fsSL --proto '=https' --tlsv1.2 -o "$tarball" "https://download.pureftpd.org/pub/pure-ftpd/releases/pure-ftpd-$version.tar.gz"
fi
actual=$( (sha256sum "$tarball" 2>/dev/null || shasum -a 256 "$tarball") | cut -d' ' -f1)
if [ "$actual" != "$pin" ]; then
	echo "pure-ftpd source SHA-256 differs: $actual" >&2
	exit 1
fi
mkdir -p "$work/src"
tar -xzf "$tarball" -C "$work/src"
cd "$work/src/pure-ftpd-$version"
cppflags="" ldflags=""
if command -v brew >/dev/null 2>&1; then
	# Homebrew keeps OpenSSL (TLS) and libsodium (pure-pw password hashing)
	# outside the default search paths.
	for formula in openssl@4 libsodium; do
		if dir=$(brew --prefix "$formula" 2>/dev/null) && [ -d "$dir/include" ]; then
			cppflags="$cppflags -I$dir/include" ldflags="$ldflags -L$dir/lib"
		fi
	done
fi
# shellcheck disable=SC2086
CPPFLAGS="$cppflags" LDFLAGS="$ldflags" ./configure --quiet --prefix="$prefix" $options >"$work/configure.log" 2>&1
make -s >"$work/make.log" 2>&1
make -s install >"$work/install.log" 2>&1
echo "$pin $options" >"$prefix/build.txt"
cd "$root"
rm -rf "$work"
echo "$prefix/sbin/pure-ftpd"
