#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/compare-rpms.sh"

if ! command -v rpmbuild >/dev/null 2>&1; then
    if [[ -n "${CI:-}" ]]; then
        echo "selftest: FAIL rpmbuild not installed" >&2
        exit 1
    fi
    echo "selftest: SKIP rpmbuild not installed"
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

build() {
    local into=$1 preamble="" sections="" attr="" host=one post=true trigger=true filetrigger=true \
        requires="Requires: bash" release=1 setting=%config
    shift
    [[ $# -eq 0 ]] || local "$@"
    mkdir -p "$into"
    cat >"$work/tiny.spec" <<SPEC
Name: tiny
Version: 1
Release: $release
Summary: tiny
License: MIT
BuildArch: noarch
$requires
$preamble
%description
tiny
%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc
echo tiny >%{buildroot}/usr/bin/tiny
echo helper >%{buildroot}/usr/bin/helper
chmod 755 %{buildroot}/usr/bin/tiny %{buildroot}/usr/bin/helper
echo setting >%{buildroot}/etc/tiny.conf
%post
$post
%triggerin -- bash
$trigger
%filetriggerin -- /usr/share
$filetrigger
$sections
%files
$attr /usr/bin/tiny
%caps(cap_net_raw=ep) /usr/bin/helper
$setting /etc/tiny.conf
SPEC
    rm -rf "$work/top"
    if ! rpmbuild -bb --quiet --define "_topdir $work/top" --define "_buildhost $host" \
        "$work/tiny.spec" >"$work/build.log" 2>&1; then
        echo "selftest: FAIL rpmbuild failed:" >&2
        cat "$work/build.log" >&2
        exit 1
    fi
    cp "$work"/top/RPMS/noarch/*.rpm "$into/"
}

build "$work/rebuilt"

compares() {
    local want_code=$1 want=$2 why=$3 got code
    got=$(sh "$script" "$work/rebuilt" "$work"/copy/*.rpm 2>&1)
    code=$?
    if [[ $code -eq $want_code && "$got" == "tiny-1-"*".noarch.rpm: $want"* ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- exit $code, printed:" >&2
        echo "$got" >&2
        status=1
    fi
    rm -rf "$work/copy"
}

mkdir -p "$work/copy"
cp "$work"/rebuilt/*.rpm "$work/copy/"
compares 0 "VERIFIED" "the same file is verified"

build "$work/copy" host=two
compares 1 "SAME FILES" "only the build host differs: same files"

build "$work/copy" sections="%preun
touch /tmp/x"
compares 2 "DIFFERENT" "an added install script is different"

build "$work/copy" post="touch /tmp/x"
compares 2 "DIFFERENT" "a changed install script is different"

build "$work/copy" trigger="touch /tmp/x"
compares 2 "DIFFERENT" "a changed trigger is different"

build "$work/copy" filetrigger="touch /tmp/x"
compares 2 "DIFFERENT" "a changed file trigger is different"

for kind in Provides Obsoletes Conflicts Recommends Suggests Supplements Enhances; do
    build "$work/copy" preamble="$kind: other"
    compares 2 "DIFFERENT" "an added $kind is different"
done

build "$work/copy" requires="Requires: bash other"
compares 2 "DIFFERENT" "an added Requires is different"

build "$work/copy" requires="Requires(pre): bash"
compares 2 "DIFFERENT" "a Requires needed before install is different"

build "$work/copy" release=2
compares 2 "DIFFERENT" "another release is different"

build "$work/copy" attr="%caps(cap_setuid=ep)"
compares 2 "DIFFERENT" "an added file capability is different"

build "$work/copy" attr="%config"
compares 2 "DIFFERENT" "one more file marked %config is different"

build "$work/copy" attr="%verify(not md5)"
compares 2 "DIFFERENT" "a file not verified by checksum is different"

build "$work/copy" attr="%attr(4755,root,root)"
compares 2 "DIFFERENT" "a setuid file is different"

real_rpm=$(command -v rpm)
mkdir "$work/bin"
for query in FILELINKTOS FILEVERIFYFLAGS REQUIREFLAGS --filetriggers; do
    cat >"$work/bin/rpm" <<SHIM
#!/bin/sh
case "\$*" in *$query*) exit 1 ;; esac
exec "$real_rpm" "\$@"
SHIM
    chmod +x "$work/bin/rpm"
    build "$work/copy" host=two
    got=$(PATH="$work/bin:$PATH" sh "$script" "$work/rebuilt" "$work"/copy/*.rpm 2>&1)
    code=$?
    if [[ $code -eq 3 && "$got" == *"can't unpack or read it"* ]]; then
        echo "selftest: ok   rpm failing on $query: couldn't compare"
    else
        echo "selftest: FAIL rpm failing on $query -- exit $code, printed:" >&2
        echo "$got" >&2
        status=1
    fi
    rm -rf "$work/copy"
done

exit "$status"
