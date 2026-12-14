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
    local into=$1 preamble=$2 sections=$3 attr=$4 host=${5:-one} post=${6:-true} trigger=${7:-true}
    mkdir -p "$into"
    cat >"$work/tiny.spec" <<SPEC
Name: tiny
Version: 1
Release: 1
Summary: tiny
License: MIT
BuildArch: noarch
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
$sections
%files
$attr /usr/bin/tiny
%caps(cap_net_raw=ep) /usr/bin/helper
%config /etc/tiny.conf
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

build "$work/rebuilt" "" "" ""

compares() {
    local want_code=$1 want=$2 why=$3 got code
    got=$(sh "$script" "$work/rebuilt" "$work/copy/tiny-1-1.noarch.rpm" 2>&1)
    code=$?
    if [[ $code -eq $want_code && "$got" == "tiny-1-1.noarch.rpm: $want"* ]]; then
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

build "$work/copy" "" "" "" two
compares 1 "SAME FILES" "only the build host differs: same files"

build "$work/copy" "" "%preun
touch /tmp/x" ""
compares 2 "DIFFERENT" "an added install script is different"

build "$work/copy" "" "" "" one "touch /tmp/x"
compares 2 "DIFFERENT" "a changed install script is different"

build "$work/copy" "" "" "" one true "touch /tmp/x"
compares 2 "DIFFERENT" "a changed trigger is different"

for kind in Requires Provides Obsoletes Conflicts Recommends Suggests Supplements Enhances; do
    build "$work/copy" "$kind: other" "" ""
    compares 2 "DIFFERENT" "an added $kind is different"
done

build "$work/copy" "" "" "%caps(cap_setuid=ep)"
compares 2 "DIFFERENT" "an added file capability is different"

build "$work/copy" "" "" "%config"
compares 2 "DIFFERENT" "one more file marked %config is different"

exit "$status"
