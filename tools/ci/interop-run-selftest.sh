#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)

status=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check() {
    local why=$1
    shift
    if "$@"; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why" >&2
        status=1
    fi
    return 0
}

cp "$root/tests/interop/run.sh" "$work/run.sh"
mkdir -p "$work/a" "$work/b" "$work/bb"
printf 'echo ran-a\n' >"$work/a/run.sh"
printf 'echo ran-b\nexit 1\n' >"$work/b/run.sh"
printf 'echo ran-bb\n' >"$work/bb/run.sh"

run() {
    NETVFS_INTEROP_SKIP=$1 sh "$work/run.sh" "$work" >"$work/out" 2>&1
    echo $? >"$work/status"
}
ran() { grep -qx "ran-$1" "$work/out"; }
exited() { [ "$(cat "$work/status")" = "$1" ]; }

run ""
check "no skip list runs every suite" eval 'ran a && ran b && ran bb'
check "a failing suite fails the run" exited 1

run "b"
check "a skipped suite does not run" eval '! ran b'
check "a skipped suite is named in the output" grep -qx "== interop: b SKIPPED (NETVFS_INTEROP_SKIP)" "$work/out"
check "a skipped suite's failure does not count" exited 0
check "skipping one name runs the others" eval 'ran a && ran bb'

run "bb"
check "a name only skips the suite of exactly that name" eval 'ran b && ! ran bb'

run "a b"
check "a list of names skips each" eval '! ran a && ! ran b && ran bb'

exit $status
