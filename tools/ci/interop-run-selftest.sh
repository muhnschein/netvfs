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
ran() { grep -Eqx "[0-9]{2}:[0-9]{2}:[0-9]{2} ran-$1" "$work/out"; }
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

cat >"$work/meet.sh" <<'EOF'
echo "$1" >>"$2/order"
i=0
while [ "$(wc -l <"$2/order")" -lt 2 ] && [ $i -lt 20 ]; do
    sleep 0.1
    i=$((i + 1))
done
[ "$(wc -l <"$2/order")" -lt 2 ] || [ "$(head -n 1 "$2/order")" != "$1" ] || echo met
EOF
rm -r "$work/b" "$work/bb"
mkdir "$work/nextcloud"
for name in a nextcloud; do
    echo "sh '$work/meet.sh' $name '$work'" >"$work/$name/run.sh"
done
NETVFS_INTEROP_JOBS=1 sh "$work/run.sh" "$work" >"$work/out" 2>&1
check "no more suites at once than allowed" eval '! grep -q met "$work/out"'
check "the longest suite starts first" eval '[ "$(tr "\n" " " <"$work/order")" = "nextcloud a " ]'
rm "$work/order"
NETVFS_INTEROP_JOBS=2 sh "$work/run.sh" "$work" >"$work/out" 2>&1
check "suites run at the same time" grep -q met "$work/out"

for jobs in 0 -1 wrong 10000; do
    NETVFS_INTEROP_JOBS=$jobs timeout 20 sh "$work/run.sh" "$work" >"$work/out" 2>&1
    echo $? >"$work/status"
    check "NETVFS_INTEROP_JOBS=$jobs is refused" eval 'exited 2 && grep -q NETVFS_INTEROP_JOBS "$work/out"'
done

exit $status
