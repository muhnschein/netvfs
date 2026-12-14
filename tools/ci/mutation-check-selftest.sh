#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0
mkdir "$work/build"
printf 'all:\n\t! grep -q "(" %s\n' "$work/source" >"$work/build/Makefile"

checks() {
    local want_code=$1 why=$2 replace=$3 test=$4 got code
    shift 4
    echo "a b" >"$work/source"
    printf '[{"name": "x", "file": "%s", "search": "a", "replace": "%s", "test": "%s"}]\n' \
        "$work/source" "$replace" "$test" >"$work/list.json"
    got=$(python3 "$root/tools/mutation-check.py" --build "$work/build" "$work/list.json" 2>&1)
    code=$?
    local ok=1
    for want in "$@"; do
        [[ "$got" == *"$want"* ]] || ok=0
    done
    if [[ $code -eq $want_code && $ok -eq 1 && "$(cat "$work/source")" = "a b" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- exit $code, source $(cat "$work/source"), printed:" >&2
        echo "$got" >&2
        status=1
    fi
}

checks 0 "a mutation the test catches is killed" "c" "grep -q a $work/source" "KILLED   x" "1/1 mutations killed"
checks 1 "a mutation the test misses survives" "c" "true" "SURVIVED x" "0/1 mutations killed"
checks 1 "a mutation that does not build is broken, not killed" "(" "true" \
    "BROKEN   x: does not build with the mutation" "0/1 mutations killed" "Error"
checks 4 "a test that fails without the mutation stops the check" "c" "false" \
    "BASELINE test fails without any mutation: false"
echo "(" >"$work/build/broken"
printf 'all:\n\t! test -e %s\n' "$work/build/broken" >"$work/build/Makefile"
checks 4 "a build that fails without the mutation stops the check" "c" "grep -q a $work/source" \
    "BASELINE build fails without any mutation"

exit "$status"
