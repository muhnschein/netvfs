#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/rust-fuzz.sh"
targets=$(find "$root/rust/fuzz/fuzz_targets" -name '*.rs' -printf '%f\n' | sed 's/\.rs$//' | sort)
status=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for tool in rustup cargo; do
    printf '#!/bin/sh\nexit 97\n' >"$work/$tool"
    chmod +x "$work/$tool"
done

picks() {
    local want=$1 why=$2 part=$3 got
    got=$(sh "$script" --pick "$part" <<<"$targets" | tr '\n' ' ')
    if [[ "$got" = "$want" && -n "$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted $want" >&2
        status=1
    fi
}

every=$(tr '\n' ' ' <<<"$targets")
picks "$every" "one part runs every target" 0/1
picks "$(awk 'NR % 3 == 1' <<<"$targets" | tr '\n' ' ')" "the first of three parts starts at the first target" 0/3
picks "$(awk 'NR % 3 == 0' <<<"$targets" | tr '\n' ' ')" "the last of three parts ends the round" 2/3

shared=$(for part in 0/3 1/3 2/3; do sh "$script" --pick "$part" <<<"$targets"; done | sort | tr '\n' ' ')
if [[ "$shared" = "$(sort <<<"$targets" | tr '\n' ' ')" && $(wc -w <<<"$shared") -ge 3 ]]; then
    echo "selftest: ok   three parts run every target once"
else
    echo "selftest: FAIL three parts run $shared, not every target once" >&2
    status=1
fi

parts=$(grep -c 'rust-fuzz\.sh 60 "\$PART/3"' "$root/.github/workflows/ci.yml")
matrix=$(grep -c '^        part: \[0, 1, 2\]$' "$root/.github/workflows/ci.yml")
if [[ $parts -eq 1 && $matrix -eq 1 ]]; then
    echo "selftest: ok   the workflow starts all three parts"
else
    echo "selftest: FAIL the workflow does not start parts 0, 1 and 2 of 3" >&2
    status=1
fi

refuses() {
    local why=$1 got code
    shift
    got=$(PATH="$work:$PATH" sh "$script" "$@" 2>&1 </dev/null)
    code=$?
    if [[ $code -eq 2 && "$got" == "Usage: rust-fuzz.sh <seconds> [<k>/<n>]"* ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- exit $code, printed $got" >&2
        status=1
    fi
}
refuses "no arguments print usage"
refuses "a part past the last prints usage" --pick 3/3
refuses "a part of nothing prints usage" 60 0/0
refuses "a part that is no number prints usage" --pick one/3
refuses "seconds that are no number print usage" soon
exit "$status"
