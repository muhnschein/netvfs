#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/codeql-query-tests.sh"

if [[ ! -x "$script" ]]; then
    echo "selftest: FAIL $script is missing or not executable" >&2
    exit 1
fi

status=0
cases=0

expect() {
    local want=$1 why=$2 got=$3
    cases=$((cases + 1))
    if [[ "$got" = "query_tests=$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted query_tests=$want" >&2
        status=1
    fi
    return 0
}

says() {
    local want=$1 why=$2 files=$3
    expect "$want" "$why" "$("$script" --classify <<<"$files")"
    return 0
}

says false "docs alone skip the query test" "doc/SPEC.md"
says false "Rust alone skips it" "rust/netvfs-smb/src/client.rs"
says false "C++ alone skips it" "src/core/session.cpp"
says false "another workflow skips it" ".github/workflows/ci.yml"
says true "a query runs it" ".github/codeql/rust-queries/HardcodedCryptographicValue.ql"
says true "a query test runs it" ".github/codeql/rust-queries-tests/qlpack.yml"
says true "the CodeQL workflow runs it" ".github/workflows/codeql.yml"
says true "a query after Rust runs it" $'rust/netvfs-vfs/src/lib.rs\n.github/codeql/codeql-config-rust.yml'
says true "an empty list runs it" ""

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git_() {
    git -C "$work" -c user.name=t -c user.email=t@t "$@" >/dev/null 2>&1
    return $?
}
git_ init -q
echo a >"$work/main.rs"
git_ add . && git_ commit -qm code

event() {
    local want=$1 why=$2 name=$3
    expect "$want" "$why" "$(cd "$work" && EVENT=$name "$script" 2>/dev/null)"
    return 0
}

event true "a first commit (no base to diff) runs it" pull_request
echo b >"$work/main.rs"
git_ add . && git_ commit -qm code
event false "a PR touching Rust alone skips it" pull_request
event true "a push to main runs it" push
event true "the weekly run runs it" schedule

echo "selftest: $cases case(s)"
if [[ "$status" -ne 0 ]]; then
    echo "selftest: FAILED" >&2
fi
exit "$status"
