#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/codeql-languages.sh"

if [[ ! -x "$script" ]]; then
    echo "selftest: FAIL $script is missing or not executable" >&2
    exit 1
fi

status=0
cases=0
all='["actions","c-cpp","python","rust"]'

expect() {
    local languages=$1 tests=$2 why=$3 got=$4
    cases=$((cases + 1))
    local want="languages=$languages"$'\n'"query_tests=$tests"
    if [[ "$got" = "$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got [$got], wanted [$want]" >&2
        status=1
    fi
    return 0
}

says() {
    local languages=$1 tests=$2 why=$3 files=$4
    expect "$languages" "$tests" "$why" "$("$script" --classify <<<"$files")"
    return 0
}

says '["actions"]' false "docs alone analyse workflows only" $'doc/SPEC.md\nREADME.md'
says '["actions"]' false "a QML page analyses workflows only" "accounts/ui/qml/AccountSettings.qml"
says '["actions"]' false "a workflow alone analyses workflows only" ".github/workflows/ci.yml"
says '["actions"]' false "a shell script analyses workflows only" "tools/ci/changes.sh"
says '["actions","rust"]' false "a Rust source analyses Rust" "rust/netvfs-smb/src/client.rs"
says '["actions","rust"]' false "a crate manifest analyses Rust" "rust/netvfs-smb/Cargo.toml"
says '["actions","rust"]' false "the workspace manifest analyses Rust" "rust/Cargo.toml"
says '["actions","rust"]' false "the lockfile analyses Rust" "rust/Cargo.lock"
says '["actions","rust"]' false "the toolchain pin analyses Rust" "rust/rust-toolchain.toml"
says '["actions","rust"]' false "cargo config analyses Rust" "rust/.cargo/config.toml"
says '["actions","rust"]' false "a vendored crate's notes analyse Rust" "rust/vendor/ssh-key/README.netvfs.md"
for ext in c cc cpp cxx h hh hpp hxx; do
    says '["actions","c-cpp"]' false "a .$ext file analyses C++" "src/core/session.$ext"
done
says '["actions"]' false "a qmake project analyses workflows only" "src/core/core.pro"
says '["actions","c-cpp"]' false "a submodule bump analyses C++" "vendor/host/buteo-syncfw"
says '["actions","python"]' false "a Python tool analyses Python" "tools/ci/mutation-lists.py"
says '["actions","c-cpp","python","rust"]' false "each language its own file" \
    $'tools/mutation-check.py\nsrc/core/a.cpp\nrust/netvfs-vfs/src/lib.rs'
says '["actions","c-cpp","rust"]' false "order of files does not matter" \
    $'rust/netvfs-vfs/src/lib.rs\nREADME.md\nsrc/core/a.cpp'
says "$all" true "a CodeQL query analyses everything and tests the queries" \
    ".github/codeql/rust-queries/AccessInvalidPointer.ql"
says "$all" true "the CodeQL workflow analyses everything and tests the queries" \
    ".github/workflows/codeql.yml"
says "$all" true "an empty list analyses everything" ""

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
    local languages=$1 tests=$2 why=$3 got
    got=$(cd "$work" && EVENT=$4 "$script" 2>/dev/null)
    expect "$languages" "$tests" "$why" "$got"
    return 0
}

event "$all" true "a first commit (no base to diff) analyses everything" pull_request
echo a >"$work/README.md"
git_ add . && git_ commit -qm docs
event '["actions"]' false "a PR touching docs alone analyses workflows only" pull_request
event "$all" true "a push to main analyses everything" push
event "$all" true "the weekly run analyses everything" schedule
echo b >"$work/main.rs"
git_ add . && git_ commit -qm code
event '["actions","rust"]' false "a PR touching Rust analyses Rust" pull_request

echo "selftest: $cases case(s)"
if [[ "$status" -ne 0 ]]; then
    echo "selftest: FAILED" >&2
fi
exit "$status"
