#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/rust-mutants.sh"

status=0

prints_usage() {
    local why=$1
    shift
    local got code
    got=$(sh "$script" "$@" 2>&1 > /dev/null)
    code=$?
    if [[ $code -eq 2 \
        && "$got" == *"Usage: rust-mutants.sh diff <base revision> [<ffi-libs.sh dir> [<k>/<n>]]"* \
        && "$got" == *"Usage: rust-mutants.sh crate <package> [<ffi-libs.sh dir> [<k>/<n>]]"* \
        && "$got" == *"Usage: rust-mutants.sh interop <package> <base revision | all> <k>/<n> <command>"* \
        && "$got" == *"Usage: rust-mutants.sh shards <base revision> <mutants per shard> <most shards>"* \
        && "$got" == *"Usage: rust-mutants.sh shards-for <mutants> <mutants per shard> <most shards>"* \
        && "$got" == *"Usage: rust-mutants.sh packages <package | all>"* \
        && "$got" != *'$'* ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- exit $code, printed:" >&2
        echo "$got" >&2
        status=1
    fi
}

prints_usage "no arguments print usage"
prints_usage "--help prints usage" --help
prints_usage "unknown mode prints usage" bogus origin/main
prints_usage "interop without command prints usage" interop netvfs-sftp all 0/1

prints_usage "shards without its limits prints usage" shards origin/main
prints_usage "shards-for without its limits prints usage" shards-for 10

shards() {
    local want=$1 why=$2 got
    got=$(sh "$script" shards-for "$3" 25 12 | tr '\n' ' ')
    if [[ "$got" = "$want " ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted $want" >&2
        status=1
    fi
}
shards "shards=[] shard_count=0" "no mutant starts no shard" 0
shards "shards=[0] shard_count=1" "one mutant fits one shard" 1
shards "shards=[0] shard_count=1" "a full shard stays one shard" 25
shards "shards=[0,1] shard_count=2" "one mutant more starts a second shard" 26
shards "shards=[0,1,2,3,4,5,6,7,8,9,10,11] shard_count=12" "the most shards hold the last full load" 300
shards "shards=[0,1,2,3,4,5,6,7,8,9,10,11] shard_count=12" "more mutants never start more shards" 5000

got=$(sh "$script" shards HEAD 25 12 2>/dev/null | tr '\n' ' ')
if [[ "$got" = "shards=[] shard_count=0 " ]]; then
    echo "selftest: ok   no Rust change starts no shard"
else
    echo "selftest: FAIL no Rust change starts no shard -- got $got" >&2
    status=1
fi
gone() {
    local got code
    got=$(sh "$script" "$@" 2>/dev/null)
    code=$?
    if [[ $code -eq 1 && -z "$got" ]]; then
        echo "selftest: ok   $1 from a base that is gone fails"
    else
        echo "selftest: FAIL $1 from a base that is gone -- exit $code, printed $got" >&2
        status=1
    fi
}
gone shards no-such-revision 25 12
gone diff no-such-revision

prints_usage "packages without a crate prints usage" packages
every=$(grep '^members = ' "$root/rust/Cargo.toml" | grep -o '"netvfs-[a-z-]*"' | tr -d '"' | sort | tr '\n' ' ')
got=$(sh "$script" packages all | sed -e 's/^packages=\[//' -e 's/\]$//' | tr -d '"' | tr ',' ' ')
if [[ -n "$every" && "$got " = "$every" ]]; then
    echo "selftest: ok   packages all names every workspace crate"
else
    echo "selftest: FAIL packages all names every workspace crate -- got $got, wanted $every" >&2
    status=1
fi
got=$(sh "$script" packages netvfs-vfs)
if [[ "$got" = 'packages=["netvfs-vfs"]' ]]; then
    echo "selftest: ok   packages with one crate names that crate"
else
    echo "selftest: FAIL packages with one crate names that crate -- got $got" >&2
    status=1
fi
got=$(sh "$script" packages netvfs-nowhere 2>&1)
code=$?
if [[ $code -eq 1 && "$got" = "rust-mutants: no crate netvfs-nowhere in the workspace" ]]; then
    echo "selftest: ok   packages refuses a crate the workspace lacks"
else
    echo "selftest: FAIL packages refuses a crate the workspace lacks -- exit $code, printed $got" >&2
    status=1
fi

if [[ $status -eq 0 ]]; then
    echo "selftest: rust-mutants usage passed"
fi
exit "$status"
