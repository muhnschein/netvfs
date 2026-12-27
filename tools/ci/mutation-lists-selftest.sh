#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/mutation-lists.py"
all=$("$script" --all)

status=0

says() {
    local want=$1 why=$2 files=$3 got
    [[ "$want" = all ]] && want=${all#lists=}
    got=$("$script" --classify ${4:-} <<<"$files")
    if [[ "$got" = "lists=$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted lists=$want" >&2
        status=1
    fi
    return 0
}

says '["bridge"]' "a bridge source runs the bridge list" "rust/netvfs-bridge/src/peer.rs"
says '["bridge"]' "a bridge test runs it" "rust/netvfs-bridge/tests/server.rs"
says '["bridge"]' "a test folder named by a test command runs its list" \
    "tests/bridge/contract/tst_contract.cpp"
says '["bridge"]' "a mutated crate's other files run its list" \
    "rust/netvfs-bridge-proto/Cargo.toml"
says '["smb"]' "an SMB interop test runs the SMB list" "tests/interop/smb/run.sh"
says '["sftp","smb"]' "shared interop code runs every list with an interop test" "tests/interop/lib.sh"
says '["ops"]' "a pipe test runs the ops list" "tests/unit/pipe/tst_boundedpipe.cpp"
says '["accounts","bridge","cli","core","discovery","ffi","ops","url"]' \
    "the C++ core runs every list that mutates it" "src/core/url.cpp"
says '["cli"]' "a list's own JSON runs it" "tests/mutations/cli.json"
says '["bridge","helper","sftp","smb"]' "the lockfile runs the Rust lists" "rust/Cargo.lock"
says '["bridge","helper","sftp","smb"]' "a vendored crate runs them" \
    "rust/vendor/ssh-key/src/lib.rs"
says '["bridge","helper","sftp","smb"]' "the shared VFS crate runs them" \
    "rust/netvfs-vfs/src/backend.rs"
says '["bridge","ffi","helper"]' "bridge test helpers run the bridge-test lists" \
    "tests/bridge/common/bridgetest.cpp"
says all "the mutation checker runs all" "tools/mutation-check.py"
says all "this rule runs all" "tools/ci/mutation-lists.py"
says all "the CI workflow runs all" ".github/workflows/ci.yml"
says '[]' "the CI workflow with its mutation jobs as before runs none" ".github/workflows/ci.yml" \
    --workflow-as-before
says '["bridge"]' "beside such a workflow a bridge source still runs the bridge list" \
    $'.github/workflows/ci.yml\nrust/netvfs-bridge/src/peer.rs' --workflow-as-before
says all "beside such a workflow the Makefile still runs all" \
    $'.github/workflows/ci.yml\nMakefile' --workflow-as-before
says all "a qmake project of subprojects runs all" "src/bridge/bridge.pro"
says all "the top qmake project runs all" "netvfs.pro"
says all "a deleted qmake project runs all" "tests/gone/gone.pro"
says '["cli"]' "one program's qmake project runs the lists of its folder" "src/cli/cli.pro"
says '[]' "a qmake project outside any area runs none" "tests/soak/soak.pro"
says all "a qmake include runs all" "tests/test.pri"
says all "the Makefile runs all" "Makefile"
says all "the toolchain runs all" "rust/rust-toolchain.toml"
says all "shared test code runs all" "tests/common/accountsfixture.h"
says all "an empty list runs all" ""
says '[]' "docs outside any area run none" $'doc/SPEC.md\nREADME.md'
says '[]' "the CodeQL workflow runs none" ".github/workflows/codeql.yml"

event() {
    local want=$1 why=$2 got
    got=$(EVENT=$3 "$script" 2>/dev/null | head -n 1)
    if [[ "$got" = "lists=$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted lists=$want" >&2
        status=1
    fi
    return 0
}
event '[]' "a push to main runs none (its PR ran them)" push
event "${all#lists=}" "the weekly run runs all" schedule
event "${all#lists=}" "a run by hand runs all" workflow_dispatch

grouped() {
    local want=$1 why=$2 got
    shift 2
    got=$("$script" --groups "$@")
    if [[ "$got" = "groups=$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted groups=$want" >&2
        status=1
    fi
    return 0
}
grouped '[]' "no list makes no job"
grouped '["cli"]' "one list makes one job" cli
grouped '["bridge","smb ops"]' "the long bridge list gets a job of its own" ops bridge smb
grouped '["bridge","new"]' "an unmeasured list still gets a job" new bridge
grouped '["bridge","smb ops cli","accounts buteo helper sftp local","qml rs discovery ffi core url packaging"]' \
    "all lists share four jobs" $(python3 -c 'import json,sys;print(*json.loads(sys.argv[1][6:]))' "$all")
got=$(EVENT=schedule "$script" 2>/dev/null | sed -n 2p)
members=$(python3 -c 'import json,sys;print(json.dumps(sorted(" ".join(json.loads(sys.argv[1][7:])).split()),separators=(",",":")))' "$got")
if [[ "lists=$members" = "$all" ]]; then
    echo "selftest: ok   the weekly run's jobs hold every list once"
else
    echo "selftest: FAIL the weekly run's jobs hold $members, not ${all#lists=}" >&2
    status=1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
workflow="$root/.github/workflows/ci.yml"
drives() {
    local want=$1 why=$2 edit=$3 got
    sed -e "$edit" "$workflow" >"$work/ci.yml"
    if cmp -s "$workflow" "$work/ci.yml"; then
        echo "selftest: FAIL $why -- the edit changed nothing" >&2
        status=1
        return 0
    fi
    got=$("$script" --workflow-parts "$workflow" "$work/ci.yml")
    if [[ "$got" = "drives-lists=$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got, wanted drives-lists=$want" >&2
        status=1
    fi
    return 0
}
drives false "an edit to the RPM job leaves the lists alone" 's/^    name: Sailfish OS .*/    name: RPMs/'
drives false "an edit to the fuzzing job leaves the lists alone" 's/build-fuzz 60/build-fuzz 30/'
drives true "an edit to the mutation job runs the lists" 's/^        run: .*mutation-group\.sh.*/        run: true/'
drives true "an edit to the job that picks the lists runs them" 's/^        run: .*mutation-lists\.py.*/        run: true/'
drives true "an edit above the jobs runs the lists" 's/^  MUTANTS_VERSION: .*/  MUTANTS_VERSION: 1.0.0/'
drives true "a mutation job that is gone runs the lists" '/^  mutation:$/,/^  rust-mutants:$/{/^  rust-mutants:$/!d}'

count=$(ls "$root"/tests/mutations/*.json | wc -l)
if [[ $(python3 -c 'import json,sys;print(len(json.loads(sys.argv[1][6:])))' "$all") -eq "$count" ]]; then
    echo "selftest: ok   --all names every list"
else
    echo "selftest: FAIL --all names $all, not the $count lists" >&2
    status=1
fi
exit "$status"
