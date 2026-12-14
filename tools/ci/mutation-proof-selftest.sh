#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
status=0

in_repo() {
    git -C "$repo" -c user.name=selftest -c user.email=selftest@invalid -c commit.gpgsign=false "$@"
}

commit() {
    in_repo add -A && in_repo commit -q -m "$1"
}

key() {
    MUTANTS_VERSION=${2:-1.0.0} sh "$repo/tools/ci/mutation-proof.sh" "$1" 2>/dev/null
}

mkdir -p "$repo/tools/ci" "$repo/rust/.cargo"
git init -q -b main "$repo"
cp "$root/tools/ci/mutation-proof.sh" "$repo/tools/ci/"
for tool in tools/mutation-check.py tools/ci/mutation-lists.py tools/ci/rust-mutants.sh rust/.cargo/mutants.toml; do
    echo "$tool" >"$repo/$tool"
done
seq 1 60 >"$repo/source.txt"
seq 1 60 >"$repo/other.txt"
seq 1 60 >"$repo/notes.md"
mkdir -p "$repo/rust/vendor/crate"
seq 1 60 >"$repo/rust/vendor/crate/README.md"
printf '\000\001\002' >"$repo/blob.bin"
commit start

in_repo checkout -q -b change
sed -i 's/^30$/thirty/' "$repo/source.txt"
sed -i 's/^30$/thirty/' "$repo/notes.md"
commit change
first=$(key main)

same() {
    local why=$1 got=$2
    if [[ "$got" = "$first" && "$got" = key=?* ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got after $first" >&2
        status=1
    fi
}

differs() {
    local why=$1 got=$2
    if [[ "$got" != "$first" && "$got" = key=?* && "$first" = key=?* ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- got $got after $first" >&2
        status=1
    fi
}

main_moves() {
    in_repo checkout -q main
    "$@"
    commit "main moves"
    in_repo checkout -q -B merged change
    if ! in_repo merge -q --no-edit main >/dev/null 2>&1; then
        echo "selftest: FAIL main did not merge into the change" >&2
        exit 1
    fi
}

elsewhere() {
    sed -i -e '1i zero' -e 's/^55$/fifty-five/' "$repo/source.txt"
    echo more >>"$repo/other.txt"
}
main_moves elsewhere
same "main merged in, the change as before: remembered" "$(key main)"
differs "another version of the mutation tool: forgotten" "$(key main 2.0.0)"

echo more >>"$repo/other.txt"
commit "the change grows"
differs "the change grew: forgotten" "$(key main)"
in_repo reset -q --hard HEAD^

sed -i 's/^thirty$/THIRTY/' "$repo/notes.md"
commit "the change words its docs another way"
same "the docs of the change say something else: remembered" "$(key main)"
in_repo reset -q --hard HEAD^

sed -i 's/^30$/thirty/' "$repo/rust/vendor/crate/README.md"
commit "the change touches a vendored README"
differs "a vendored crate's README changed too: forgotten" "$(key main)"
in_repo reset -q --hard HEAD^

sed -i 's/^thirty$/THIRTY/' "$repo/source.txt"
commit "the change says something else"
differs "the same line changed another way: forgotten" "$(key main)"
in_repo reset -q --hard HEAD^

sed -i 's/^40$/    40/' "$repo/source.txt"
commit "the change indents a line"
indented=$(key main)
in_repo reset -q --hard HEAD^
sed -i 's/^40$/  40/' "$repo/source.txt"
commit "the change indents the same line less"
less=$(key main)
in_repo reset -q --hard HEAD^
if [[ "$indented" != "$less" && "$indented" = key=?* && "$less" = key=?* ]]; then
    echo "selftest: ok   two changes that differ only in indentation: two keys"
else
    echo "selftest: FAIL two changes that differ only in indentation -- got $indented and $less" >&2
    status=1
fi

printf '\000\001\003' >"$repo/blob.bin"
commit "binary one"
one=$(key main)
in_repo reset -q --hard HEAD^
printf '\000\001\004' >"$repo/blob.bin"
commit "binary two"
two=$(key main)
in_repo reset -q --hard HEAD^
if [[ "$one" != "$two" && "$one" = key=?* && "$two" = key=?* ]]; then
    echo "selftest: ok   two binary files that differ: two keys"
else
    echo "selftest: FAIL two binary files that differ -- got $one and $two" >&2
    status=1
fi

docs_beside() {
    sed -i 's/^28$/twenty-eight/' "$repo/notes.md"
}
main_moves docs_beside
same "main changed the docs two lines above the change's: remembered" "$(key main)"

tool() {
    echo changed >>"$repo/tools/mutation-check.py"
}
main_moves tool
differs "main changed the mutation checker: forgotten" "$(key main)"

beside() {
    git -C "$repo" checkout -q HEAD^ -- tools/mutation-check.py
    sed -i 's/^28$/twenty-eight/' "$repo/source.txt"
}
main_moves beside
differs "main changed a line two above the change: forgotten" "$(key main)"

for case in "no-such-revision:a base that is gone" "HEAD:no change at all"; do
    got=$(key "${case%%:*}")
    code=$?
    if [[ $code -eq 0 && "$got" = "key=" ]]; then
        echo "selftest: ok   ${case#*:}: nothing remembered"
    else
        echo "selftest: FAIL ${case#*:} -- exit $code, got $got" >&2
        status=1
    fi
done

got=$(sh "$root/tools/ci/mutation-proof.sh" --help 2>&1 >/dev/null)
code=$?
if [[ $code -eq 2 && "$got" = "Usage: mutation-proof.sh [<base revision>]" ]]; then
    echo "selftest: ok   --help prints usage"
else
    echo "selftest: FAIL --help -- exit $code, printed $got" >&2
    status=1
fi
exit "$status"
