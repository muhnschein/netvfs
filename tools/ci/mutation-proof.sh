#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
usage() {
    echo "Usage: mutation-proof.sh [<base revision>]" >&2
    exit 2
}
[ $# -le 1 ] || usage
case "${1:-}" in -*) usage ;; esac
base=${1:-HEAD^1}
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
tools="tools/mutation-check.py tools/ci/mutation-lists.py tools/ci/mutation-proof.sh tools/ci/rust-mutants.sh
rust/.cargo/mutants.toml"
code_and_built_in_docs() {
    git diff "$base" HEAD -- . ':!*.md' && git diff "$base" HEAD -- 'vendor/*.md' 'rust/vendor/*.md'
}
if ! change=$(code_and_built_in_docs | git patch-id --verbatim) || [ -z "$change" ]; then
    echo "mutation-proof: change unreadable; nothing remembered" >&2
    echo key=
    exit 0
fi
key=$({
    echo "$change" | cut -d ' ' -f 1
    git ls-tree HEAD -- $tools
    printenv MUTANTS_VERSION || true
} | sha256sum)
echo "key=${key%% *}"
