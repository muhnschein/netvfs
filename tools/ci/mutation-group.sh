#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

if [[ $# -lt 3 || "$1" = -* ]]; then
    echo "Usage: mutation-group.sh <build dir> <dir of <list>.env files> <list>..." >&2
    exit 2
fi
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
check=$(printenv MUTATION_CHECK || echo "$root/tools/mutation-check.py")
build=$1
servers=$2
shift 2

status=0
for list in "$@"; do
    echo "== $list"
    settings=()
    if [[ -f "$servers/$list.env" ]]; then
        mapfile -t settings <"$servers/$list.env"
    fi
    env "${settings[@]}" "$check" --build "$build" "$root/tests/mutations/$list.json" || status=1
done
exit "$status"
