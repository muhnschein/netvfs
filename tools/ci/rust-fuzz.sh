#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
usage() {
    echo "Usage: rust-fuzz.sh <seconds> [<k>/<n>]" >&2
    echo "Usage: rust-fuzz.sh --pick <k>/<n>" >&2
    exit 2
}
pick() {
    k=${1%/*}
    n=${1#*/}
    case "$k$n" in "" | *[!0-9]*) usage ;; esac
    [ "$1" = "$k/$n" ] && [ "$k" -lt "$n" ] || usage
    awk -v k="$k" -v n="$n" '(NR - 1) % n == k'
}
[ $# -ge 1 ] && [ $# -le 2 ] || usage
if [ "$1" = --pick ]; then
    [ $# -eq 2 ] || usage
    pick "$2"
    exit 0
fi
seconds=$1
case "$seconds" in "" | *[!0-9]*) usage ;; esac
part=${2:-0/1}
pick "$part" </dev/null
cd "$(dirname "$0")/../../rust"
fuzz=$PWD/fuzz
rustup toolchain install nightly --profile minimal
cargo +nightly install --locked cargo-fuzz@0.13.2
targets=$(cargo +nightly fuzz list)
for target in $(echo "$targets" | pick "$part"); do
    echo "== $target"
    mkdir -p "$fuzz/corpus/$target" "$fuzz/seeds/$target"
    cargo +nightly fuzz run "$target" "$fuzz/corpus/$target" "$fuzz/seeds/$target" -- -max_total_time="$seconds"
done
