#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
usage() {
    echo "Usage: rust-fuzz.sh <seconds> [<k>/<n>] [<ffi-libs dir>]" >&2
    echo "Usage: rust-fuzz.sh --pick <k>/<n>" >&2
    exit 2
}
pick() {
    k=${1%/*}
    n=${1#*/}
    case "$k$n" in "" | *[!0-9]*) usage ;; esac
    if [ "$1" != "$k/$n" ] || [ "$k" -ge "$n" ]; then usage; fi
    awk -v k="$k" -v n="$n" '(NR - 1) % n == k'
}
if [ $# -lt 1 ] || [ $# -gt 3 ]; then usage; fi
if [ "$1" = --pick ]; then
    [ $# -eq 2 ] || usage
    pick "$2"
    exit 0
fi
seconds=$1
case "$seconds" in "" | *[!0-9]*) usage ;; esac
part=${2:-0/1}
pick "$part" </dev/null
build=""
if [ $# -eq 3 ]; then
    mkdir -p "$3"
    build=$(cd "$3" && pwd)
fi
cd "$(dirname "$0")/../../rust"
fuzz=$PWD/fuzz
rustup toolchain install nightly --profile minimal
cargo +nightly install --locked cargo-fuzz@0.13.2
targets=$(cargo +nightly fuzz list)
for target in $(echo "$targets" | pick "$part"); do
    echo "== $target"
    if [ "$target" = live_bridge ]; then
        if [ -z "$build" ]; then
            echo "skipped: live_bridge needs the FFI libraries (rust-fuzz.sh <seconds> <k>/<n> <ffi-libs dir>)"
            continue
        fi
        [ -e "$build/lib/netvfs/libnetvfs-bridge-ffi.so" ] || ../tools/ci/ffi-libs.sh "$build"
        export NETVFS_BRIDGE_FFI="$build/lib/netvfs/libnetvfs-bridge-ffi.so"
        export NETVFS_BRIDGE_FFI_FAKE="$build/lib/libnetvfs-bridge-ffi-fake.so"
        export NETVFS_BACKEND_PATH="$build/lib/netvfs/test-backends"
        export NETVFS_RS_LIB="$build/rust-target/rs-test/libnetvfs_rs.so"
        export QT_QPA_PLATFORM=offscreen
    fi
    mkdir -p "$fuzz/corpus/$target" "$fuzz/seeds/$target"
    cargo +nightly fuzz run "$target" "$fuzz/corpus/$target" "$fuzz/seeds/$target" -- -max_total_time="$seconds"
    cargo +nightly fuzz cmin "$target" "$fuzz/corpus/$target"
done
