#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
seconds=$1
live=""
if [ $# -ge 2 ]; then
    build=$(cd "$2" && pwd)
    export NETVFS_BRIDGE_FFI="$build/lib/netvfs/libnetvfs-bridge-ffi.so"
    export NETVFS_BRIDGE_FFI_FAKE="$build/lib/libnetvfs-bridge-ffi-fake.so"
    export NETVFS_BACKEND_PATH="$build/lib/netvfs/test-backends"
    export NETVFS_RS_LIB="$build/rust-target/rs-test/libnetvfs_rs.so"
    export QT_QPA_PLATFORM=offscreen
    live=1
fi
cd "$(dirname "$0")/../../rust"
fuzz=$PWD/fuzz
rustup toolchain install nightly --profile minimal
cargo +nightly install --locked cargo-fuzz@0.13.2
for target in $(cargo +nightly fuzz list); do
    echo "== $target"
    if [ "$target" = live_bridge ] && [ -z "$live" ]; then
        echo "skipped: live_bridge needs the FFI libraries (rust-fuzz.sh <seconds> <ffi-libs.sh dir>)"
        continue
    fi
    mkdir -p "$fuzz/corpus/$target" "$fuzz/seeds/$target"
    cargo +nightly fuzz run "$target" "$fuzz/corpus/$target" "$fuzz/seeds/$target" -- -max_total_time="$seconds"
done
