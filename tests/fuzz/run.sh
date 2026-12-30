#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ $# -ge 1 ] || { echo "usage: $0 <build-dir> [seconds]" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)/fuzz
budget=${2:-60}
CXX=${CXX:-clang++}
mkdir -p "$out/work" "$out/artifacts"

directive() {
    key=$1
    harness=$2
    sed -n "s|^// fuzz-$key: *||p" "$harness" | head -n 1
}

qt_modules() {
    harness=$1
    modules=$(directive qt "$harness")
    [ -n "$modules" ] || modules=Core
    for m in $modules; do printf 'Qt5%s ' "$m"; done
}

build() {
    b_src=$1
    b_out=$2
    set --
    for m in $(qt_modules "$b_src"); do set -- "$@" "$m"; done
    b_cflags=$(pkg-config --cflags "$@")
    b_libs=$(pkg-config --libs "$@")
    set -- -I"$root/src/core"
    for i in $(directive includes "$b_src"); do set -- "$@" "-I$root/$i"; done
    for flag in $b_cflags; do set -- "$@" "$flag"; done
    set -- "$@" "$b_src"
    for s in $(directive sources "$b_src"); do set -- "$@" "$root/$s"; done
    for flag in $b_libs; do set -- "$@" "$flag"; done
    "$CXX" -std=gnu++17 -g -O1 -fPIC -fno-omit-frame-pointer \
        -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
        -DNETVFS_BUILD_CORE "$@" -o "$out/$b_out"
}

status=0
for src in "$here"/fuzz_*.cpp; do
    [ -e "$src" ] || continue
    stem=$(basename "$src" .cpp)
    name=${stem#fuzz_}
    if [ -n "${FUZZ_ONLY:-}" ] && ! echo " $FUZZ_ONLY " | grep -q " $name "; then
        continue
    fi
    echo "== $name: building"
    build "$src" "$stem"
    seeds="$here/corpus/$name"
    mkdir -p "$out/work/$name" "$seeds"
    set -- "-max_total_time=$budget" "-max_len=${FUZZ_MAX_LEN:-4096}" -timeout=10 -rss_limit_mb=2048 \
        -print_final_stats=1 "-artifact_prefix=$out/artifacts/$name-"
    [ ! -f "$here/dict/$name.dict" ] || set -- "$@" "-dict=$here/dict/$name.dict"
    echo "== $name: fuzzing for ${budget}s"
    if ! ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=0} \
         UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1} \
         "$out/$stem" "$@" "$out/work/$name" "$seeds"; then
        echo "== $name: FAILED, reproducers in $out/artifacts" >&2
        status=1
        continue
    fi
    rm -rf "$out/work/$name.min"
    mkdir "$out/work/$name.min"
    "$out/$stem" -merge=1 -max_len="${FUZZ_MAX_LEN:-4096}" -timeout=10 -rss_limit_mb=2048 \
        "$out/work/$name.min" "$out/work/$name"
    rm -rf "$out/work/$name"
    mv "$out/work/$name.min" "$out/work/$name"
done
exit "$status"
