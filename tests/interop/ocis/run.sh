#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

build=$(cd "$1" && pwd)
image=mirror.gcr.io/owncloud/ocis:8.2.4
name="netvfs-ocis-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

docker run -d --name "$name" --entrypoint sh -e ADMIN_PASSWORD="$password" -e OCIS_URL=https://localhost:9200 \
    -e OCIS_INSECURE=true -e PROXY_ENABLE_BASIC_AUTH=true -e OCIS_LOG_LEVEL=error -e POSTPROCESSING_DELAY=1s -p 127.0.0.1::9200 "$image" \
    -c 'ocis init --insecure true --admin-password "$ADMIN_PASSWORD" >/dev/null && exec ocis server' >/dev/null
port=$(docker port "$name" 9200/tcp | head -n 1 | sed 's/.*://')
base=/remote.php/dav/files/admin
i=0
until curl -sfk -u "admin:$password" -X PROPFIND -H 'Depth: 0' "https://127.0.0.1:$port$base/" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ $i -ge 240 ]; then
        echo "oCIS did not come up:" >&2
        docker logs "$name" >&2
        exit 1
    fi
    sleep 0.5
done
echo "oCIS: $(docker exec "$name" ocis version 2>/dev/null | sed -n 's/^Version: //p')"

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
pin=$("$cli" --url "davs://127.0.0.1:$port$base" identify | sed -n 2p)

cli_round_trip() {
    dav() {
        NETVFS_SECRET="$password" "$cli" --url "davs://admin@127.0.0.1:$port$base" --host-key "$pin" "$@"
    }
    dav mkdir "CLI run"
    dav mkdir "CLI run"
    dav mkdir -p "CLI run/tree/inner"
    dav put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    dav mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    dav mv "CLI run/tree" "CLI run/renamed"
    dav cp -r "CLI run/renamed" "CLI run/copied"
    dav get "CLI run/copied/moved.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    dav ls "CLI run/copied" | grep -q ' inner$'
    dav rmdir "CLI run/copied/inner"
    dav rm -r "CLI run"
    ! dav stat "CLI run" >/dev/null 2>&1
}

status=0
head -c 3000000 /dev/urandom > "$work/cli.bin"
set +e
(set -e; cli_round_trip)
cli_status=$?
set -e
if [ $cli_status -eq 0 ]; then
    echo "PASS   : netvfs-cli round trip"
else
    echo "FAIL!  : netvfs-cli round trip"
    status=1
fi

cat > "$work/conformance.json" <<JSON
{ "targets": [
  { "name": "ocis", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "admin",
    "options": { "base_path": "$base", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 300,
    "skip": {
      "uploadDownload": "oCIS ignores If-None-Match on PUT: a create-only upload replaces a file",
      "copy": "oCIS answers 500 to COPY of a folder holding a file it is still processing and leaves a half copy (#284)",
      "unsupportedWithoutSideEffects": "a listing shows a file oCIS is still processing without size until it is done, so the before and after listings differ"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
