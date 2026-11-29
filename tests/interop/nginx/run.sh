#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
image=netvfs-webdav-nginx:1.24
name="netvfs-nginx-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --rm -v "$work:/w" "$image" sh -c 'rm -rf /w/dav' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs" "$work/dav/conformance"
chmod 777 "$work/dav" "$work/dav/conformance"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*

docker build -q -t "$image" "$here/server" >/dev/null
docker run -d --name "$name" -e TEST_PASSWORD="$password" -v "$certs:/etc/netvfs:ro" \
    -v "$work/dav:/srv/dav" -p 127.0.0.1::443 "$image" >/dev/null
port=$(docker port "$name" 443/tcp | head -n 1 | sed 's/.*://')
i=0
until curl -sfk -u "alice:$password" -X PROPFIND -H 'Depth: 0' "https://localhost:$port/dav/" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ $i -ge 60 ]; then
        echo "nginx did not come up:" >&2
        docker logs "$name" >&2
        exit 1
    fi
    sleep 0.5
done
echo "nginx: $(docker exec "$name" nginx -v 2>&1)"

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
pin=$("$cli" --url "davs://127.0.0.1:$port/dav" identify | sed -n 2p)

cli_round_trip() {
    dav() {
        NETVFS_SECRET="$password" "$cli" --url "davs://alice@127.0.0.1:$port/dav" --host-key "$pin" "$@"
    }
    dav mkdir "CLI run"
    dav mkdir "CLI run"
    dav mkdir -p "CLI run/tree/inner"
    dav put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    cmp -s "$work/cli.bin" "$work/dav/CLI run/tree/inner/cli.bin"
    dav mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    dav mv "CLI run/tree" "CLI run/renamed"
    dav cp -r "CLI run/renamed" "CLI run/copied"
    cmp -s "$work/cli.bin" "$work/dav/CLI run/renamed/moved.bin"
    cmp -s "$work/cli.bin" "$work/dav/CLI run/copied/moved.bin"
    [ -d "$work/dav/CLI run/copied/inner" ]
    dav rmdir "CLI run/copied/inner"
    dav rm -r "CLI run"
    [ ! -e "$work/dav/CLI run" ]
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
  { "name": "nginx", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "base_path": "/dav", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/dav/conformance",
    "skip": {
      "entryFields": "nginx reports no ETags",
      "namesUtf8": "nginx leaves names that start with a dot out of folder listings",
      "namesLong": "nginx writes an upload to its name plus an 11-byte suffix first: names over 244 bytes fail",
      "renameFiles": "nginx makes missing parent folders on MOVE",
      "renameFolders": "nginx answers 409, not 412, when a file meets a folder",
      "copy": "nginx answers 409, not 412, when a file meets a folder",
      "uploadDownload": "nginx ignores If-None-Match on PUT: a create-only upload replaces a file"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
