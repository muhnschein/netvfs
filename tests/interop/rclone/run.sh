#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

build=$(cd "$1" && pwd)
image=mirror.gcr.io/rclone/rclone:1.71.2
prefix="netvfs-rclone-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

cleanup() {
    docker rm -f "$prefix-dav" "$prefix-sftp" >/dev/null 2>&1 || true
    docker run --rm --user 0 --entrypoint sh -v "$work:/w" "$image" -c 'rm -rf /w/data' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs" "$work/data/dav" "$work/data/sftp"
chmod 777 "$work/data" "$work/data/dav" "$work/data/sftp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*

docker run -d --name "$prefix-dav" -v "$certs:/certs:ro" -v "$work/data/dav:/data" -p 127.0.0.1::8443 "$image" \
    serve webdav /data --addr :8443 --user alice --pass "$password" --cert /certs/self.crt --key /certs/self.key >/dev/null
docker run -d --name "$prefix-sftp" -v "$work/data/sftp:/data" -p 127.0.0.1::2022 "$image" \
    serve sftp /data --addr :2022 --user alice --pass "$password" >/dev/null
dav=$(docker port "$prefix-dav" 8443/tcp | head -n 1 | sed 's/.*://')
sftp=$(docker port "$prefix-sftp" 2022/tcp | head -n 1 | sed 's/.*://')

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"

identify() {
    i=0
    until pin=$("$cli" --url "$1" identify 2>/dev/null | sed -n 2p) && [ -n "$pin" ]; do
        i=$((i + 1))
        if [ $i -ge 60 ]; then
            echo "rclone did not come up:" >&2
            docker logs "$prefix-dav" >&2
            docker logs "$prefix-sftp" >&2
            exit 1
        fi
        sleep 0.5
    done
    echo "$pin"
}
dav_pin=$(identify "davs://127.0.0.1:$dav/")
sftp_pin=$(identify "sftp://127.0.0.1:$sftp/")
echo "rclone: $(docker exec "$prefix-dav" rclone version | head -n 1)"

cli_round_trip() {
    url=$1
    pin=$2
    host=$3
    run() {
        NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" "$@"
    }
    run mkdir "CLI run"
    run mkdir "CLI run"
    run mkdir -p "CLI run/tree/inner"
    run put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    cmp -s "$work/cli.bin" "$host/CLI run/tree/inner/cli.bin"
    run mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    run mv "CLI run/tree" "CLI run/renamed"
    run cp -r "CLI run/renamed" "CLI run/copied"
    cmp -s "$work/cli.bin" "$host/CLI run/copied/moved.bin"
    run get "CLI run/renamed/moved.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    rm -f "$work/cli.out"
    run rmdir "CLI run/copied/inner"
    run rm -r "CLI run"
    [ ! -e "$host/CLI run" ]
}

status=0
head -c 3000000 /dev/urandom > "$work/cli.bin"
for protocol in dav sftp; do
    case $protocol in
    dav) url="davs://alice@127.0.0.1:$dav/" pin=$dav_pin ;;
    sftp) url="sftp://alice@127.0.0.1:$sftp/" pin=$sftp_pin ;;
    esac
    set +e
    (set -e; cli_round_trip "$url" "$pin" "$work/data/$protocol")
    cli_status=$?
    set -e
    if [ $cli_status -eq 0 ]; then
        echo "PASS   : netvfs-cli round trip ($protocol)"
    else
        echo "FAIL!  : netvfs-cli round trip ($protocol)"
        status=1
    fi
done

cat > "$work/conformance.json" <<JSON
{ "targets": [
  { "name": "rclone-webdav", "provider": "webdav", "host": "127.0.0.1", "port": $dav, "user": "alice",
    "options": { "host_key": "$dav_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 300,
    "skip": {
      "makeDir": "rclone answers MKCOL on an existing folder with success",
      "renameFiles": "rclone answers 403, not 409, when the target's folder is missing",
      "namesNormalization": "rclone's local storage keeps one of two names that differ only in Unicode normalization",
      "uploadDownload": "rclone ignores If-None-Match on PUT: a create-only upload replaces a file"
    } },
  { "name": "rclone-sftp", "provider": "sftp", "host": "127.0.0.1", "port": $sftp, "user": "alice",
    "options": { "host_key": "$sftp_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance", "listCount": 300,
    "skip": {
      "makeDir": "rclone answers SSH_FXP_MKDIR on an existing folder with success",
      "removeFile": "rclone removes a folder on SSH_FXP_REMOVE",
      "removeDir": "rclone removes a file on SSH_FXP_RMDIR",
      "namesNormalization": "rclone's local storage keeps one of two names that differ only in Unicode normalization",
      "setAttributes": "rclone ignores the mode in SSH_FXP_SETSTAT",
      "uploadOptions": "rclone ignores the mode sent with SSH_FXP_OPEN",
      "symlinks": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkFolder": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkDangling": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkLoop": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "hardlinks": "rclone lists hardlink@openssh.com but answers SSH_FX_OP_UNSUPPORTED",
      "spaceInfo": "rclone lists statvfs@openssh.com but answers SSH_FX_OP_UNSUPPORTED",
      "writeHandle": "rclone ignores SSH_FXF_EXCL: a create-only open replaces a file",
      "uploadDownload": "rclone ignores SSH_FXF_EXCL: a create-only open replaces a file",
      "writeResume": "rclone empties a file opened for writing without SSH_FXF_TRUNC once it is closed"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
