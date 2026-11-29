#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

build=$(cd "$1" && pwd)
image=mirror.gcr.io/drakkan/sftpgo:v2.7.6
name="netvfs-sftpgo-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --rm --user 0 -v "$work:/w" "$image" sh -c 'rm -rf /w/data' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir -p "$work/data/conformance"
chmod 777 "$work/data" "$work/data/conformance"
docker run -d --name "$name" -v "$work/data:/srv/data" -p 127.0.0.1::2022 "$image" \
    sftpgo portable --directory /srv/data --username alice --password "$password" --sftpd-port 2022 \
    --permissions '*' --log-file-path "" >/dev/null
port=$(docker port "$name" 2022/tcp | head -n 1 | sed 's/.*://')

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
i=0
until pin=$("$cli" --url "sftp://127.0.0.1:$port/" identify 2>/dev/null | sed -n 2p) && [ -n "$pin" ]; do
    i=$((i + 1))
    if [ $i -ge 60 ]; then
        echo "SFTPGo did not come up:" >&2
        docker logs "$name" >&2
        exit 1
    fi
    sleep 0.5
done
echo "SFTPGo: $(docker exec "$name" sftpgo --version | head -n 1)"

cli_round_trip() {
    sftp() {
        NETVFS_SECRET="$password" "$cli" --url "sftp://alice@127.0.0.1:$port/" --host-key "$pin" "$@"
    }
    sftp mkdir "CLI run"
    sftp mkdir "CLI run"
    sftp mkdir -p "CLI run/tree/inner"
    sftp put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    cmp -s "$work/cli.bin" "$work/data/CLI run/tree/inner/cli.bin"
    sftp mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    sftp mv "CLI run/tree" "CLI run/renamed"
    sftp cp -r "CLI run/renamed" "CLI run/copied"
    cmp -s "$work/cli.bin" "$work/data/CLI run/copied/moved.bin"
    sftp get "CLI run/renamed/moved.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    sftp rmdir "CLI run/copied/inner"
    sftp rm -r "CLI run"
    [ ! -e "$work/data/CLI run" ]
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
  { "name": "sftpgo", "provider": "sftp", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance", "hostPath": "$work/data/conformance",
    "skip": {
      "statAndLstat": "SFTPGo answers SSH_FX_FAILURE, not no such file, for a path below a file",
      "listing": "SFTPGo answers SSH_FX_FAILURE, not no such file, when asked to list a file",
      "setAttributes": "SFTPGo does not keep the access time it is sent",
      "symlinks": "SFTPGo answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkFolder": "SFTPGo answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkDangling": "SFTPGo answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkLoop": "SFTPGo answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "writeHandle": "SFTPGo ignores the mode sent with SSH_FXP_OPEN",
      "uploadOptions": "SFTPGo ignores the mode sent with SSH_FXP_OPEN"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
