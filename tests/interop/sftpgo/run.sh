#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

build=$(cd "$1" && pwd)
image=mirror.gcr.io/drakkan/sftpgo:v2.7.6
name="netvfs-sftpgo-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
port=$((10000 + $$ % 250 * 20))
ftp=$((port + 1))
dav=$((port + 2))
first=$((port + 3))
last=$((port + 12))

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --rm --user 0 -v "$work:/w" "$image" sh -c 'rm -rf /w/data' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs" "$work/data/conformance" "$work/data/conformance-ftps" "$work/data/conformance-webdav"
chmod 777 "$work/data" "$work/data"/conformance*
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*
docker run -d --name "$name" --network host -v "$certs:/certs:ro" -v "$work/data:/srv/data" \
    -e SFTPGO_SFTPD__BINDINGS__0__ADDRESS=127.0.0.1 -e SFTPGO_FTPD__BINDINGS__0__ADDRESS=127.0.0.1 \
    -e SFTPGO_WEBDAVD__BINDINGS__0__ADDRESS=127.0.0.1 -e SFTPGO_FTPD__BINDINGS__0__FORCE_PASSIVE_IP=127.0.0.1 \
    -e SFTPGO_FTPD__PASSIVE_PORT_RANGE__START=$first -e SFTPGO_FTPD__PASSIVE_PORT_RANGE__END=$last \
    "$image" sftpgo portable --directory /srv/data --username alice --password "$password" --sftpd-port $port \
    --ftpd-port $ftp --ftpd-cert /certs/self.crt --ftpd-key /certs/self.key \
    --webdav-port $dav --webdav-cert /certs/self.crt --webdav-key /certs/self.key \
    --permissions '*' --log-file-path "" >/dev/null

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
identify() {
    i=0
    until pin=$("$cli" --url "$1" identify 2>/dev/null | sed -n 2p) && [ -n "$pin" ]; do
        i=$((i + 1))
        if [ $i -ge 60 ]; then
            echo "SFTPGo did not come up:" >&2
            docker logs "$name" >&2
            exit 1
        fi
        sleep 0.5
    done
    echo "$pin"
}
sftp_pin=$(identify "sftp://127.0.0.1:$port/")
ftps_pin=$(identify "ftps://127.0.0.1:$ftp/")
dav_pin=$(identify "davs://127.0.0.1:$dav/")
echo "SFTPGo: $(docker exec "$name" sftpgo --version | head -n 1)"

cli_round_trip() {
    url=$1
    pin=$2
    run() {
        NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" "$@"
    }
    run mkdir "CLI run"
    run mkdir "CLI run"
    run mkdir -p "CLI run/tree/inner"
    run put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    cmp -s "$work/cli.bin" "$work/data/CLI run/tree/inner/cli.bin"
    run mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    run mv "CLI run/tree" "CLI run/renamed"
    run cp -r "CLI run/renamed" "CLI run/copied"
    cmp -s "$work/cli.bin" "$work/data/CLI run/copied/moved.bin"
    run get "CLI run/renamed/moved.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    rm -f "$work/cli.out"
    run rmdir "CLI run/copied/inner"
    run rm -r "CLI run"
    [ ! -e "$work/data/CLI run" ]
}

cli_link_removal() {
    mkdir "$work/data/linked"
    echo kept > "$work/data/linked/file"
    chmod 777 "$work/data/linked"
    ln -s linked "$work/data/CLI link"
    NETVFS_SECRET="$password" "$cli" --url "ftps://alice@127.0.0.1:$ftp/" --host-key "$ftps_pin" rm -r "CLI link"
    [ ! -L "$work/data/CLI link" ]
    grep -q kept "$work/data/linked/file"
}

status=0
head -c 3000000 /dev/urandom > "$work/cli.bin"
for protocol in sftp ftps webdav; do
    case $protocol in
    sftp) url="sftp://alice@127.0.0.1:$port/" pin=$sftp_pin ;;
    ftps) url="ftps://alice@127.0.0.1:$ftp/" pin=$ftps_pin ;;
    webdav) url="davs://alice@127.0.0.1:$dav/" pin=$dav_pin ;;
    esac
    set +e
    (set -e; cli_round_trip "$url" "$pin")
    cli_status=$?
    set -e
    if [ $cli_status -eq 0 ]; then
        echo "PASS   : netvfs-cli round trip ($protocol)"
    else
        echo "FAIL!  : netvfs-cli round trip ($protocol)"
        status=1
    fi
done

set +e
(set -e; cli_link_removal)
cli_status=$?
set -e
if [ $cli_status -eq 0 ]; then
    echo "PASS   : netvfs-cli removes a link to a folder, not what is in the folder (ftps)"
else
    echo "FAIL!  : netvfs-cli removes a link to a folder, not what is in the folder (ftps)"
    status=1
fi

cat > "$work/conformance.json" <<JSON
{ "targets": [
  { "name": "sftpgo", "provider": "sftp", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$sftp_pin" },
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
    } },
  { "name": "sftpgo-ftps", "provider": "ftps", "host": "127.0.0.1", "port": $ftp, "user": "alice",
    "options": { "host_key": "$ftps_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance-ftps", "hostPath": "$work/data/conformance-ftps" },
  { "name": "sftpgo-webdav", "provider": "webdav", "host": "127.0.0.1", "port": $dav, "user": "alice",
    "options": { "host_key": "$dav_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance-webdav", "hostPath": "$work/data/conformance-webdav",
    "skip": {
      "statAndLstat": "SFTPGo answers 405, not 404, for a path below a file",
      "renameFiles": "SFTPGo answers 403, not 409, when the target's folder is missing"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
