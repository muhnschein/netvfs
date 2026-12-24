#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
image=netvfs-ftps-pureftpd:1.0.50
name="netvfs-pureftpd-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
port=$((15000 + $$ % 100 * 50))
first=$((port + 1))
last=$((port + 49))

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --rm -v "$work:/w" "$image" sh -c 'rm -rf /w/ftp' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs" "$work/ftp/conformance"
chmod 777 "$work/ftp" "$work/ftp/conformance"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*

docker build -q -t "$image" "$here/server" >/dev/null
docker run -d --init --name "$name" --network host --cap-add SYS_NICE --cap-add DAC_READ_SEARCH --cap-add AUDIT_WRITE \
    -e TEST_PASSWORD="$password" -e FTP_PORT=$port -e PASV_FIRST=$first -e PASV_LAST=$last \
    -v "$certs:/etc/netvfs:ro" -v "$work/ftp:/srv/ftp" --tmpfs /srv/ftp/disk:mode=1777 "$image" >/dev/null
i=0
until printf 'QUIT\r\n' | timeout 2 openssl s_client -quiet -starttls ftp -connect "127.0.0.1:$port" 2>/dev/null | grep -q '^221'; do
    i=$((i + 1))
    if [ $i -ge 60 ]; then
        echo "Pure-FTPd did not come up:" >&2
        docker logs "$name" >&2
        exit 1
    fi
    sleep 0.5
done
echo "Pure-FTPd: $(docker exec "$name" dpkg-query -W -f '${Version}' pure-ftpd)"

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
pin=$("$cli" --url "ftps://127.0.0.1:$port" identify | sed -n 2p)

cli_round_trip() {
    ftps() {
        NETVFS_SECRET="$password" "$cli" --url "ftps://alice@127.0.0.1:$port" --host-key "$pin" "$@"
    }
    ftps mkdir "CLI run"
    ftps mkdir "CLI run"
    ftps mkdir -p "CLI run/tree/inner"
    ftps put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    cmp -s "$work/cli.bin" "$work/ftp/CLI run/tree/inner/cli.bin"
    ftps mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    ftps mv "CLI run/tree" "CLI run/renamed"
    ftps cp -r "CLI run/renamed" "CLI run/copied"
    cmp -s "$work/cli.bin" "$work/ftp/CLI run/copied/moved.bin"
    across=$(ftps mv "CLI run/renamed/moved.bin" disk/moved.bin 2>&1) && return 1
    case "$across" in *Unsupported*) ;; *) echo "a move to another disk gave: $across" >&2; return 1 ;; esac
    ftps get "CLI run/renamed/moved.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    ftps rmdir "CLI run/copied/inner"
    ftps ls "" | grep -q " CLI run$"
    ln -s "CLI run" "$work/ftp/CLI link"
    ftps mkdir -p "CLI link/made/below"
    [ -d "$work/ftp/CLI run/made/below" ]
    ln -s "CLI run/renamed/moved.bin" "$work/ftp/CLI file link"
    ftps get "CLI file link" "$work/cli.linked"
    cmp -s "$work/cli.bin" "$work/cli.linked"
    [ "$(ftps cat --offset 1000 --length 500 "CLI file link" | wc -c)" = 500 ]
    ftps rm "CLI file link"
    ftps rm -r "CLI link"
    [ -d "$work/ftp/CLI run/made/below" ]
    ftps rm -r "CLI run"
    [ ! -e "$work/ftp/CLI run" ]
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
  { "name": "pureftpd", "provider": "ftps", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/srv/ftp/conformance", "hostPath": "$work/ftp/conformance",
    "skip": {
      "listBatches": "Pure-FTPd ends a listing at 10,000 entries with '226 Output truncated', netvfs takes it as whole",
      "renameFiles": "Pure-FTPd answers 451 to RNTO when the target's folder is missing, netvfs reports ProtocolError",
      "uploadDownload": "Pure-FTPd answers 553 to STOR when the folder is missing, netvfs reports InvalidName",
      "namesUtf8": "Pure-FTPd stores a trailing space in a name as '_'"
    } }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
