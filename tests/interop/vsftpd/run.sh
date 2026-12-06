#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
image=netvfs-ftps-vsftpd:3.0.5
name="netvfs-vsftpd-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
port=$((2000 + $$ % 700 * 10))
first=$((port + 1))
last=$((port + 9))

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --rm -v "$work:/w" "$image" sh -c 'rm -rf /w/ftp' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs" "$work/ftp"
chmod 777 "$work/ftp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*

docker build -q -t "$image" "$here/server" >/dev/null
docker run -d --init --name "$name" --network host -e TEST_PASSWORD="$password" -e FTP_PORT=$port \
    -e PASV_FIRST=$first -e PASV_LAST=$last -v "$certs:/etc/netvfs:ro" -v "$work/ftp:/srv/ftp" "$image" >/dev/null
i=0
until printf 'QUIT\r\n' | timeout 2 openssl s_client -quiet -starttls ftp -connect "127.0.0.1:$port" 2>/dev/null | grep -q '^221'; do
    i=$((i + 1))
    if [ $i -ge 60 ]; then
        echo "vsftpd did not come up ($(docker inspect -f '{{.State.Status}}, exit code {{.State.ExitCode}}' "$name")):" >&2
        docker logs "$name" >&2
        exit 1
    fi
    sleep 0.5
done
echo "vsftpd: $(docker exec "$name" dpkg-query -W -f '${Version}' vsftpd)"

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
cli="$build/bin/netvfs-cli"
url="ftps://alice@127.0.0.1:$port"
pin=$("$cli" --url "$url" identify | sed -n 2p)

expect_code() {
    want=$1
    shift
    set +e
    "$@" >"$work/out" 2>"$work/err"
    got=$?
    set -e
    if [ "$got" -ne "$want" ]; then
        echo "expected exit code $want, got $got: $*" >&2
        cat "$work/err" >&2
        return 1
    fi
}

refusal_is_clear() {
    ftps() {
        secret=$1
        shift
        NETVFS_SECRET="$secret" "$cli" --url "$url" --host-key "$pin" "$@"
    }
    case "$pin" in "tls-spki-sha256 "*) ;; *) echo "identify printed no TLS pin: $pin" >&2; return 1 ;; esac
    expect_code 16 ftps "${password}x" ls /
    expect_code 22 ftps "$password" ls /
    grep -q "^error: Unsupported: The server lists folders only in the old way; it needs MLSD (RFC 3659)$" "$work/err"
    expect_code 22 ftps "$password" put "$work/cli.bin" /cli.bin
    [ -z "$(ls -A "$work/ftp")" ]
}

status=0
head -c 1000 /dev/urandom > "$work/cli.bin"
set +e
(set -e; refusal_is_clear)
refusal_status=$?
set -e
if [ $refusal_status -eq 0 ]; then
    echo "PASS   : netvfs-cli refuses vsftpd clearly: no MLSD"
else
    echo "FAIL!  : netvfs-cli refuses vsftpd clearly: no MLSD"
    docker logs "$name" 2>&1 | tail -n 40
    status=1
fi
exit $status
