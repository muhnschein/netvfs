#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-ftps-vsftpd:3.0.5
begin vsftpd
port=$((2000 + $$ % 700 * 10))
self_signed
shared_dirs "$work/ftp"
serve --init --network host -e FTP_PORT=$port -e PASV_FIRST=$((port + 1)) -e PASV_LAST=$((port + 9)) \
    -v "$certs:/etc/netvfs:ro" -v "$work/ftp:/srv/ftp"
url="ftps://alice@127.0.0.1:$port"
wait_for vsftpd 60 identified
echo "vsftpd: $(docker exec "$name" dpkg-query -W -f '${Version}' vsftpd)"

refusal_is_clear() {
    case "$pin" in "tls-spki-sha256 "*) ;; *) echo "identify printed no TLS pin: $pin" >&2; return 1 ;; esac
    expect_code 16 env NETVFS_SECRET="${password}x" "$cli" --url "$url" --host-key "$pin" ls /
    expect_code 22 remote ls /
    grep -q "^error: Unsupported: The server lists folders only in the old way; it needs MLSD (RFC 3659)$" "$work/err"
    expect_code 22 remote put "$here/run.sh" /cli.bin
    [ -z "$(ls -A "$work/ftp")" ]
}

check "netvfs-cli refuses vsftpd clearly: no MLSD" refusal_is_clear
[ $status -eq 0 ] || docker logs "$name" 2>&1 | tail -n 40
exit $status
