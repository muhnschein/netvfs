#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-ftps-proftpd:1.3.8
begin ftps
port=$((20000 + $$ % 1200 * 10))
[ "${NETVFS_FTPS_SERVERS_ONLY:-0}" != 1 ] || keep=1
self_signed
shared_dirs "$work/ftp" "$work/ftp/conformance"
serve --network host -e FTP_PORT=$port -e PASV_FIRST=$((port + 1)) -e PASV_LAST=$((port + 9)) \
    -v "$certs:/etc/netvfs:ro" -v "$work/ftp:/srv/ftp"
answers() {
    printf 'QUIT\r\n' | timeout 2 openssl s_client -quiet -starttls ftp -connect "127.0.0.1:$port"
}
wait_for proftpd 60 answers
if [ "$keep" = 1 ]; then
    echo "NETVFS_INTEROP_FTPS_PREFIX=$name"
    echo "NETVFS_INTEROP_FTPS_WORK=$work"
    echo "NETVFS_INTEROP_FTPS_PORT=$port"
    echo "NETVFS_INTEROP_FTPS_PASSWORD=$password"
    exit 0
fi
echo "proftpd: $(docker exec "$name" proftpd -v 2>&1 | head -n 1)"

export NETVFS_INTEROP_FTPS_PORT=$port NETVFS_INTEROP_FTPS_PASSWORD=$password

cli_round_trip() {
    url="ftps://alice@127.0.0.1:$port"
    expect_code 14 env NETVFS_SECRET="$password" "$cli" --url "$url" ls /
    identified
    case "$pin" in "tls-spki-sha256 "*) ;; *) echo "identify printed no TLS pin: $pin" >&2; return 1 ;; esac
    remote verify "/CLI run" >/dev/null
    remote put "$work/cli.bin" "/CLI run/cli.bin"
    remote ls "/CLI run" | grep -q " 3000000 cli.bin$"
    remote get "/CLI run/cli.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/ftp/CLI run/cli.bin"
    remote cat --offset 1000 --length 500 "/CLI run/cli.bin" > "$work/cli.range"
    tail -c +1001 "$work/cli.bin" | head -c 500 | cmp - "$work/cli.range"
    remote mkdir -p "/CLI run/tree/inner"
    remote put "$work/cli.bin" "/CLI run/other.bin"
    expect_code 20 remote mv "/CLI run/other.bin" "/CLI run/cli.bin"
    remote mv --replace "/CLI run/other.bin" "/CLI run/cli.bin"
    expect_code 28 remote rmdir "/CLI run/tree"
    mkdir "$work/ftp/linked"
    echo kept > "$work/ftp/linked/file"
    chmod 777 "$work/ftp/linked"
    ln -s linked "$work/ftp/CLI link"
    remote mkdir -p "/CLI link/made/below"
    [ -d "$work/ftp/linked/made/below" ]
    ln -s "CLI run/cli.bin" "$work/ftp/CLI file link"
    remote get "/CLI file link" "$work/cli.linked"
    cmp -s "$work/cli.bin" "$work/cli.linked"
    [ "$(remote cat --offset 1000 --length 500 "/CLI file link" | wc -c)" = 500 ]
    remote rm "/CLI file link"
    remote rm -r "/CLI link"
    [ ! -L "$work/ftp/CLI link" ]
    grep -q kept "$work/ftp/linked/file"
    remote rm -r "/CLI run"
    expect_code 17 "$cli" --url "ftp://alice@127.0.0.1:$port/" ls /
    expect_code 17 "$cli" --url "ftps://alice:pw@127.0.0.1:$port/" ls /
}

mkdir "$work/ftp/links"
ln -s .. "$work/ftp/links/folder"
echo linked > "$work/ftp/linked.txt"
ln -s ../linked.txt "$work/ftp/links/file"
ln -s nowhere "$work/ftp/links/nothing"
rust_tests() {
    cd "$here/../../../rust"
    cargo test --locked -q -p netvfs-ftps --test server -- --test-threads=1
}
check "rust/netvfs-ftps/tests/server.rs" rust_tests
[ $status -eq 0 ] || docker logs "$name" 2>&1 | tail -n 40
head -c 3000000 /dev/urandom > "$work/cli.bin"
check "netvfs-cli round trip" cli_round_trip

url="ftps://127.0.0.1:$port"
identified
conformance <<JSON
  { "name": "ftps", "provider": "ftps", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance", "hostPath": "$work/ftp/conformance" }
JSON
exit $status
