#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-webdav-apache:2.4
reuse=${NETVFS_INTEROP_WEBDAV_PREFIX:+1}
begin webdav
name=$name-apache
containers=$name
if [ -n "$reuse" ]; then
    name=$NETVFS_INTEROP_WEBDAV_PREFIX-apache
    rmdir "$work"
    work=${NETVFS_INTEROP_WEBDAV_WORK:?}
    password=${NETVFS_INTEROP_WEBDAV_PASSWORD:?}
fi
[ -z "$reuse" ] && [ "${NETVFS_WEBDAV_SERVERS_ONLY:-0}" != 1 ] || keep=1

if [ -z "$reuse" ]; then
    self_signed
    shared_dirs "$work/dav" "$work/dav/conformance"
    ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
    openssl req -x509 $ec -keyout "$certs/ca.key" -out "$certs/ca.crt" -days 2 -subj "/CN=netvfs interop CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    openssl req $ec -keyout "$certs/signed.key" -out "$certs/signed.csr" -subj "/CN=localhost" 2>/dev/null
    printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$certs/signed.ext"
    openssl x509 -req -in "$certs/signed.csr" -CA "$certs/ca.crt" -CAkey "$certs/ca.key" -CAcreateserial \
        -days 2 -extfile "$certs/signed.ext" -out "$certs/signed.crt" 2>/dev/null
    openssl x509 -in "$certs/ca.crt" -outform der -out "$certs/ca.der"
    openssl x509 -in "$certs/self.crt" -outform der -out "$certs/self.der"
    chmod 644 "$certs"/*

    serve -v "$certs:/etc/netvfs:ro" -v "$work/dav:/srv/dav" --tmpfs /srv/small:size=1m,uid=1,gid=1 \
        -p 127.0.0.1::443 -p 127.0.0.1::8443 -p 127.0.0.1::9443 -p 127.0.0.1::10443
    wait_for Apache 60 curl -sf --cacert "$certs/ca.crt" -u "alice:$password" -X PROPFIND -H 'Depth: 0' \
        "https://localhost:$(port_of "$name" 8443)/dav/"
fi

settings() {
    echo "NETVFS_INTEROP_WEBDAV_PREFIX=${name%-apache}"
    echo "NETVFS_INTEROP_WEBDAV_WORK=$work"
    echo "NETVFS_INTEROP_WEBDAV_PASSWORD=$password"
    echo "NETVFS_INTEROP_WEBDAV_SELF=$(port_of "$name" 443)"
    echo "NETVFS_INTEROP_WEBDAV_SIGNED=$(port_of "$name" 8443)"
    echo "NETVFS_INTEROP_WEBDAV_TLS12=$(port_of "$name" 9443)"
}
if [ "${NETVFS_WEBDAV_SERVERS_ONLY:-0}" = 1 ]; then
    settings
    exit 0
fi
for setting in $(settings); do
    export "${setting?}"
done

echo "Apache: $(docker exec "$name" httpd -v | head -n 1)"

self=$NETVFS_INTEROP_WEBDAV_SELF
signed=$NETVFS_INTEROP_WEBDAV_SIGNED

cli_round_trip() {
    url="davs://alice@127.0.0.1:$self/dav"
    expect_code 14 env NETVFS_SECRET="$password" "$cli" --url "$url" ls ""
    identified
    case "$pin" in "tls-spki-sha256 "*) ;; *) echo "identify printed no TLS pin: $pin" >&2; return 1 ;; esac
    remote verify "CLI run" >/dev/null
    remote put "$work/cli.bin" "CLI run/cli.bin"
    remote ls "CLI run" | grep -q " 3000000 cli.bin$"
    remote get "CLI run/cli.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/dav/CLI run/cli.bin"
    remote cat --offset 1000 --length 500 "CLI run/cli.bin" > "$work/cli.range"
    tail -c +1001 "$work/cli.bin" | head -c 500 | cmp - "$work/cli.range"
    remote mkdir -p "CLI run/tree/inner"
    remote put "$work/cli.bin" "CLI run/other.bin"
    expect_code 20 remote mv "CLI run/other.bin" "CLI run/cli.bin"
    remote mv --replace "CLI run/other.bin" "CLI run/cli.bin"
    expect_code 28 remote rmdir "CLI run/tree"
    remote rm -r "CLI run"
    SSL_CERT_FILE="$work/certs/ca.crt" NETVFS_SECRET="$password" "$cli" --url "https://alice@localhost:$signed/dav" \
        ls "" >/dev/null
    [ "$(SSL_CERT_FILE="$work/certs/ca.crt" "$cli" --url "davs://localhost:$signed/dav" identify)" = none ]
    expect_code 17 "$cli" --url "http://alice@127.0.0.1:$self/dav" ls ""
    expect_code 17 "$cli" --url "davs://alice:pw@127.0.0.1:$self/dav" ls ""
}

behind_a_proxy() {
    url="davs://alice@127.0.0.1:$(port_of "$name" 10443)/dav"
    identified
    remote mkdir "Proxied"
    remote put "$work/cli.bin" "Proxied/a.bin"
    remote cp "Proxied/a.bin" "Proxied/b.bin"
    remote mv "Proxied/b.bin" "Proxied/c.bin"
    remote cp -r "Proxied" "Proxied copy"
    cmp "$work/cli.bin" "$work/dav/Proxied copy/c.bin"
    remote rm -r "Proxied"
    remote rm -r "Proxied copy"
}

rust_tests() {
    cd "$here/../../../rust"
    cargo test --locked -q -p netvfs-webdav --test apache
}
check "rust/netvfs-webdav/tests/apache.rs" rust_tests
rm -rf "$work/dav/CLI run"
head -c 3000000 /dev/urandom > "$work/cli.bin"
check "netvfs-cli round trip" cli_round_trip
check "plain HTTP behind a proxy that ends TLS" behind_a_proxy

url="davs://127.0.0.1:$self/dav"
identified
conformance <<JSON
  { "name": "webdav", "provider": "webdav", "host": "127.0.0.1", "port": $self, "user": "alice",
    "options": { "base_path": "/dav", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/dav/conformance" }
JSON
exit $status
