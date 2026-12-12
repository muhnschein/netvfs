#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
versions=${NETVFS_NEXTCLOUD_VERSIONS:-"33.0.11 35.0.3"}
work=$(mktemp -d)

container() {
    echo "netvfs-nextcloud-$$-${1%%.*}"
}

cleanup() {
    for version in $versions; do
        docker rm -fv "$(container "$version")" >/dev/null 2>&1 || true
    done
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*

export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"

check() {
    label=$1
    shift
    set +e
    (set -e; "$@")
    result=$?
    set -e
    if [ $result -eq 0 ]; then
        echo "PASS   : $label"
    else
        echo "FAIL!  : $label"
        status=1
    fi
}

occ() {
    docker exec -u www-data "$name" php occ "$@"
}

start() {
    version=$1
    image=netvfs-nextcloud:$version
    name=$(container "$version")
    docker build -q --build-arg VERSION="$version" -t "$image" "$here/server" >/dev/null
    docker run -d --name "$name" -e SQLITE_DATABASE=nextcloud -e NEXTCLOUD_ADMIN_USER=alice \
        -e NEXTCLOUD_ADMIN_PASSWORD="$password" -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1 localhost" \
        -v "$certs:/etc/netvfs:ro" -p 127.0.0.1::443 "$image" >/dev/null
    port=$(docker port "$name" 443/tcp | head -n 1 | sed 's/.*://')
    i=0
    until status_of | grep -q '"installed":true'; do
        i=$((i + 1))
        if [ $i -ge 360 ]; then
            echo "Nextcloud $version did not come up:" >&2
            docker logs "$name" >&2
            return 1
        fi
        sleep 0.5
    done
    echo "Nextcloud: $(status_of | sed 's/.*"versionstring":"\([^"]*\)".*/\1/')"
    for user in bob carol; do
        docker exec -e OC_PASS="$password" -u www-data "$name" php occ user:add --password-from-env "$user" \
            >/dev/null
    done
    occ user:setting carol files quota "1 MB"
    dav="https://127.0.0.1:$port/remote.php/dav/files/alice"
    alice_curl -X MKCOL "$dav/read-only" >/dev/null
    printf 'shared with bob\n' | alice_curl -X PUT --data-binary @- "$dav/read-only/inside.txt" >/dev/null
    alice_curl -H 'OCS-APIRequest: true' -X POST -d path=/read-only -d shareType=0 -d shareWith=bob \
        -d permissions=1 "https://127.0.0.1:$port/ocs/v2.php/apps/files_sharing/api/v1/shares" >/dev/null
    app_password=$(docker exec -e OC_PASS="$password" -u www-data "$name" php occ user:auth-tokens:add \
        --password-from-env alice | tail -n 1)
    case "$app_password" in
        *[!A-Za-z0-9]* | "") echo "no app password for alice: $app_password" >&2; return 1 ;;
    esac
}

alice_curl() {
    curl -sfk --noproxy 127.0.0.1 -u "alice:$password" "$@"
}

status_of() {
    curl -sfk --noproxy 127.0.0.1 "https://127.0.0.1:$port/status.php" 2>/dev/null
}

cli_capabilities() {
    cli="$build/bin/netvfs-cli"
    url="davs://alice@127.0.0.1:$port/remote.php/dav/files/alice"
    pin=$("$cli" --url "$url" identify | sed -n 2p)
    caps=$(NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" caps)
    echo "$caps" | grep -q DeepETags
    echo "$caps" | grep -q Search
}

cli_put_round_trip() {
    cli="$build/bin/netvfs-cli"
    url="davs://alice@127.0.0.1:$port/remote.php/dav/files/alice"
    pin=$("$cli" --url "$url" identify | sed -n 2p)
    printf 'uploaded through a temporary name\n' >"$work/put-$version.txt"
    NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" put "$work/put-$version.txt" /put.txt
    NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" get /put.txt "$work/got-$version.txt"
    cmp "$work/put-$version.txt" "$work/got-$version.txt"
}

conformance() {
    pin=$("$build/bin/netvfs-cli" --url "davs://127.0.0.1:$port/remote.php/dav/files/alice" identify | sed -n 2p)
    cat > "$work/conformance-$version.json" <<JSON
{ "targets": [
  { "name": "nextcloud-$version", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "base_path": "/remote.php/dav/files/alice", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 150,
    "skip": {
      "namesNormalization": "Nextcloud stores every name as NFC: NFD and NFC are one name",
      "namesNonUtf8": "Nextcloud reads a name that is not UTF-8 as Latin-1 and stores that",
      "namesLong": "Nextcloud allows at most 250 bytes per name"
    } }
] }
JSON
    QTEST_FUNCTION_TIMEOUT=1800000 NETVFS_CONFORMANCE_SECRET="$password" \
        NETVFS_CONFORMANCE_CONFIG="$work/conformance-$version.json" \
        "$build/tests/conformance/tst_conformance"
}

nextcloud_tests() {
    cd "$here/../../../rust"
    NETVFS_INTEROP_NEXTCLOUD_VERSION="$version" NETVFS_INTEROP_NEXTCLOUD_PORT="$port" \
        NETVFS_INTEROP_NEXTCLOUD_PASSWORD="$password" \
        NETVFS_INTEROP_NEXTCLOUD_APP_PASSWORD="$app_password" cargo test --locked -q -p netvfs-webdav --test nextcloud -- --test-threads 1
}

suite() {
    version=$1
    status=0
    password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    if ! start "$version"; then
        echo "FAIL!  : Nextcloud $version starts"
        return 1
    fi
    check "Nextcloud $version: rust/netvfs-webdav/tests/nextcloud.rs" nextcloud_tests
    check "Nextcloud $version: netvfs-cli reports DeepETags and Search" cli_capabilities
    check "Nextcloud $version: netvfs-cli put and get round-trip a file" cli_put_round_trip
    check "Nextcloud $version: tst_conformance" conformance
    docker rm -fv "$name" >/dev/null 2>&1 || true
    return $status
}

for version in $versions; do
    (suite "$version" >"$work/$version.log" 2>&1 || touch "$work/$version.failed") &
done
wait
status=0
for version in $versions; do
    cat "$work/$version.log"
    [ ! -e "$work/$version.failed" ] || status=1
done
exit $status
