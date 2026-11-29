#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

if [ $# -lt 3 ]; then
    echo "usage: tests/soak/run.sh BUILD MINUTES OUT [netvfs-soak options]" >&2
    exit 2
fi
if [ -z "${NETVFS_SOAK_BUS:-}" ]; then
    NETVFS_SOAK_BUS=1 exec dbus-run-session -- "$0" "$@"
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
interop=$root/tests/interop
build=$(cd "$1" && pwd)
minutes=$2
mkdir -p "$3"
out=$(cd "$3" && pwd)
shift 3
prefix="netvfs-soak-$$"
work=$(mktemp -d)
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
ftp_port=$((21000 + $$ % 1000 * 10))
images="netvfs-sftp-openssh96:test netvfs-smb-samba:ubuntu24.04 netvfs-webdav-apache:2.4 netvfs-ftps-proftpd:1.3.8"

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        for c in sftp smb webdav ftps; do
            echo "== docker logs $c (tail)"
            docker logs "$prefix-$c" 2>&1 | tail -n 20 || true
        done
    fi
    ids=$(docker ps -aq --filter "name=^$prefix-")
    [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
    docker run --rm -v "$work:/w" netvfs-ftps-proftpd:1.3.8 sh -c 'rm -rf /w/ftp /w/dav' >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

log() {
    echo "-- soak: $*"
}

wait_for() {
    what=$1
    shift
    i=0
    until "$@" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ $i -ge 120 ]; then
            log "$what did not come up"
            return 1
        fi
        sleep 0.5
    done
}

port_of() {
    docker port "$prefix-$1" "$2/tcp" | head -n 1 | sed 's/.*://'
}

log "building the netvfs-soak and fake helper binaries"
(cd "$root/rust" && cargo build -q --release --locked -p netvfs-bridge --features test-bins \
    --bin netvfs-soak --bin netvfs-accounts-fake)
bins=$root/rust/target/release

log "building the server images"
docker build -q -f "$interop/sftp/docker/Dockerfile.distro" -t netvfs-sftp-openssh96:test \
    "$interop/sftp/docker" >/dev/null
docker build -q -t netvfs-smb-samba:ubuntu24.04 "$interop/smb/server" >/dev/null
docker build -q -t netvfs-webdav-apache:2.4 "$interop/webdav/server" >/dev/null
docker build -q -t netvfs-ftps-proftpd:1.3.8 "$interop/ftps/server" >/dev/null

certs=$work/certs
mkdir -p "$certs" "$work/dav" "$work/ftp" "$work/home"
chmod 777 "$work/dav" "$work/ftp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
cp "$certs/self.key" "$certs/signed.key"
cp "$certs/self.crt" "$certs/signed.crt"
chmod 644 "$certs"/*

log "starting SFTP, SMB, WebDAV and FTPS servers"
docker run -d --name "$prefix-sftp" -e TEST_PASSWORD="$password" -e TEST_OTP=000000 -e INSTANCES=default \
    -p 127.0.0.1::2201 netvfs-sftp-openssh96:test >/dev/null
docker run -d --name "$prefix-smb" -e SMB_PASSWORD="$password" netvfs-smb-samba:ubuntu24.04 samba strict >/dev/null
docker run -d --name "$prefix-webdav" -e TEST_PASSWORD="$password" -v "$certs:/etc/netvfs:ro" \
    -v "$work/dav:/srv/dav" --tmpfs /srv/small:size=1m,uid=1,gid=1 -p 127.0.0.1::443 \
    netvfs-webdav-apache:2.4 >/dev/null
docker run -d --name "$prefix-ftps" --network host -e TEST_PASSWORD="$password" -e FTP_PORT=$ftp_port \
    -e PASV_FIRST=$((ftp_port + 1)) -e PASV_LAST=$((ftp_port + 9)) -v "$certs:/etc/netvfs:ro" \
    -v "$work/ftp:/srv/ftp" netvfs-ftps-proftpd:1.3.8 >/dev/null
wait_for "SFTP" docker exec "$prefix-sftp" test -f /run/netvfs-ready
wait_for "Samba" docker exec "$prefix-smb" smbclient //localhost/backup -A /etc/netvfs-auth -c ls
dav_port=$(port_of webdav 443)
wait_for "Apache" curl -skf -u "alice:$password" -X PROPFIND -H 'Depth: 0' "https://127.0.0.1:$dav_port/dav/"
wait_for "proftpd" sh -c "printf 'QUIT\r\n' | timeout 2 openssl s_client -quiet -starttls ftp -connect 127.0.0.1:$ftp_port"
sftp_port=$(port_of sftp 2201)
smb_host=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$prefix-smb")

export NETVFS_BRIDGE_FFI="$build/lib/netvfs/libnetvfs-bridge-ffi.so"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
export QT_QPA_PLATFORM=offscreen
export HOME="$work/home"
cli=$build/bin/netvfs-cli
pin() {
    "$cli" --url "$1" identify | sed -n 2p
}
sftp_pin=$(pin "sftp://alice@127.0.0.1:$sftp_port")
dav_pin=$(pin "davs://alice@127.0.0.1:$dav_port/dav")
ftp_pin=$(pin "ftps://alice@127.0.0.1:$ftp_port")
secret() {
    NETVFS_SECRET="$password" "$build/tests/soak/netvfs-soak-secret" "$1"
}
table=$work/accounts
tab=$(printf '\t')
cat > "$table" <<EOF
account${tab}1${tab}sftp${tab}SFTP${tab}127.0.0.1${tab}$sftp_port${tab}alice${tab}/home/alice${tab}
option${tab}1${tab}host_key${tab}s${tab}$sftp_pin
credentials${tab}1${tab}$(secret alice)
account${tab}2${tab}smb${tab}SMB${tab}$smb_host${tab}0${tab}backup${tab}/${tab}
option${tab}2${tab}share${tab}s${tab}backup
credentials${tab}2${tab}$(secret backup)
account${tab}3${tab}webdav${tab}WebDAV${tab}127.0.0.1${tab}$dav_port${tab}alice${tab}/${tab}
option${tab}3${tab}base_path${tab}s${tab}/dav
option${tab}3${tab}host_key${tab}s${tab}$dav_pin
credentials${tab}3${tab}$(secret alice)
account${tab}4${tab}ftps${tab}FTPS${tab}127.0.0.1${tab}$ftp_port${tab}alice${tab}/${tab}
option${tab}4${tab}host_key${tab}s${tab}$ftp_pin
credentials${tab}4${tab}$(secret alice)
EOF

log "soaking for $minutes minutes"
status=0
NETVFS_ACCOUNTS_HELPER="$bins/netvfs-accounts-fake" NETVFS_FAKE_ACCOUNTS="$table" \
    "$bins/netvfs-soak" --bridge "$build/libexec/netvfs/netvfs-bridge" --out "$out" --expect-locations 4 \
    --minutes "$minutes" "$@" || status=$?
for image in $images; do
    echo "server image: $image"
done >> "$out/summary.txt"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo '```'
        cat "$out/summary.txt"
        echo '```'
    } >> "$GITHUB_STEP_SUMMARY"
fi
exit $status
