#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mkdir -p "$1"
work=$(cd "$1" && pwd)
shift
wide=bigdata-wide
make_wide="mkdir $wide && cd $wide && seq -f 'f%06.0f' 0 99999 | xargs touch"
tmp=$(mktemp -d)
containers=""

finish() {
    for prefix in $containers; do
        ids=$(docker ps -aq --filter "name=^$prefix")
        [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
    done
    if [ -n "${NETVFS_INTEROP_WEBDAV_WORK:-}" ]; then
        docker run --rm -v "$NETVFS_INTEROP_WEBDAV_WORK:/w" netvfs-webdav-apache:2.4 rm -rf /w/dav >/dev/null 2>&1 || true
        rm -rf "$NETVFS_INTEROP_WEBDAV_WORK"
    fi
    if [ -n "${NETVFS_INTEROP_FTPS_WORK:-}" ]; then
        docker run --rm -v "$NETVFS_INTEROP_FTPS_WORK:/w" netvfs-ftps-proftpd:1.3.8 rm -rf /w/ftp >/dev/null 2>&1 || true
        rm -rf "$NETVFS_INTEROP_FTPS_WORK"
    fi
    [ -z "${NETVFS_INTEROP_SMB_WORK:-}" ] || rm -rf "$NETVFS_INTEROP_SMB_WORK"
    rm -rf "$tmp"
}
trap finish EXIT
trap 'exit 1' INT TERM

log() {
    echo "-- bigdata: $*"
}

start() {
    name=$1
    pattern=$2
    shift 2
    log "starting the $name servers"
    if ! env "$@" > "$tmp/$name.out"; then
        cat "$tmp/$name.out"
        log "the $name servers did not start"
        exit 1
    fi
    grep "$pattern" "$tmp/$name.out" > "$tmp/$name.env" || true
    while IFS= read -r setting; do
        export "${setting?}"
    done < "$tmp/$name.env"
}

start SFTP '^NETVFS_SFTP_INTEROP_CONFIG=' NETVFS_SFTP_SERVERS_ONLY=1 "$root/tests/interop/sftp/run.sh" "$work"
sftp=$(python3 -c 'import json, sys
print(json.load(open(sys.argv[1]))["servers"]["o103"]["container"])' "$NETVFS_SFTP_INTEROP_CONFIG")
containers="${sftp%-o103}-"
start SMB '^NETVFS_INTEROP_SMB_' NETVFS_SMB_SERVERS_ONLY=1 "$root/tests/interop/smb/run.sh" "$work"
containers="$containers $NETVFS_INTEROP_SMB_PREFIX-"
start WebDAV '^NETVFS_INTEROP_WEBDAV_' NETVFS_WEBDAV_SERVERS_ONLY=1 "$root/tests/interop/webdav/run.sh" "$work"
containers="$containers $NETVFS_INTEROP_WEBDAV_PREFIX-"
start FTPS '^NETVFS_INTEROP_FTPS_' NETVFS_FTPS_SERVERS_ONLY=1 "$root/tests/interop/ftps/run.sh" "$work"
containers="$containers $NETVFS_INTEROP_FTPS_PREFIX"

log "a folder of 100000 empty files on each server"
docker exec "$sftp" sh -c "cd /home/alice && $make_wide"
docker exec "$NETVFS_INTEROP_SMB_PREFIX-strict" sh -c "cd /srv/smb/backup && $make_wide"
(cd "$NETVFS_INTEROP_WEBDAV_WORK/dav" && sh -c "$make_wide")
(cd "$NETVFS_INTEROP_FTPS_WORK/ftp" && sh -c "$make_wide")

log "running the tests"
cd "$root/rust"
{
    NETVFS_BIGDATA=1 NETVFS_BIGDATA_WIDE=$wide CARGO_PROFILE_DEV_OPT_LEVEL=2 \
        cargo test --locked -p netvfs-backend --test bigdata -- --test-threads=1 --nocapture "$@" 2>&1 \
        && echo 0 > "$tmp/status" || echo $? > "$tmp/status"
} | tee "$tmp/test.log"
status=$(cat "$tmp/status")
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "| test | seconds |"
        echo "|---|---|"
        sed -n 's/^bigdata: \([a-z0-9_]*\) took \([0-9.]*\) s$/| \1 | \2 |/p' "$tmp/test.log"
    } >> "$GITHUB_STEP_SUMMARY"
fi
exit $status
