#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-ftps-pureftpd:1.0.50
begin pureftpd
port=$((15000 + $$ % 100 * 50))
self_signed
shared_dirs "$work/ftp" "$work/ftp/conformance"
serve --init --network host --cap-add SYS_NICE --cap-add DAC_READ_SEARCH --cap-add AUDIT_WRITE \
    -e FTP_PORT=$port -e PASV_FIRST=$((port + 1)) -e PASV_LAST=$((port + 49)) \
    -v "$certs:/etc/netvfs:ro" -v "$work/ftp:/srv/ftp" --tmpfs /srv/ftp/disk:mode=1777
url="ftps://alice@127.0.0.1:$port"
wait_for Pure-FTPd 60 identified
echo "Pure-FTPd: $(docker exec "$name" dpkg-query -W -f '${Version}' pure-ftpd)"

disks_and_links() {
    remote mkdir -p "CLI run"
    remote put "$work/cli.bin" "CLI run/cli.bin"
    across=$(remote mv "CLI run/cli.bin" disk/moved.bin 2>&1) && return 1
    case "$across" in *Unsupported*) ;; *) echo "a move to another disk gave: $across" >&2; return 1 ;; esac
    remote ls "" | grep -q " CLI run$"
    ln -s "CLI run" "$work/ftp/CLI link"
    remote mkdir -p "CLI link/made/below"
    [ -d "$work/ftp/CLI run/made/below" ]
    ln -s "CLI run/cli.bin" "$work/ftp/CLI file link"
    remote get "CLI file link" "$work/cli.linked"
    cmp "$work/cli.bin" "$work/cli.linked"
    [ "$(remote cat --offset 1000 --length 500 "CLI file link" | wc -c)" = 500 ]
    remote rm "CLI file link"
    remote rm -r "CLI link"
    [ -d "$work/ftp/CLI run/made/below" ]
    remote rm -r "CLI run"
    [ ! -e "$work/ftp/CLI run" ]
}

check "netvfs-cli round trip" round_trip "$work/ftp"
check "netvfs-cli across disks and through links" disks_and_links
conformance <<JSON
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
JSON
exit $status
