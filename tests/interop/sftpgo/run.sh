#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=mirror.gcr.io/drakkan/sftpgo:v2.7.6
begin sftpgo
port=$((10000 + $$ % 250 * 20))
ftp=$((port + 1))
dav=$((port + 2))
self_signed
shared_dirs "$work/data" "$work/data/conformance" "$work/data/conformance-ftps" "$work/data/conformance-webdav"
docker run -d --name "$name" --network host -v "$certs:/certs:ro" -v "$work/data:/srv/data" \
    -e SFTPGO_SFTPD__BINDINGS__0__ADDRESS=127.0.0.1 -e SFTPGO_FTPD__BINDINGS__0__ADDRESS=127.0.0.1 \
    -e SFTPGO_WEBDAVD__BINDINGS__0__ADDRESS=127.0.0.1 -e SFTPGO_FTPD__BINDINGS__0__FORCE_PASSIVE_IP=127.0.0.1 \
    -e SFTPGO_FTPD__PASSIVE_PORT_RANGE__START=$((port + 3)) -e SFTPGO_FTPD__PASSIVE_PORT_RANGE__END=$((port + 12)) \
    "$image" sftpgo portable --directory /srv/data --username alice --password "$password" --sftpd-port $port \
    --ftpd-port $ftp --ftpd-cert /certs/self.crt --ftpd-key /certs/self.key \
    --webdav-port $dav --webdav-cert /certs/self.crt --webdav-key /certs/self.key \
    --permissions '*' --log-file-path "" >/dev/null

link_removal() {
    mkdir "$work/data/linked"
    echo kept > "$work/data/linked/file"
    chmod 777 "$work/data/linked"
    ln -s linked "$work/data/CLI link"
    remote rm -r "CLI link"
    [ ! -L "$work/data/CLI link" ]
    grep -q kept "$work/data/linked/file"
}

for protocol in sftp ftps webdav; do
    case $protocol in
    sftp) url="sftp://alice@127.0.0.1:$port/" ;;
    ftps) url="ftps://alice@127.0.0.1:$ftp/" ;;
    webdav) url="davs://alice@127.0.0.1:$dav/" ;;
    esac
    wait_for "SFTPGo ($protocol)" 60 identified
    export "${protocol}_pin=$pin"
    check "netvfs-cli round trip ($protocol)" round_trip "$work/data"
    [ $protocol != ftps ] || check "netvfs-cli removes a link to a folder, not what is in the folder (ftps)" link_removal
done
echo "SFTPGo: $(docker exec "$name" sftpgo --version | head -n 1)"

conformance <<JSON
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
    "options": { "host_key": "$webdav_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance-webdav", "hostPath": "$work/data/conformance-webdav",
    "skip": {
      "statAndLstat": "SFTPGo answers 405, not 404, for a path below a file",
      "renameFiles": "SFTPGo answers 403, not 409, when the target's folder is missing"
    } }
JSON
exit $status
