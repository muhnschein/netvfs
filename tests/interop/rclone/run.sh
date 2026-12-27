#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=mirror.gcr.io/rclone/rclone:1.71.2
begin rclone
containers="$name-dav $name-sftp"
self_signed
shared_dirs "$work/data" "$work/data/dav" "$work/data/sftp"
docker run -d --name "$name-dav" -v "$certs:/certs:ro" -v "$work/data/dav:/data" -p 127.0.0.1::8443 "$image" \
    serve webdav /data --addr :8443 --user alice --pass "$password" --cert /certs/self.crt --key /certs/self.key >/dev/null
docker run -d --name "$name-sftp" -v "$work/data/sftp:/data" -p 127.0.0.1::2022 "$image" \
    serve sftp /data --addr :2022 --user alice --pass "$password" >/dev/null
dav=$(port_of "$name-dav" 8443)
sftp=$(port_of "$name-sftp" 2022)

for protocol in dav sftp; do
    case $protocol in
    dav) url="davs://alice@127.0.0.1:$dav/" ;;
    sftp) url="sftp://alice@127.0.0.1:$sftp/" ;;
    esac
    wait_for "rclone ($protocol)" 60 identified
    export "${protocol}_pin=$pin"
    check "netvfs-cli round trip ($protocol)" round_trip "$work/data/$protocol"
done
echo "rclone: $(docker exec "$name-dav" rclone version | head -n 1)"

conformance <<JSON
  { "name": "rclone-webdav", "provider": "webdav", "host": "127.0.0.1", "port": $dav, "user": "alice",
    "options": { "host_key": "$dav_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 300,
    "skip": {
      "makeDir": "rclone answers MKCOL on an existing folder with success",
      "renameFiles": "rclone answers 403, not 409, when the target's folder is missing",
      "namesNormalization": "rclone's local storage keeps one of two names that differ only in Unicode normalization"
    } },
  { "name": "rclone-sftp", "provider": "sftp", "host": "127.0.0.1", "port": $sftp, "user": "alice",
    "options": { "host_key": "$sftp_pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance", "listCount": 300,
    "skip": {
      "makeDir": "rclone answers SSH_FXP_MKDIR on an existing folder with success",
      "removeFile": "rclone removes a folder on SSH_FXP_REMOVE",
      "removeDir": "rclone removes a file on SSH_FXP_RMDIR",
      "namesNormalization": "rclone's local storage keeps one of two names that differ only in Unicode normalization",
      "setAttributes": "rclone ignores the mode in SSH_FXP_SETSTAT",
      "uploadOptions": "rclone ignores the mode sent with SSH_FXP_OPEN",
      "symlinks": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkFolder": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkDangling": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "symlinkLoop": "rclone answers SSH_FX_OP_UNSUPPORTED to SSH_FXP_SYMLINK",
      "hardlinks": "rclone lists hardlink@openssh.com but answers SSH_FX_OP_UNSUPPORTED",
      "spaceInfo": "rclone lists statvfs@openssh.com but answers SSH_FX_OP_UNSUPPORTED",
      "writeHandle": "rclone ignores SSH_FXF_EXCL: a create-only open replaces a file",
      "uploadDownload": "rclone ignores SSH_FXF_EXCL: a create-only open replaces a file",
      "writeResume": "rclone empties a file opened for writing without SSH_FXF_TRUNC once it is closed"
    } }
JSON
exit $status
