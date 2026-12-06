#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" | chpasswd
chown alice /srv/ftp
mkdir -p /etc/ssl/private
cat /etc/netvfs/self.key /etc/netvfs/self.crt > /etc/ssl/private/pure-ftpd.pem
chmod 0600 /etc/ssl/private/pure-ftpd.pem
exec pure-ftpd -S "127.0.0.1,$FTP_PORT" -p "$PASV_FIRST:$PASV_LAST" -P 127.0.0.1 -Y 3 -l unix -E -A -H
