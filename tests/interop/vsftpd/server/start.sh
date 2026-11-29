#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" | chpasswd
chown alice /srv/ftp
exec vsftpd /etc/netvfs-vsftpd.conf -olisten_port="$FTP_PORT" -opasv_min_port="$PASV_FIRST" -opasv_max_port="$PASV_LAST"
