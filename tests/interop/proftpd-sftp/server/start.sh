#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" | chpasswd
chown alice /srv/data
mkdir -p /etc/proftpd/keys
ssh-keygen -q -t ed25519 -N '' -f /etc/proftpd/keys/ed25519
ssh-keygen -q -t ecdsa -N '' -m PEM -f /etc/proftpd/keys/ecdsa
chmod 0600 /etc/proftpd/keys/ed25519 /etc/proftpd/keys/ecdsa
exec proftpd -n -c /etc/proftpd/netvfs-sftp.conf
