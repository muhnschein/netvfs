# SPDX-License-Identifier: LGPL-2.1-or-later
FROM mirror.gcr.io/library/ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty \
    && useradd -M -d /srv/ftp -s /usr/sbin/nologin alice \
    && echo /usr/sbin/nologin >> /etc/shells
COPY vsftpd.conf /etc/netvfs-vsftpd.conf
COPY start.sh /usr/local/bin/netvfs-start
RUN chmod 0755 /usr/local/bin/netvfs-start
CMD ["/usr/local/bin/netvfs-start"]
