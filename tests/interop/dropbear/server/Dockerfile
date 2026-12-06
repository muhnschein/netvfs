# SPDX-License-Identifier: LGPL-2.1-or-later
FROM mirror.gcr.io/library/ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends dropbear-bin openssh-sftp-server \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -M -d /srv/data -s /bin/sh alice
COPY start.sh /usr/local/bin/netvfs-start
RUN chmod 0755 /usr/local/bin/netvfs-start
EXPOSE 2222
CMD ["/usr/local/bin/netvfs-start"]
