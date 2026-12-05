# SPDX-License-Identifier: LGPL-2.1-or-later
FROM mirror.gcr.io/library/ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /srv/chroot/data \
    && useradd -M -d /data -s /usr/sbin/nologin alice \
    && sed -i 's/^Subsystem/#Subsystem/' /etc/ssh/sshd_config
COPY sshd.conf /etc/ssh/sshd_config.d/netvfs.conf
COPY start.sh /usr/local/bin/netvfs-start
RUN chmod 0755 /usr/local/bin/netvfs-start
EXPOSE 22
CMD ["/usr/local/bin/netvfs-start"]
