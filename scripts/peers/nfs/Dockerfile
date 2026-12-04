# Stock NFS-Ganesha 6.5 (userspace NFSv4 server, VFS backend) and the stock
# Linux NFS client tools from Debian trixie, on a digest-pinned base. One
# image, two roles: "server" exports /export/share; "client" only waits, and
# the test mounts the export, runs freightctl inside it and talks to it with
# the stock curl (freightctl's development listener is loopback-only).
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nfs-ganesha=6.5-5 nfs-ganesha-vfs=6.5-5 nfs-common=1:2.8.3-1 rpcbind netbase \
      curl=8.14.1-2+deb13u7 \
 && rm -rf /var/lib/apt/lists/*
COPY --chmod=0444 ganesha.conf /etc/freightctl-ganesha.conf
COPY --chmod=0555 freightctl-nfs-peer.sh /usr/local/bin/freightctl-nfs-peer.sh
ENTRYPOINT ["sh", "/usr/local/bin/freightctl-nfs-peer.sh"]
