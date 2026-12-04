# Stock Samba from Alpine's own package, used as an independent SMB receiver
# in tests. Nothing freightctl-specific is compiled in: the entrypoint only
# writes smb.conf files and accounts, then starts the stock smbd.
FROM docker.io/library/alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
LABEL org.opencontainers.image.base.name="docker.io/library/alpine:3.22.6" \
    org.opencontainers.image.base.digest="sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8" \
    freightctl.peer.samba="4.21.9-r1"
RUN apk add --no-cache samba-server=4.21.9-r1 samba-client=4.21.9-r1 samba-common-tools=4.21.9-r1 && smbd --version
COPY entrypoint.sh /usr/local/bin/freightctl-samba
ENTRYPOINT ["/bin/sh", "/usr/local/bin/freightctl-samba"]
