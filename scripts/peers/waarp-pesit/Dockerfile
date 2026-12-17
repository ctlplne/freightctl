# Stock Waarp Gateway 0.18.0, an independent open-source (GPLv3) managed
# file transfer gateway whose PeSIT client and server ("hors SIT" profile,
# PeSIT-TLS) freightctl interoperates with. The release archive is fetched
# from the project's download site in a digest-pinned Alpine stage and
# refused unless its SHA-256 matches; the binaries are static linux/amd64.
FROM --platform=linux/amd64 alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 AS fetch
ARG WAARP_URL=https://dl.waarp.org/dist/waarp-gateway/0.18.0/waarp-gateway-0.18.0.linux.tar.gz
ARG WAARP_SHA256=6e0f52410d24cc5e96c32d48eba64c271eb398da24f61305b1b7806faef921a4
RUN wget -q -O /tmp/waarp.tar.gz "$WAARP_URL" \
 && echo "$WAARP_SHA256  /tmp/waarp.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/waarp.tar.gz -C /opt \
 && mv /opt/waarp-gateway-0.18.0 /opt/waarp

FROM --platform=linux/amd64 alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
COPY --from=fetch --chown=10001:10001 /opt/waarp /opt/waarp
COPY --chmod=0555 freightctl-peer.sh /usr/local/bin/freightctl-peer.sh
LABEL freightctl.peer.waarp-gateway=0.18.0
USER 10001:10001
WORKDIR /opt/waarp
ENTRYPOINT ["sh", "/usr/local/bin/freightctl-peer.sh"]
