# Stock Holodeck B2B 8.1.1, an independent open-source AS4 ebHandler, on a
# digest-pinned multi-architecture Eclipse Temurin 17 JRE. The release
# archive is fetched from the project's GitHub release in a digest-pinned
# Alpine stage and refused unless its SHA-256 matches.
FROM alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 AS fetch
ARG HOLODECK_URL=https://github.com/holodeck-b2b/Holodeck-B2B/releases/download/v8.1.1/holodeckb2b-distribution-8.1.1.zip
ARG HOLODECK_SHA256=a63355fc02dab653102f47769ecf877d6619779f9dfca6bff3539b42b3fabc02
RUN wget -q -O /tmp/holodeck.zip "$HOLODECK_URL" \
 && echo "$HOLODECK_SHA256  /tmp/holodeck.zip" | sha256sum -c - \
 && unzip -q /tmp/holodeck.zip -d /opt \
 && mv /opt/holodeckb2b-8.1.1 /opt/holodeckb2b

FROM eclipse-temurin:17-jre@sha256:d5ba8a33c5ed157816c148ec3010926438430d197cd435324c9ef17fd86df75f
COPY --from=fetch --chown=10001:10001 /opt/holodeckb2b /opt/holodeckb2b
COPY --chmod=0555 freightctl-peer.sh /usr/local/bin/freightctl-peer.sh
LABEL freightctl.peer.holodeck=8.1.1
USER 10001:10001
WORKDIR /opt/holodeckb2b
EXPOSE 8080
# Without FREIGHTCTL_SENDER_PEM the script refuses to start: the peer never
# runs with the distribution's example keys.
ENTRYPOINT ["sh", "/usr/local/bin/freightctl-peer.sh"]
