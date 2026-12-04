# Stock mendelson opensource OFTP2 1.1 b53 (GPL), an independent RFC 5024
# implementation, on the digest-pinned Eclipse Temurin 17 JRE used by the
# Holodeck peer. The release archive is fetched from the project's
# SourceForge files in a digest-pinned Alpine stage and refused unless its
# SHA-256 matches. The program always opens its Swing client beside the
# server, so it runs under a virtual X display (Xvfb); nobody looks at it.
FROM alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 AS fetch
ARG OFTP2_URL=https://downloads.sourceforge.net/project/mendelson-oftp2/install_mendelson_opensource_oftp2_1.1b53.zip
ARG OFTP2_SHA256=a311dec8fb6daf48246b0fd12bd559da7d75478b304940a6e817113fee9df1c7
RUN wget -q -T 120 -O /tmp/oftp2.zip "$OFTP2_URL" \
 && echo "$OFTP2_SHA256  /tmp/oftp2.zip" | sha256sum -c - \
 && mkdir -p /opt/oftp2 && unzip -q /tmp/oftp2.zip -d /opt/oftp2

# The test-side SQL runner and keystore writer are compiled against the
# stock HSQLDB driver and the BouncyCastle jars mendelson ships.
FROM eclipse-temurin:17-jdk@sha256:0a05b81b23c4695bbf6bfcd057feb642db27709891e77b97eedfd564800b4ffe AS tool
COPY --from=fetch /opt/oftp2/jlib /tmp/jlib
COPY FreightctlPeerSql.java FreightctlPeerKeystore.java /tmp/tool/
RUN javac --release 17 -cp /tmp/jlib/db/hsqldb.jar -d /tmp/tool /tmp/tool/FreightctlPeerSql.java \
 && javac --release 17 -cp "/tmp/jlib/bcprov-jdk18on-1.83.jar:/tmp/jlib/bcpkix-jdk18on-1.83.jar:/tmp/jlib/bcutil-jdk18on-1.83.jar" -d /tmp/tool /tmp/tool/FreightctlPeerKeystore.java

FROM eclipse-temurin:17-jre@sha256:d5ba8a33c5ed157816c148ec3010926438430d197cd435324c9ef17fd86df75f
RUN apt-get update && apt-get install -y --no-install-recommends xvfb xauth fontconfig fonts-dejavu-core libxtst6 libxrender1 libxi6 libxext6 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home freightctl-peer
COPY --from=fetch --chown=10001:10001 /opt/oftp2 /opt/oftp2
COPY --from=tool /tmp/tool/FreightctlPeerSql.class /tmp/tool/FreightctlPeerKeystore.class /opt/freightctl-peer/
COPY freightctl-peer.sh /opt/freightctl-peer/
RUN mkdir -m 0700 /work /out && chown 10001:10001 /work /out
LABEL freightctl.peer.mendelson-oftp2=1.1b53
USER 10001:10001
WORKDIR /opt/oftp2
ENTRYPOINT ["sh", "/opt/freightctl-peer/freightctl-peer.sh"]
