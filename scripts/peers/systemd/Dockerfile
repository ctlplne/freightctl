# Stock systemd 257 from Debian trixie as PID 1, on the same digest-pinned
# base as the NFS peer: an agent host where the unit written by
# `freightctl agent-service` runs under the real service manager, so its
# sandbox, its restart on exit 75 and its stop on exit 78 are systemd's own
# behaviour, not a test's imitation. curl only waits for the local listener.
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd=257.13-1~deb13u1 systemd-sysv=257.13-1~deb13u1 dbus=1.16.2-2 \
      curl=8.14.1-2+deb13u7 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty@tty1.service console-getty.service systemd-logind.service systemd-modules-load.service \
 && useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin freightctl-agent \
 && useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin --uid 10001 freightctl-server
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/sbin/init"]
