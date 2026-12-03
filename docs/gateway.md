# Perimeter gateway

The gateway lets partners reach freightctl from the internet without opening
any inbound firewall hole into the private network, and without putting files,
server keys or credentials in the perimeter network (the DMZ).

Think of a mail slot in a building's outer wall. The **edge** (`freightctl
gateway`) is the slot. It runs in the DMZ and accepts connections on a few
labelled openings called routes, such as `sftp` and `https`. The **link**
(`freightctl gateway-link`) is a courier who walks out from inside. It runs in
the private network, dials *outward* to the edge, and keeps a few connections
waiting there. When a partner connects to a route, the edge hands that
connection, still sealed, to a waiting link connection. The link alone knows
which internal service each route name leads to.

## What the edge can and cannot do

- **It forwards only configured routes.** Each route is one listening port.
  A client cannot name a destination, so the edge is not a general proxy.
- **It never learns internal addresses.** Its configuration holds route names,
  listening ports, its own link identity and the pinned link fingerprints.
  The link maps names to targets. If the edge asks for a route the link does
  not know, the link refuses it and dials nothing. A compromised edge can
  therefore reach only the services the link already offers.
- **It never terminates client TLS or SSH.** Bytes pass through unchanged, so
  a partner's curl verifies the internal server's TLS certificate, and scp
  verifies the internal server's SSH host key. The edge holds neither key and
  cannot read the payload or the partner's credential.
- **It stores nothing.** Each direction of a session uses one fixed 32 KiB
  buffer. Nothing is written to disk. Logs record route, client address, byte
  counts, duration and outcome, never payload, credential or internal address.

## Trust between edge and link

Each side has its own self-signed identity created by `gateway-identity`. Each
pins the other's certificate by its SHA-256 fingerprint, like two people who
swapped photographs in advance and check faces at the door. Mutual TLS 1.3
protects the wire between them. No public CA, hostname or system trust store is
involved. The edge accepts up to four link fingerprints, so a new link
identity can be added before the old one is removed.

```bash
freightctl gateway-identity --cert dmz/edge.crt --key dmz/edge.key --name edge
```

```bash
freightctl gateway-identity --cert inside/link.crt --key inside/link.key --name link
```

Each command creates the key with mode 0600 and prints `{"fingerprint": "…"}`.
Put the link's fingerprint in the edge configuration and the edge's
fingerprint in the link configuration.

## Configure and run

Edge, in the DMZ (`gateway.json`):

```json
{
  "link_listen": "0.0.0.0:9443",
  "identity": {"cert": "/etc/freightctl/edge.crt", "key": "/etc/freightctl/edge.key"},
  "link_fingerprints": ["<link fingerprint>"],
  "routes": [
    {"name": "sftp", "listen": "0.0.0.0:22", "max_sessions": 128},
    {"name": "https", "listen": "0.0.0.0:443"}
  ]
}
```

Link, inside (`link.json`):

```json
{
  "gateway": "dmz.example.net:9443",
  "gateway_fingerprint": "<edge fingerprint>",
  "identity": {"cert": "/etc/freightctl/link.crt", "key": "/etc/freightctl/link.key"},
  "routes": [
    {"name": "sftp", "target": "10.0.0.5:2022"},
    {"name": "https", "target": "10.0.0.5:8443"}
  ]
}
```

```bash
freightctl gateway --config gateway.json
```

```bash
freightctl gateway-link --config link.json
```

Both write JSON log lines to standard error and stop on SIGINT or SIGTERM.
Unknown configuration fields are refused, so a misplaced `target` in the edge
file stops startup instead of being ignored.

## Limits and failure behaviour

| Setting | Default | Range | Meaning |
| --- | --- | --- | --- |
| `max_sessions` (edge) | 256 | 1–4096 | Concurrent client sessions across all routes. |
| route `max_sessions` | edge total | 1–edge total | Concurrent sessions on one route. |
| `max_idle_links` | 32 | 1–256 | Waiting link connections the edge keeps. |
| `pair_timeout_seconds` | 5 | 1–30 | How long a client waits for a link connection. |
| `idle_timeout_seconds` | 300 | 10–3600 | A session with no bytes in either direction closes. |
| `idle_links` (link) | 4 | 1–64 | Connections the link keeps waiting at the edge. |
| `max_sessions` (link) | 256 | 1–4096 | Concurrent internal connections the link opens. |

At most 16 unauthenticated link handshakes run at once, each limited to five
seconds. A client over a limit is disconnected at once and logged as
`capacity_gateway` or `capacity_route`.

- **No link connected:** a client waits up to the pair timeout, then is
  disconnected (`no_link`). The edge never accepts bytes on a link's behalf.
- **Link lost mid-session:** the session ends. The client must reconnect;
  protocols that support resume (SFTP offsets, tus, HTTP ranges) resume
  against the internal server, not the gateway.
- **Link dropped or closed by the edge:** the link redials with backoff from
  one to thirty seconds. Unused link connections are replaced every five
  minutes, and the edge removes closed ones from its pool at once.
- **Internal service down:** the link refuses the route (`target_unreachable`)
  and the client is disconnected.

## Evidence and what is not done

`TestGatewayProcessesCarryStockClientsWithoutHoldingPayloadOrServerKeys` builds
freightctl and runs the edge and the link as separate processes. Stock curl
uploads and downloads a 1 MB file through the edge to the real HTTPS API on
PostgreSQL, verifying the API's certificate. Stock scp uploads through the edge
to the product SFTP server with strict host-key checking against the internal
server's key; an impostor key is refused. Killing the link stops traffic with
nothing accepted, and a restarted link restores it. After SIGTERM the edge's
folder holds only its identity and configuration, and neither those files nor
its log contain the token, payload, internal addresses or the server host key.
Unit tests cover unknown routes, unpinned identities in both directions, route
limits, link loss and idle-link recycling.

Not yet done: the internal server sees the link's address rather than the
partner's (no PROXY protocol yet), FTPS data channels (passive ports) are not
routed, identity rotation needs a restart, there is no browser or API view of
gateway health, redundant edges and multi-host operation are untested, and
there is no comparison with a licensed JSCAPE, MOVEit or GoAnywhere gateway.
