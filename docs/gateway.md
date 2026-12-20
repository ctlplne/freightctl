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

## The edge's own health

Give the edge a `health_listen` address and it serves its own gauges there,
like a panel inside the guard hut rather than on the outer wall: the
address must be loopback (`127.0.0.1:9100`, `[::1]:9100`), so the view never
faces the network the edge guards, and changing it needs a restart.

- `GET /readyz` answers `200 {"ready":true,"idle_links":N,"active_sessions":M}`
  while at least one link is waiting, so a partner connecting now would be
  carried, and `503 {"ready":false,"reason":"no_link",…}` while none is.
  Point a load balancer's or a supervisor's check at it.
- `GET /metrics` is Prometheus text: `freightctl_gateway_idle_links`,
  `freightctl_gateway_active_sessions{route}`,
  `freightctl_gateway_sessions_total{route,outcome}` (`closed`,
  `interrupted`, `shutdown`) and `freightctl_gateway_refusals_total{route,reason}`
  (`no_link`, `capacity_gateway`, `capacity_route`, `link_refused_route`).
  Route names and these closed words are the only labels: no client
  address, internal address or payload appears.

Nothing else is served there. The link has no health address of its own;
its logs say when it cannot reach the edge, and the edge's `no_link`
readiness says the same from the outside.

## Rotate identities without a restart

Changing either identity is like changing the locks on the courier's door
while the mail keeps moving: each side first learns to accept the new key
beside the old one, then starts using the new key, then forgets the old.
`SIGHUP` tells a running edge or link to read its configuration file again
and use its `identity` and pinned fingerprints for every handshake from then
on. Sessions already crossing the gateway keep going. The link also sends
every connection still waiting at the edge back to redial, so the edge meets
its new identity at once, and the edge closes waiting links whose identity
it no longer pins. Anything else in the file (listeners, routes, limits, the
gateway address) needs a restart: a reload that changes it is refused with
`"event":"reload_refused","reason":"restart_needed"`, and the process keeps
running exactly as it was. A file that does not validate, or an identity that
does not load, is refused the same way (`invalid_configuration`,
`identity`).

The link may pin up to four gateway identities with `gateway_fingerprints`
(alone or beside `gateway_fingerprint`), as the edge already pins up to four
link identities. Rotate both identities in four steps:

1. Create the new identities with `gateway-identity`. In the edge file, add
   the new link fingerprint beside the old one; `kill -HUP` the edge.
2. In the link file, switch `identity` to the new link files and pin the new
   edge fingerprint beside the old (`gateway_fingerprints`); `kill -HUP` the
   link. Its waiting connections redial with the new identity.
3. In the edge file, switch `identity` to the new edge files and keep only
   the new link fingerprint; `kill -HUP` the edge. Waiting links with the old
   identity are closed.
4. In the link file, keep only the new edge fingerprint; `kill -HUP` the
   link. Then remove the old identity files.

Each step logs `edge_reloaded` or `link_reloaded` with how many waiting
links it dropped or redialed. A session that was already running when its
link identity was retired finishes; if you retire an identity because it was
compromised, restart the edge as well to end every session at once.

## Limits and failure behaviour

| Setting | Default | Range | Meaning |
| --- | --- | --- | --- |
| `max_sessions` (edge) | 256 | 1–4096 | Concurrent client sessions across all routes. |
| route `max_sessions` | edge total | 1–edge total | Concurrent sessions on one route. |
| `max_idle_links` | 32 | 1–256 | Waiting link connections the edge keeps. |
| `pair_timeout_seconds` | 5 | 1–30 | How long a client waits for a link connection. |
| `idle_timeout_seconds` | 300 | 10–3600 | A session with no bytes in either direction closes. |
| `idle_links` (link) | 4 | 1–64 | Connections the link keeps waiting at the edge. |
| `health_listen` (edge) | none | a loopback address | Where `/readyz` and `/metrics` answer (see [the edge's own health](#the-edges-own-health)). |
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

The same process test then rotates both identities with the four `SIGHUP`
steps while stock curl downloads the 1 MB file at 100 KB/s through the
edge: the download finishes byte for byte, a new upload crosses afterwards,
a reload that would add a route is refused with `restart_needed`, and a link
started with the retired identity is refused.
`TestGatewayIdentitiesRotateWithoutDroppingRunningSessions` (unit, real TLS
and TCP) keeps one echo session open through all four steps, opens a new
session after each, and checks that the retired link identity can no longer
join and that route or address changes are refused.
The process test also reads the edge's `/readyz` and `/metrics` with stock
curl: ready while the link waits, `503 no_link` once the link is killed,
ready again after it returns, and metrics counting the HTTPS and SFTP
sessions and the `no_link` refusal without naming any address.
`TestGatewayHealthSaysWhetherAPartnerWouldBeCarried` checks the same in
process, that only the two paths answer, and that a health address that is
not loopback is refused.

Not yet done: the internal server sees the link's address rather than the
partner's (no PROXY protocol yet), FTPS data channels (passive ports) are not
routed, rotation was proven on one machine (not across hosts), the edge's
health is served only on its own loopback address (no view in the internal
server's browser or API), redundant edges and multi-host operation are untested, and
there is no comparison with a licensed JSCAPE, MOVEit or GoAnywhere gateway.
