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

## FTPS through the gateway

FTPS uses one control connection and a separate data connection for each
listing or file, on a port the server names (PASV names an address and a
port; EPSV only a port, so the client reuses the address it dialled). For
the edge to carry those, the FTPS server's passive ports are fixed and the
edge carries a matching run of ports, like a hotel switchboard whose public
extensions each ring the same-numbered room inside:

- Start `serve-ftps` with `--ftps-passive-ports 51000-51015` (the ports it
  listens on inside, at most 64), `--ftps-passive-exposed 50000` (the first
  port it tells clients, the edge's) and `--ftps-public-host` set to the
  edge's IPv4 address for PASV replies.
- Give the edge a control route and a range route, and the link the same
  two with the same `ports`:

  ```json
  {"routes": [{"name": "ftps", "listen": "0.0.0.0:990"},
              {"name": "ftps-data", "listen": "0.0.0.0:50000", "ports": 16}]}
  ```

  ```json
  {"routes": [{"name": "ftps", "target": "10.0.0.5:2990"},
              {"name": "ftps-data", "target": "10.0.0.5:51000", "ports": 16}]}
  ```

  Port k of the range is the route `ftps-data-k` on both sides, so edge
  port 50000+k reaches internal port 51000+k and no other. Each port is its
  own route in `/metrics` and the logs. Add `"proxy_protocol": true` to both
  edge routes and start `serve-ftps` with `--proxy-from` set to the
  link's host, so the server judges the real client (see
  [who connected](#who-connected-proxy-protocol)).

TLS still runs end to end between the client and the FTPS server, so each
data connection resumes the control connection's TLS session as freightctl
requires, through the edge. Size the range for the sessions you expect: each
session holds at most two data ports at a time.

`TestGatewayCarriesFTPSControlAndPassiveDataToStockCurl` runs separate edge
and link processes in front of the product FTPS server: stock curl built on
OpenSSL uploads 3 MiB over EPSV and downloads it over PASV through the edge
with the exact bytes, with PROXY headers on both routes and the server
trusting the link, and the edge logs the data routes but never the
credential. With the link mapping each port to its neighbour's target, the
data connections miss and the session fails.
`TestGatewayCarriesAPortRangeRoutePortForPort` checks the mapping and refuses
ranges over 64 ports, on port 0, past 65535, with clashing names or
overlapping ports.

## Active-mode FTPS through the gateway

In active mode (PORT or EPRT) the client listens and the server calls it
back for each listing or file. Behind a DMZ gateway the internal server
cannot reach the internet, so the callback has to start at the edge. Think
of a receptionist who returns a call: the edge dials back only a guest who
is standing in its lobby right now.

- On the edge route add `"active_data": true` (single-port routes only).
- On the link's route of the same name add `"active_listen"`, an IP literal
  and port where the internal server asks for callbacks, and
  `"active_from"`, the one to sixteen networks allowed to ask (the FTPS
  server's host). Anyone else is cut off without a byte.
- Start `serve-ftps` with `--ftps-active`, `--proxy-from` set to the
  link's host and `--ftps-active-relay` set to the link's `active_listen`.

  ```json
  {"routes": [{"name": "ftps", "listen": "0.0.0.0:990", "proxy_protocol": true, "active_data": true}]}
  ```

  ```json
  {"routes": [{"name": "ftps", "target": "10.0.0.5:2990",
               "active_listen": "10.0.0.6:2120", "active_from": ["10.0.0.5/32"]}]}
  ```

What happens for each data connection:

1. The server checks the PORT/EPRT address against the real client, which
   the PROXY header named, and the port against 1024–65535.
2. It sends `DIAL <ip> <port>` to the link's `active_listen`. The link
   checks the source network and the port.
3. The link opens a new mutually authenticated TLS 1.3 connection to the
   edge that agrees the dial purpose during the handshake (ALPN
   `freightctl-gateway-dial/1`), and sends `DIAL <route> <ip> <port>`.
4. The edge dials back only when the route has `active_data`, the port is
   1024–65535, a client from that exact address is connected on that route
   right now, and the gateway and route session limits have room. Each
   callback counts as a session on the route.
5. One byte answers each step. After `R` the connection carries the data
   connection's own bytes, and TLS still runs end to end between client and
   server, resuming the control session. The edge and link never read it.

A refusal fails that transfer (`425`); the server never dials the client
itself. The edge logs refusals as `dial_refused` with `active_disabled`,
`active_port`, `active_destination`, `client_unreachable`,
`capacity_gateway` or `capacity_route`, and finished callbacks as
`active_session_ended`; the link logs `active_relay_refused` and
`active_relay_ended`.

`TestGatewayCarriesActiveFTPSDataToStockCurl` runs separate edge and link
processes in front of the product FTPS server: stock curl built on OpenSSL
lists, uploads 3 MiB over EPRT and downloads it over PORT with the exact
bytes, every data connection is dialed back by the edge, and neither log
holds the credential. With the edge route's `active_data` off, even the
listing fails with 425, which shows the server never dials the client
directly. `TestGatewayDialsBackOnlyToAClientConnectedOnTheRouteNow` checks
each edge rule and that a client's address stops counting once it leaves;
without the connected-client rule it fails.
`TestGatewayRelayServesOnlyItsNetworks` and
`TestGatewayActiveConfigurationIsStrict` cover the relay's networks and the
configuration.

## Who connected (PROXY protocol)

Through the gateway, every client reaches the internal server from the
link's address. A rule that reads the client's address would judge the link
instead. Two things go wrong then:
- every server lets one address take only
  [a quarter of its places](api.md#how-many-requests-at-once). Counted by
  the link's address, all your partners together share that one quarter,
  and a few slow clients shut out everybody;
- a plain-FTP network that includes the link's host would let any internet
  client through.

With `"proxy_protocol": true` on an edge
route, the edge writes a PROXY protocol version 2 header (HAProxy's binary
format) naming the client's address ahead of the client's first byte, like
the slip a receptionist clips to a parcel saying who handed it in. The link
passes it through unchanged. The server reads it only from the forwarders
it trusts: `--proxy-from 10.0.0.5/32` (the link's host) works the same for
`serve`, `serve-sftp`, `serve-ftps`, `serve-as2`, `serve-as4`,
`serve-as4-pull`, `serve-smtps`, `serve-oftp2` and `serve-pesit`. The server
then requires the header on every connection from there and uses the named
client for every rule; from any other peer the same bytes are never read as
a header, so a client cannot name itself. A list that covers every address
is refused for the same reason.

Switch both sides together: `"proxy_protocol": true` on the edge's route,
and `--proxy-from` on the server behind it. With only one of the two, no
connection gets through on that route. For FTPS set it on every route,
control and data alike. Anything else on the link's host that connects to
the server directly, such as a monitoring probe, must send the header too
(HAProxy's `LOCAL` form will do) or come from another address. A connection
that sends no header is closed after five seconds and holds up nobody
meanwhile. A header that cannot be written refuses the session
as `proxy_header`.

`TestGatewayNamesTheClientToTargetsThatAskForIt` shows a target receiving
the exact client address and port, and nothing on a route without it.
`TestPlainFTPNetworksFollowTheClientATrustedForwarderNames` shows the FTPS
server letting a client the trusted forwarder names inside the listed
plain-FTP network log in without TLS, sending one outside it to TLS (534),
cutting off a trusted forwarder that names nobody, and never reading a
header from an untrusted peer.
`TestClientsBehindTheGatewayAreSeparateMachines` runs the edge, the link,
`serve` and `serve-sftp` as four processes: slow stock curl clients and
silent SFTP connections from one address use up that address's share, and
stock clients from another address still get in. Counting the link's address
instead makes it fail.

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
  (`no_link`, `capacity_gateway`, `capacity_route`, `link_refused_route`,
  `proxy_header`). Connections the edge opens back to a client for active-mode
  FTP have their own words: `active_closed`, `active_interrupted` and
  `active_shutdown`, or refused as `active_disabled`, `active_port`,
  `active_destination` or `client_unreachable`.
  A session leaves `active_sessions` before it enters `sessions_total`, so one
  answer never counts it in both.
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
| route `proxy_protocol` (edge) | false | true or false | Write a PROXY protocol version 2 header naming the client before its first byte (see [who connected](#who-connected-proxy-protocol)). |
| route `active_data` (edge) | false | true or false | Dial back for active-mode FTP data to a client connected on this route (see [active-mode FTPS](#active-mode-ftps-through-the-gateway)). |
| route `active_listen`, `active_from` (link) | none | IP:port; 1–16 networks | Where and from which networks the internal server asks for active-mode callbacks. |
| route `ports` (edge and link) | 1 | 1–64 | A run of consecutive ports starting at `listen` (edge) or `target` (link), carried port for port (see [FTPS through the gateway](#ftps-through-the-gateway)). At most 128 client ports in all. |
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

Not yet done: the HTTPS API and SFTP server do not read PROXY headers (they
see the link's address; only `serve-ftps` reads them), rotation was proven on one machine (not across hosts), the edge's
health is served only on its own loopback address (no view in the internal
server's browser or API), redundant edges and multi-host operation are untested, and
there is no comparison with a licensed JSCAPE, MOVEit or GoAnywhere gateway.
