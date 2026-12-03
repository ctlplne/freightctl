# Rogue transfer evaluation

`freightctl rogue-evaluate` answers one question: did files leave or enter the
organization by a path nobody sanctioned? Think of a building manager reading
the loading-dock log rather than searching every office. It reads flow
records your network already exports (who talked to whom, on which port, how
many bytes), compares them with the sanctioned partners and listeners you
declare, and lists every transfer-like flow nothing explains.

## What it may read, and what it never does

Permitted telemetry is connection metadata only: Zeek `conn.log` JSON lines
(`ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`,
`orig_bytes`, `resp_bytes`). Other Zeek fields are ignored. freightctl never
reads packet contents, installs an agent, scans hosts, resolves names or
contacts the hosts in the log. The report holds the addresses, ports and byte
counts of findings and nothing else.

## The rule

```json
{
  "schema_version": 1,
  "telemetry": "zeek-conn-json",
  "internal_networks": ["10.20.0.0/16", "2001:db8:20::/48"],
  "sanctioned_destinations": [
    {"name": "acme-sftp", "network": "203.0.113.10", "ports": [22]},
    {"name": "as2-partners", "network": "198.51.100.0/28", "ports": [443]}
  ],
  "sanctioned_listeners": [
    {"name": "freightctl-sftp", "network": "10.20.1.5", "ports": [22]}
  ],
  "transfer_ports": [20, 21, 22, 69, 445, 873, 989, 990, 2049],
  "min_bytes": 8388608,
  "max_records": 1000000
}
```

- `internal_networks` is your address space. Only flows crossing its edge
  are evaluated; internal-to-internal traffic is out of scope.
- A crossing flow counts as a **transfer** when it uses a `transfer_ports`
  port, or when the side that opened it sent at least `min_bytes` (a large
  HTTPS upload to a file-sharing site, for example).
- An outbound transfer is **sanctioned** when its destination address and
  port match a `sanctioned_destinations` entry. An inbound transfer is
  sanctioned when the internal listener and port match a
  `sanctioned_listeners` entry, such as freightctl's own SFTP or HTTPS
  listener. Matching uses addresses and networks only, so a result never
  depends on DNS.
- Everything else that counts as a transfer is a finding:
  `unsanctioned_destination` (egress) or `unsanctioned_listener` (ingress,
  for example an FTP server someone started on a desk machine). `signal` says
  why it counted: `transfer_port`, `volume` or `both`.

Unknown fields, duplicate transfer ports, unmasked networks, host names and
out-of-range values are refused.

## Running it

```bash
freightctl rogue-evaluate --rule rogue-rule.json --telemetry conn.log
```

`--telemetry -` reads standard input. The JSON report goes to stdout:

- `result`: `clean`, `findings` or `incomplete`.
- `rule_sha256` and `telemetry_sha256` bind the report to its exact inputs.
- `records`, `edge_crossing_flows`, `transfer_flows`,
  `sanctioned_by_endpoint` and `finding_count`, with up to 10,000 `findings`
  listed in time order.

The exit status is 0 only for `clean`, so a scheduler or pipeline can alert
on anything else.

## Incomplete is not clean

A record that cannot be read might be the one rogue transfer. Any malformed
record (bad JSON, a host name instead of an address, a missing port, negative
bytes, a line over 16 KiB) or stopping at `max_records` makes the result
`incomplete`, with the line number of the first malformed record. The content
of that line is not echoed. The telemetry hash is given only when the whole
input was read.

## Not covered yet

Other telemetry formats (NetFlow/IPFIX, cloud flow logs), automatic import
of sanctioned endpoints from registered connections, scheduled evaluation
with stored reports, API and browser views, and allow-lists by time window
are open.
