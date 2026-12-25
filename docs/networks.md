# Where freightctl may connect

freightctl sends files to servers, collects files from servers, and tells
servers and mail relays about it. The accounts of a tenant choose those
servers, and also the scanner and the model server they use. This page is for whoever runs the installation: you decide which
networks they may name at all.

ELI5: a courier has keys to your offices and also carries parcels for other
people. They write the street on the parcel. Without a rule somebody could
write "accounts department, second floor" and learn from the courier whether
that door opens. So you say once which streets the courier may enter.

## Without any setting

| Where a server is | May be reached |
| --- | --- |
| On the Internet | yes |
| On this machine (`127.0.0.1`, `::1`) | yes |
| In a private network (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) or a carrier's shared one (`100.64.0.0/10`) | **no**, until you allow that network |
| At an address reserved for documentation, tests, or IPv4 carried inside IPv6 | no, until you allow that network |
| At a link-local address, where cloud servers hand out their credentials (`169.254.169.254`), or a multicast or broadcast address | never, whatever you allow |

So a partner on the Internet works at once. An antivirus server, a mail relay
or a file server in your own network needs a rule.

## Names

A server may be named by its IP address or by its DNS name, always with a
port: `203.0.113.7:22`, `[2001:db8::7]:22` or `sftp.partner.example:22`. A name
is written in lower case, has at least two parts, and has no dot at the end.
`localhost` and other names of one part are refused, because every machine
understands them differently.

freightctl looks a name up each time it connects, and judges the **address**
it leads to, not the name. A name that led to your partner yesterday and leads
into your own network today is refused. If a name has several addresses, only
the allowed ones are tried. The connection goes to the very address that was
judged; there is no second look-up in between.

The rules only decide whether to knock. Who opens the door is checked
afterwards, by the host key or certificate that was pinned for that server. A
name that suddenly leads to somebody else's machine gets no password and no
file.

## Set the rules

Write down which networks may be reached. The list replaces the one above
completely, so name `public` again if servers on the Internet should still
work.

```json
{
  "schema": "freightctl-networks/v1",
  "allow": [
    {"network": "public"},
    {"network": "10.20.0.0/16", "ports": ["22", "50000-50100"]},
    {"network": "10.30.0.25", "ports": ["465"], "tenants": ["6f1c9a52-8f0a-4c1e-9b7e-0d6a3c1f2b11"]}
  ]
}
```

- `network` is a network in the usual notation, one address, `public` (the
  Internet) or `loopback` (this machine).
- `ports` are single ports or ranges. Without them every port is allowed. FTPS
  opens a second connection for the file itself, to a port that the server
  picks. That port must be allowed as well, like on a firewall.
- `tenants` are tenant IDs. Without them the rule counts for every tenant.

A connection needs one rule that allows it. An empty list allows nothing.

```sh
freightctl networks --admin-dsn-file .private/pg-admin.dsn
freightctl networks --admin-dsn-file .private/pg-admin.dsn --set networks.json --expected-revision 0
```

The first command shows the rules and their revision. The second replaces
them, if nobody else has done so since; otherwise it changes nothing and says
that the revision changed. `--standard` instead of `--set FILE` goes back to
the table above.

The rules are kept in PostgreSQL, once for the whole installation. Every
server and worker reads them before each connection, so they count at once
and nothing has to be restarted. Only a database administrator can set them:
the login that `serve` and the workers use may read them and nothing more, so
neither a tenant nor a taken-over server can open a network for itself. Old
versions stay in the table `network_rules` with the time and the database
login that set them.

## Try an address

`--check` says for one tenant where an address leads from **this** machine,
and what the rules say about it. It connects to nothing. Run it where the
worker runs, because names may lead elsewhere from another machine. The
worker's own database reference is enough for it.

```sh
freightctl networks --admin-dsn-file .private/pg-runtime.dsn --check sftp.partner.example:22 --tenant "$tenant"
```

```json
{
  "address": "sftp.partner.example:22",
  "tenant_id": "6f1c9a52-8f0a-4c1e-9b7e-0d6a3c1f2b11",
  "rules_revision": 1,
  "allowed": false,
  "leads_to": [
    {"address": "10.21.0.4:22", "class": "a private network", "allowed": false}
  ]
}
```

## What a refusal looks like

Nothing is opened and nothing is sent. It counts as a failed attempt, and
except where the table says otherwise the work is tried again: a delivery for
about a day ([how long](delivery-worker.md#how-long-a-delivery-keeps-trying)), a
notification or a mail for about two and a half hours. If you allow the network
in that time, the work goes on by itself. After it a delivery is `blocked`,
its timeline still names the reason, and its owner can start a new round. A
collection is as patient as a delivery, and then waits in Attention for a
decision.

| Where | Not allowed by the rules | The name has no address |
| --- | --- | --- |
| Deliveries, their Attention entry and run timeline | `network_not_allowed` | `receiver_name_unknown` |
| [Collections](collection-workflows.md) and scheduled arrivals | `network_not_allowed` | `source_name_unknown` |
| [Connectivity tests](onboarding-connectivity.md) (start a new test afterwards) | `network_not_allowed` | `receiver_name_unknown` |
| [Notifications](notifications.md) | `network_not_allowed` | `receiver_name_unknown` |
| [Digests](attention-digests.md) and [stop notices](account-inactivity.md) | `network_not_allowed` | `relay_name_unknown` |
| [ICAP scans](scanners.md) (the file stays held; check it again afterwards) | `network_not_allowed` | `scanner_name_unknown` |
| [Assistance](assistance.md) (the job fails; prepare a new one afterwards) | `network_not_allowed` | `endpoint_name_unknown` |

## What the rules do not ask about

Servers that you name yourself, in a file on the machine or with an option,
are your own decision and need no rule: the mail relay that `serve` uses for
links and the one of `serve-smtps`, RADIUS, LDAP and OpenID Connect providers,
the partner in an AS4 or PeSIT pull file, the callback list for AS2 receipts,
the old server in a migration, a trace collector and the gateway link.

[Remote agents](agents.md) are not affected either: they connect to
freightctl, from wherever they are, and only their own operator says which
folders they offer.

## What this does not replace

- **A firewall.** The rules stop freightctl from being sent somewhere. They
  do not stop anything else on the machine. Keep outgoing traffic of the
  machine limited as well, if you do.
- **Pinned keys and certificates.** An allowed address is not a trusted one.

A tenant can still learn from a refusal that a name leads into your network,
because the reason says so. If that is too much, let your resolver not answer
such names for this machine.

## After upgrading from an earlier build

Earlier builds reached private networks without a rule for everything except
SFTP and FTPS, which they reached on the same machine only. After the upgrade
such work fails with `network_not_allowed`, so allow those networks before you
start the new release. `freightctl networks` works as soon as `init` has run.

## What was tried

`TestDeliveriesReachServersByNameWithinTheOperatorsRules`
(`cmd/freightctl`, tag `networkpeer`) runs the worker in a container network
where a stock OpenSSH is known only as `sftp.partner.example`: refused by the
standard rules without a contact, delivered with its exact bytes once allowed,
refused again where the same name leads to another machine, and stopped by the host key where
that machine's network is allowed too. A stock SFTPGo as `ftps.partner.example`
shows FTPS with its second connection.

Stock MinIO, Azurite and Google's storage test bench get their files as
`s3.partner.example`, `blob.partner.example` and `storage.partner.example`; a
DNS server of the tests knows these names. Two tests in `internal/delivery` hold
the rule for every protocol. `TestPostgreSQLTakesTheServersThatGoTakes` asks the
program and PostgreSQL about the same list of addresses, good and bad.
`TestEveryKindOfDeliveryMayNameItsServer` creates, approves and tries one
delivery of each kind for a server with a name.
