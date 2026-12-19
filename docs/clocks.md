# Clocks

A freightctl installation has several clocks: PostgreSQL's, and one in every
freightctl server, worker, gateway and agent. Think of an office where
everyone has a wristwatch but the meeting starts by the clock on the wall:
freightctl decides every "when" that two processes must agree on by the
wall clock, PostgreSQL's. A wristwatch that runs fast cannot make a lease
last longer or a deadline pass sooner.

## Which clock decides what

**PostgreSQL's clock** (`clock_timestamp()`, read inside the same
transaction that acts on it) decides:

- leases and fences: a delivery's, upload publication's, schedule's,
  collection's, job's or notice's lease ends when PostgreSQL says, and the
  database refuses a lease ending in the past or more than its bound ahead;
- schedules and deadlines: when an occurrence, collection or report is due,
  and when an expected file is late or missing;
- expiries: credentials, accounts, shares, packages, guest invitations,
  browser sessions, freeze windows and unused-account stop dates;
- sign-in codes: a TOTP code is checked against PostgreSQL's time;
- retention: when bytes may be deleted.

**Each process's own clock** decides what it checks by itself:

- whether a partner's TLS certificate is inside its validity period
  (deliveries, collections, partner connections) and whether a client
  certificate is;
- whether an OpenID Connect token is current ([OIDC sign-in](oidc-sign-in.md)
  allows a small, fixed leeway), and the time checks of signed AS4 messages
  ([AS4 delivery](as4-delivery.md)) and signed receipts;
- log lines, metrics and support bundle timestamps.

So a skewed server cannot double-book work or stretch a deadline, but it
can misjudge certificates and tokens: a clock running fast may refuse a
partner's valid certificate as expired (`receiver_certificate_expired`), and
one running slow may accept a certificate that has just expired.

## Watch for skew

`GET /metrics` reports, at each scrape, this server's clock minus
PostgreSQL's as `freightctl_database_clock_offset_seconds`, measured at the
middle of one round trip, with half that round trip as
`freightctl_database_clock_offset_uncertainty_seconds`. The shipped rule
`FreightctlClockSkew` (`deploy/prometheus/freightctl-alerts.rules.yml`)
warns when the offset, less its uncertainty, stays above 2 seconds either
way for 5 minutes. Run NTP (chrony or systemd-timesyncd) on every host, the
database's included, and fix the host the alert names.

## Proof

- `TestMetricsRequireScrapeTokenAndNeverCarryTenantIdentifiers` reads both
  gauges from a real server and PostgreSQL in Docker's VM on one host: the
  offset is inside a second (2.5 ms ± 0.1 ms when recorded).
- Stock `promtool test rules` runs the rule's cases: 5 seconds ahead and 3
  seconds behind warn after 5 minutes, not before; 1.5 seconds, and 2.4
  seconds within a 0.5-second uncertainty, do not.
- Leases taking PostgreSQL's time is enforced by each table's guard, for
  example `delivery_intents` refuses a lease ending in the past or more than
  31 seconds ahead of PostgreSQL's clock.

Not shown: a server run with a deliberately skewed clock against a real
partner certificate.
