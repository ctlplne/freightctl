# Support bundle: collect logs with redaction

When something goes wrong and you ask someone for help, they need two
things: facts about your installation and the story your logs tell. A
support bundle is the envelope for both. Think of writing a letter about a
problem: you black out the house keys, passwords and phone numbers, but keep
the story, so the reader can still help.

```bash
freightctl support-bundle -output .private/support.zip -log-file /var/log/freightctl/serve.log -storage /var/lib/freightctl/custody
```

It reads no tenant data: no files, accounts, deliveries or events.

## What is inside

| Entry | What it holds |
| --- | --- |
| `README.txt` | what the bundle contains and what was taken out, in plain words |
| `system.json` | freightctl's build, Go version and platform; the schema version it carries; the database's reachability, the **first startup check that fails** (the same gate `serve` and `/readyz` use: `database`, `runtime_role`, `row_security`, `schema` or `writer_isolation`), the applied schema version, the server's version and how far its clock is from this host's; the custody disk's free and total bytes |
| `logs/NN-<name>` | the end of each log file you named, every line redacted |
| `metrics.txt` | with `-metrics-url`: `serve`'s `/metrics` when the bundle was made, exactly as scraped (counts and gauges, which never carry names, paths or secrets) |
| `manifest.json` | its format (`freightctl-support-bundle-v1`), each other entry's size and SHA-256, each log's source size, starting offset, line counts and what was redacted |
| `manifest.sig`, `signer-public.pem` | signed bundles only: the Ed25519 signature of `manifest.json`'s exact bytes, and the key that made it |

The database check names a failure but never copies database text, so a
password or host in an error cannot leak through it. Pass `-dsn-file ""` to
leave the database out and `-storage` empty to leave the disk out.

To add a metrics snapshot, point the bundle at `serve`'s `/metrics` with the
scrape token `serve` was given (`-metrics-token-file`), and the CA to trust
if it is not a public one:

```bash
freightctl support-bundle -output .private/support.zip -log-file /var/log/freightctl/serve.log \
  -metrics-url https://127.0.0.1:8443/metrics -metrics-token-file .private/metrics.token -metrics-ca-file .private/serve-ca.pem
```

The scrape uses verified HTTPS and follows no redirect, takes at most ten
seconds and 4 MiB, and never puts the token in the bundle. A refused,
unreachable or untrusted scrape does not stop the bundle: `system.json`
records why (`metrics_status_401`, `metrics_unreachable`, ...), since bundles
are usually made when something is already wrong.

## What is taken out of logs

Each log line is redacted before it is written, keeping its shape (JSON stays
JSON, `key=value` stays `key=value`):

- values whose key names a secret: password, token, secret, cookie,
  authorization, credential, passcode, claim, private key, API or access key,
  DSN. Keys that only name a digest or identifier of a secret
  (`credential_sha256`, `token_hash`, `secret_id`) stay: a digest cannot be
  turned back into the secret, and it is what the reader needs to match
  records;
- `Authorization`, `Cookie` and `Set-Cookie` header values, `Bearer` tokens,
  passwords inside URLs (`scheme://user:password@host`) and JSON Web Tokens;
- the secret half of freightctl links (`#share=`, `#invite=`, `#register=`,
  `#request=`, `#form=`, `#package=`), keeping the IDs;
- every PEM or OpenPGP private key block, also when it spans lines;
- email addresses, which identify people.

`manifest.json` counts each kind of replacement per log, so the reader knows
something was there.

freightctl never logs credentials; redaction is the second lock, for logs
from proxies, scripts and older builds. It **cannot** recognize a secret
written with no telling key or shape, such as a bare 64-hex-digit credential
in free text, because freightctl logs SHA-256 digests in that same shape.
Read logs from other programs before you send a bundle.

## Bounds

- Up to 16 log files. From each, the last `-max-log-bytes` (default 16 MiB,
  1 KiB to 256 MiB) as the file was when opened, starting at a whole line.
  A line longer than 1 MiB is cut and marked `[line shortened]`.
- A log must be a regular file. To bundle journald output, export it first:
  `journalctl -u freightctl --since today > .private/serve.log`.
- The bundle is a **new** owner-only zip: freightctl refuses to overwrite an
  existing file, writes the bundle under a temporary name in the same
  directory, makes it read-only, flushes it to disk and only then gives it
  its name. An interrupted run leaves no partial bundle under that name.

## Checking a bundle

Anyone receiving it can recompute each entry's SHA-256 and compare it with
`manifest.json`, which shows nothing was changed on the way, as long as
the manifest itself was not changed too.

A **signed** bundle closes that gap. Think of a sealed envelope with a wax
stamp: the receiver checks the stamp against the one they already know is
yours, not against a stamp that came inside the envelope.

```bash
freightctl support-bundle -output .private/support.zip -log-file /var/log/freightctl/serve.log \
  -signing-key-file .private/support-signing.key
freightctl support-bundle-verify -input support.zip -public-key-file freightctl-support.pub
```

- `-signing-key-file` is a protected Ed25519 identity in PKCS8 PEM, the same
  shape as the audit signing identity. Keep a separate one for support
  bundles, and give its public key to whoever helps you, ahead of time and
  through another channel.
- The signature covers `manifest.json`'s exact bytes, which list every
  other entry's SHA-256 and name the format `freightctl-support-bundle-v1`,
  so a signed manifest can never pass for a signed audit snapshot.
- `support-bundle-verify` refuses a bundle unless its own key is the trusted
  one, the signature verifies, every entry matches the signed manifest and
  nothing else is in it. An unsigned bundle is refused as not signed.
- Stock OpenSSL 3 or later verifies the same signature, given only the
  trusted key:

  ```bash
  unzip -p support.zip manifest.json > manifest.json
  unzip -p support.zip manifest.sig > manifest.sig
  openssl pkeyutl -verify -pubin -inkey freightctl-support.pub -rawin -in manifest.json -sigfile manifest.sig
  sha256sum <each entry>   # compare with manifest.json
  ```

## Evidence and limits

- `internal/redact` unit tests cover every rule with exact expected output,
  lines that must stay untouched, private key blocks across lines, and a
  mixed corpus where no planted secret survives and JSON lines stay valid
  JSON.
- `TestSupportBundleRedactsLogsRecordsFactsAndNeverOverwrites` builds a
  bundle from a log holding planted secrets, a private key block and a 1 MiB
  line, with a real custody directory, and checks every entry against the
  manifest, the counts, the owner-only mode, the tail starting at a whole
  line and the refusals.
- With the `integration` tag,
  `TestSupportBundleDescribesTheDatabaseWithoutItsSecrets` records real
  PostgreSQL through the runtime reference (ready, the exact schema, a near
  clock), the privileged administrator reference (refused at `runtime_role`,
  as `serve` would refuse it) and an unreachable one, and
  `TestSupportBundleCarriesRealServerLogsWithoutTheirSecrets` bundles the
  real HTTPS API's request log after an authorized request, a refused wrong
  bearer token and a public request carrying a link secret: the request
  lines arrive whole and no credential or secret does.

- `TestSignedSupportBundleVerifiesWithTheTrustedKeyOnly` signs a bundle,
  verifies it with the trusted key through `support-bundle-verify` and stock
  OpenSSL's `pkeyutl -verify`, and refuses another key, a changed log, a
  changed manifest, a swapped signer key, an added entry and an unsigned
  bundle.

- `TestSupportBundleSnapshotsMetricsOrSaysWhyNot` snapshots a TLS `/metrics`
  with its bearer token and records a wrong token (`metrics_status_401`) and
  an untrusted server (`metrics_unreachable`) without failing the bundle.
  With the `integration` tag,
  `TestSupportBundleCarriesRealServerLogsWithoutTheirSecrets` snapshots the
  real HTTPS API's `/metrics` with its scrape token, and checks that neither
  that token nor any other secret reaches the bundle.

Not yet done: collecting logs straight from journald or the Windows event
log.
