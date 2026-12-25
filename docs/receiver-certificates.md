# When a partner's certificate or host key is refused

Before freightctl sends a file over FTPS or WebDAV, it checks the partner's
TLS certificate against the authority and server name pinned in the
destination. Over SFTP it checks the server's host key against the pinned
key. If the check fails, nothing is sent: no credential and no bytes.
Until now every such refusal looked like a dropped connection, so an
operator could not tell an expired certificate from a network outage. Think
of a courier who finds the shop door locked. "Locked" should say why: the
shop's licence expired, it is a different shop, or the sign shows another
name.

## What the delivery records

| Observation code | What it means | What to do |
|---|---|---|
| `receiver_certificate_expired` | The partner's certificate is outside its validity period: it expired or is not yet valid. | Ask the partner to renew it. Also check this host's clock, because a wrong clock looks the same. |
| `receiver_certificate_untrusted` | The certificate is not issued by the authority the destination pins. | If the partner changed its CA, confirm the new CA with them out of band, then register a new destination version that pins it. |
| `receiver_certificate_name_mismatch` | The certificate is valid but names a different server. | Check the destination's server name, or ask the partner which name the certificate carries. |
| `receiver_host_key_changed` (SFTP) | The SFTP server presented a host key other than the pinned one, or no longer offers the pinned key's type at all (an RSA pin and a server rebuilt with Ed25519 only): the partner rebuilt its server, or something else answers at that address. The delivery's observation names the key it was shown as `presented_host_key`, for example `ssh-ed25519 SHA256:…`, as `ssh-keygen -l` prints it. | Read `presented_host_key` to the partner and compare it with the fingerprint they give you by another route (phone, signed mail). Only if they match, register a new destination version that pins the partner's key. |
| `network_not_allowed` | This installation may not connect to the partner's address, so nothing was opened. | Whoever runs the installation can allow the network; see [where freightctl may connect](networks.md). |
| `receiver_name_unknown` | The partner's DNS name has no address right now, so nothing was opened. | Check the name with the partner, and whether this host can look names up. |
| `receiver_connection_failed` (FTPS, SFTP) or `dav_stage_absence_unconfirmed` (WebDAV) | Any other failure before the first byte, for example the network or the service. For WebDAV it can also mean that the server did not say clearly whether a file is in the way. | Check reachability and the partner's service. |

In each case the delivery waits in `retry`. A renewed certificate, a fixed
clock or a restored network lets the next attempt through. A delivery never
switches to another authority or name by itself: that change needs a new,
reviewed destination version.

## When a server you collect from shows another key

Collections and scheduled arrival probes read from a partner's SFTP server
with the same pinned host key check, and a server that shows another key
gets nothing: the handshake stops before any credential is offered. The
collection or probe records `source_host_key_changed` rather than
`source_connection_unavailable`, which reads like a network fault to wait
out. The browser's **Collections** tab explains it, and Attention ends the
entry with it, for example
`deadline_soon after 1 attempt(s): source_host_key_changed`. A collection
keeps retrying until its cutoff, as a delivery does, in case the partner
puts the old key back, and an arrival probe looks again at each poll until its
cutoff. The collection does not record the key the server showed.
To see it, read it with stock tools from the freightctl host:

```sh
ssh-keyscan -p <port> <host> | ssh-keygen -lf -
```

Compare that fingerprint with the one the partner gives you by another
route before registering a new connection version that pins the new key.

## Warning before a certificate expires

- **Partners over FTPS, AS1, AS3, WebDAV, AS2, AS4, OFTP2, PeSIT, JetStream,
  object stores and OneDrive/SharePoint.** Each successful FTPS, WebDAV,
  PeSIT, JetStream, S3, Azure Blob, Cloud Storage or Microsoft Graph upload
  (the Graph API host's certificate), each AS3 delivery whose signed receipt is
  read in the session that stored the message, each OFTP2
  delivery whose signed EERP comes back in a session of freightctl's own,
  and each AS2 or pushed AS4 delivery whose signed receipt comes back on the
  POST's own reply (synchronous MDN or receipt), records when the receiver's
  certificate expires (`receiver_certificate_not_after`). A receipt that arrives later by
  callback records none, because the callback is not the connection that
  showed the certificate. Neither does an AS4 message the partner pulls, a
  delivery that reconciliation settled by reading the receiver's copy rather
  than sending again, or an OFTP2 EERP read from a response kept from an
  earlier session. An AS1 delivery keeps the expiry of the certificate the
  partner's mail server presented at the handoff while it waits, and its
  signed receipt, which arrives later by mail, records it (migration 175). The
  Attention list's `partner_certificate_expiry` section shows, for each
  receiver address, the certificate from your newest successful delivery that
  expires inside the horizon or already has. The shipped Prometheus rules
  (`deploy/prometheus/freightctl-attention.rules.yml`) raise
  `FreightctlPartnerCertificateExpiring` and `FreightctlPartnerCertificateExpired`
  from it.
- **freightctl itself.** `/metrics` reports
  `freightctl_tls_certificate_expiry_timestamp_seconds` for the certificate
  `serve` presents. The other TLS listeners (`serve-ftps`, `serve-smtps`,
  `serve-oftp2`, `serve-pesit`, and the AS2 and AS4 listeners) have no
  `/metrics`. Given `--metrics-file`, each writes the same gauge, labelled
  with `listener`, to a Prometheus textfile when it starts, replacing it
  whole, for node_exporter's textfile collector (as the
  [transfer canary](transfer-canary.md) does). A listener whose certificate
  cannot be read does not start. The shipped rules
  (`deploy/prometheus/freightctl-alerts.rules.yml`) raise
  `FreightctlCertificateExpiring` (warning, inside 14 days, held an hour) and
  `FreightctlCertificateExpired` (critical) for either.

  To renew a listener's certificate (`serve` and the AS2 and AS4 listeners
  that share its HTTPS server, `serve-ftps`, `serve-smtps`, `serve-oftp2`
  and `serve-pesit`), replace both files at the paths given to `--cert` and
  `--key`, then send the process `SIGHUP`
  (`kill -HUP <pid>`, or `systemctl reload` with `ExecReload=/bin/kill -HUP $MAINPID`).
  It is like changing the name plate on a shop door while customers are
  inside: open connections and downloads keep their TLS session and finish,
  and every new connection gets the new certificate. The log says
  `tls_reloaded` with the new certificate's SHA-256 and expiry, `/metrics`
  reports the new expiry, and a `--metrics-file` is rewritten. A
  replacement that would make things worse is refused and logged as
  `tls_reload_refused`, and the current certificate stays: a key that does
  not match the certificate, a certificate that has expired or is not yet
  valid, unreadable files, or a key file that is not private (the same
  protected-file rule as at start). Replace both files before sending the
  signal; if the signal arrives between the two, the mismatch is refused and
  another `SIGHUP` after the second file applies it. At start, only a
  matching pair is required, so a server with an expired certificate still
  starts and reports it. An FTPS session keeps the certificate it started
  with for its control connection and every data connection (each data
  connection resumes the control session's TLS session), and the next
  session gets the new one; SMTPS, OFTP2 and PeSIT present the new
  certificate at the next handshake.

  ```sh
  freightctl serve-ftps ... --cert /etc/freightctl/ftps.crt --key /etc/freightctl/ftps.key \
    --metrics-file /var/lib/node_exporter/textfile/freightctl-ftps.prom
  ```

  `TestServeReloadsItsCertificateWithoutDroppingADownload` replaces the
  certificate of a running `serve` while stock curl downloads 6 MiB at
  1 MB/s: the download finishes with the exact bytes, curl trusting only the
  old certificate is then refused (exit 60), `/metrics` reports the new
  expiry, and a mismatched key, an expired certificate and a key file others
  can read are each refused and logged while the new certificate stays.
  `TestServingCertificateReloadsWithoutDroppingConnections` checks the same
  with an open TLS connection that keeps echoing across the swap.
  `TestServeFTPSReloadsItsCertificateWhileATransferRuns` renews `serve-ftps`
  while stock curl (built on OpenSSL) downloads 6 MiB at 1 MB/s over FTPS:
  the download finishes with the exact bytes, a new session trusting only
  the old certificate is refused (exit 60), the `--metrics-file` expiry
  follows, and a mismatched key is refused. `TestSMTPSMailDropAcceptsStockClientsIntoCustody`
  renews `serve-smtps` and stock curl then sends mail verifying the new
  certificate while the old one is refused; `TestServePeSITReloadsItsCertificate`
  and `TestServeOFTP2ReloadsItsCertificate` renew `serve-pesit` and
  `serve-oftp2` and stock `openssl s_client` verifies the new certificate
  and not the old one, and still the new one after a mismatched key is
  refused. `TestFTPSIdentityReloadKeepsOpenSessionsOnTheirCertificate`
  shows an FTPS session bound before the reload keeps its certificate for
  control and data, one bound after gets the new one, and the implicit TLS
  listener used by SMTPS, OFTP2 and PeSIT hands each new handshake the
  current certificate.

- **Certificates deliveries pin.** AS1, AS3, AS4, OFTP2 and the AS2 receipt
  signer name certificates by protected reference and SHA-256: a partner's
  receipt-signing, EERP or encryption certificate, or one of your own signing
  certificates. When one expires, the signatures or receipts it checks stop
  verifying. `freightctl certificate-report` reads every certificate your
  recent deliveries (default the last 30 days) pin, the way a delivery worker
  does, and every certificate your recent AS2 preparations pin (a prepared
  message is sent later, so its certificates matter before any delivery
  names them), and lists each once, soonest expiry first. It gives the role
  (for example `as4/receiver`), the reference, the pin, the subject, the
  expiry, how many deliveries and how many AS2 preparations use it and a
  state: `ok`, `expires_soon` (inside
  `-expiring-within`, 14 days by default), `expired`, `reference_changed` (the
  file no longer matches its pin) or `unreadable`. It needs the same
  authority as the Attention section: a root account that may read and
  deliver, and it sees only its own deliveries. With `-metrics-file` it also
  writes `freightctl_pinned_certificate_expiry_timestamp_seconds{role,certificate_sha256}`
  (the pin's first 16 hex digits) and `freightctl_pinned_certificates_readable`
  for node_exporter's textfile collector. Run it from a timer;
  `deploy/prometheus/freightctl-certificates.rules.yml` raises
  `FreightctlPinnedCertificateExpiring`, `FreightctlPinnedCertificateExpired`
  and `FreightctlPinnedCertificateUnreadable`.

  ```sh
  freightctl certificate-report -tenant "$TENANT" -partner "$PARTNER" -token-file .private/operator.token \
    -metrics-file /var/lib/node_exporter/textfile/freightctl-pinned.prom
  ```

  AS2 records only the pins of your signing certificate and of the partner's
  encryption certificate in the definition; the files themselves are given
  when a message is prepared. The report lists each such pin as
  `reference_not_recorded` and counts them in
  `freightctl_pinned_certificates_without_reference`, which raises no alert
  by itself. Pass the files with `-certificate-file` (repeat it): any file
  whose SHA-256 matches a recorded pin is read like the others, and a file
  no recent delivery pins changes nothing.

## How it works

The TLS verifier reports why a chain failed:
- an expired or not-yet-valid certificate;
- an unknown authority;
- a host name mismatch.

The cryptographic boundary turns those three into named errors. The FTPS
client and the HTTPS client used by WebDAV keep only those, and the delivery
maps them to the codes above. Every other failure stays generic, so no detail
from the partner's side reaches the record.

## Proof

- **FTPS, end to end.**
  `TestGovernedFTPSNamesAnExpiredOrUntrustedReceiverCertificate` (tag
  `integration`) delivers to a real freightctl FTPS receiver, explicit and
  implicit, in two cases:
  - a certificate that expired an hour ago gives `receiver_certificate_expired`;
  - a destination pinning another authority gives
    `receiver_certificate_untrusted`.

  Each case is `retry`, and the receiver holds nothing. Without the named
  refusals, both cases record `receiver_connection_failed`.
- **The handshakes.** `TestPeerRefusalNamesTheCertificateCause` performs real
  TLS handshakes:
  - expired, not yet valid, another authority and another name are each named;
  - a valid certificate and a refused connection are not.
- **The HTTPS client.** `TestHTTPSReadNamesAnExpiredPartnerCertificate` and the
  wrong-name case show the HTTPS client naming the cause before it sends any
  credential.
- **SFTP, end to end.** In `TestRemoteSFTPStorageStockOpenSSHIdentityBytesOutageAndRecovery`
  (tags `integration sshpeer`), stock OpenSSH with a host key other than the
  pinned one gives `receiver_host_key_changed`, and so does an RSA pin against
  its Ed25519-only server. Each names the server's key exactly as stock
  `ssh-keygen -l` prints it. No session authenticates and nothing is written.
  When the pinned type is not offered, freightctl reads the server's key with
  one more handshake that stops at the host key, before any sign-in, as
  `ssh-keyscan` does. `TestSFTPClientNamesTheHostKeyItWasShown` checks the
  same cases at the protocol level, and that neither a non-SSH listener nor
  the pinned key is reported as a changed key. `scripts/qualify-deliveries.py` expects the same code
  against its stock OpenSSH daemon.
- **SFTP sources, end to end.** `TestStockSFTPSourceNamesAChangedHostKey`
  (tag `integration`) collects from stock OpenSSH through a connection
  pinned to another key. The collection records `source_host_key_changed`
  and retries, the scheduled arrival probe records it and keeps waiting,
  Attention ends both entries with it, and the server's log shows that no
  session signed in. Without the named reason, both record
  `source_connection_unavailable`.
- **AS1.** In `TestAS1DeliveryIndependentApprovalLostReplyAndSignedReceiptReconcile`
  (tags `integration as1peer`), the waiting delivery and then the partner's
  signed receipt carry the end date of the stock mail server's certificate,
  exactly as stock `openssl x509 -enddate` reads it, and Attention lists the
  partner's mail server for a two-day horizon.
- **The expiry warning.** `TestGovernedFTPSWarnsBeforeTheReceiverCertificateExpires`
  delivers to a receiver whose certificate expires in three days. The receipt
  records the exact expiry, and Attention lists that receiver for a seven-day
  horizon but not a one-day one. Portable receipt export rebuilds a receipt
  carrying the expiry exactly.
- **WebDAV delivery.** It maps the same errors.
  `TestDAVDeliveryFreightctlCustodyOnLoopback` serves the receiving freightctl
  behind a listener whose certificate expired an hour ago. The delivery ends in
  `retry` with `receiver_certificate_expired`, and the receiver has no file.
  Its successful delivery's receipt records the receiver certificate's exact
  expiry.

Not covered yet:
- AS2, AS4, OFTP2, PeSIT, S3, Azure, GCS and Microsoft Graph deliveries, which
  keep their own failure codes.
- An expiry warning for the other protocols' partner certificates (AS2, AS4,
  OFTP2, PeSIT, object stores).
