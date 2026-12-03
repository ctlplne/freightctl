# Transfer canary

`/readyz` asks the parts whether they answer: is PostgreSQL there, is the storage root the one we opened. A transfer canary asks the whole machine to do its job: take this file, give it back, and prove nothing changed. They can disagree. A full disk, a broken TLS certificate, a revoked database grant, an intake policy that holds everything or a load balancer pointing at the wrong place can all leave readiness green while no partner can move a file.

Think of it as posting a letter to yourself every few minutes. If it arrives sealed and unchanged, the post office works. If it does not, you know before a customer tells you.

## What one run does

`freightctl transfer-canary` talks only to the real HTTPS listener, as a partner would:

1. **upload**: makes `--size-bytes` of fresh random data (64 KiB by default, 1 byte to 16 MiB), computes its SHA-256 and sends `POST /files` with `X-File-Size`, `X-Content-SHA256` and a new random `Idempotency-Key`. It needs `201 Created` and an acceptance naming the same size and SHA-256. A fresh key and fresh bytes mean a run can never pass by replaying an earlier answer.
2. **download**: `GET /files/{id}`, reading at most one byte more than was sent, and recomputing the SHA-256. One flipped bit fails the run, even when every HTTP status was `200`.
3. **delete** (default, `--delete=false` keeps the bytes): `POST /files/{id}/deletion` with reason `operator`, through the same [retention deletion](retention.md) as anyone else. The transfer has already passed by then, so a cleanup problem is reported separately and is not an outage.

The command prints one JSON object and exits non-zero if the transfer failed:

```json
{"result":"passed","file_id":"…","size_bytes":65536,"sha256":"…","cleanup":"deleted",
 "stage_seconds":{"upload":0.04,"download":0.02,"delete":0.06},"started_at":"2026-12-03T15:00:04Z",
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
```

On failure `failed_stage` is `upload` or `download`, and `refusal` says why: the server's own error code (for example `permission_denied`, `storage_quota_reached`), `http_<status>` when the body had no code, `connection` for TLS or network failures, `acceptance_mismatch` when the acceptance names other bytes, or `integrity_mismatch` when the bytes came back different. `cleanup` is `deleted`, `kept`, `deferred` (a retention minimum or legal hold on the canary partner refused deletion: `refusal` reads `cleanup_retention_period_active` or `cleanup_legal_hold_active`), `failed` or `not_attempted`. The credential never appears in the output. `trace_id` names the run's W3C trace: every request of the run sends it as `traceparent`, so the server's request log lines for this run (and its spans, when the server exports them) carry the same `trace_id`. When a run fails, search the server log for that ID to see which request broke and how. `--otlp-traces-endpoint` (with `--otlp-ca-file` for a private CA) exports the run as one `freightctl transfer canary` CLIENT span, with an error status when the transfer or cleanup failed. `--log-format json|text` writes one stderr line for it (default `off`, so the timer's output stays one JSON object).

## Setting it up

Give the canary its own partner so its files never mix with real ones, no intake policy (otherwise its files wait for a check and download fails, which is correct but not what you want to measure) and a retention policy with minimum 0. Its credential needs `write` and `read` to transfer, and root `admin` plus `manage_paths` to delete. Store the token in a protected file, for example `.private/canary.token`.

```sh
freightctl transfer-canary --url https://files.example.net:8443 \
  --tenant <tenant UUID> --partner <canary partner UUID> \
  --token-file /etc/freightctl/canary.token --ca-file /etc/freightctl/listener-ca.pem \
  --metrics-file /var/lib/node_exporter/textfile/freightctl_canary.prom
```

The URL must be a bare `https://` origin, with no path, query or user information. The client uses TLS 1.3 only, trusts system roots plus `--ca-file`, ignores proxy variables and never follows a redirect, so the bearer token only goes to the listener you named. `--timeout` (default one minute, 1 second to 10 minutes) bounds the whole run.

Run it every few minutes from a timer, for example a systemd unit pair:

```ini
# freightctl-canary.service
[Service]
Type=oneshot
User=freightctl-canary
ExecStart=/usr/local/bin/freightctl transfer-canary --url https://files.example.net:8443 --tenant … --partner … --token-file /etc/freightctl/canary.token --metrics-file /var/lib/node_exporter/textfile/freightctl_canary.prom
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/node_exporter/textfile

# freightctl-canary.timer
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
```

Run it from where your partners come from (outside the host, through the same load balancer) to test what they see. Run one per listener to know which instance failed.

## Metrics and alerts

`--metrics-file` replaces a Prometheus textfile atomically (write a temporary file in the same directory, sync, rename), so node_exporter's textfile collector never reads half a file:

- `freightctl_transfer_canary_success`: 1 if the last run uploaded, downloaded and verified its bytes.
- `freightctl_transfer_canary_last_run_timestamp_seconds`: when the last run started.
- `freightctl_transfer_canary_last_success_timestamp_seconds`: when the last passing run started. A failed run copies the previous value forward, so this keeps counting from the last transfer that really worked. It reads 0 if none is known.
- `freightctl_transfer_canary_cleanup_ok`: 1 if the canary bytes were deleted (or kept on purpose).
- `freightctl_transfer_canary_stage_seconds{stage}`: how long each stage took.

[deploy/prometheus/freightctl-canary.rules.yml](../deploy/prometheus/freightctl-canary.rules.yml) ships five alerts. Critical: the canary failing for 10 minutes, or no passing canary for an hour (including never). Warning: the canary has not run for 15 minutes (its timer stopped, so nobody is checking), canary bytes not being deleted for an hour, and no canary metrics at all for 15 minutes. Load the last one only where a canary is deployed. The shipped Alertmanager file routes them by severity like every other freightctl alert.

## How it is proven

- `TestTransferCanaryProvesARealRoundTrip` (`cmd/freightctl`, real PostgreSQL, custody storage and the real API over HTTPS) runs the command itself. A healthy server passes and the bytes are deleted. Two runs never share a file or digest. A server that flips one byte of the download fails at `download` with `integrity_mismatch`, and the metrics file keeps the earlier success time. A server whose acceptance names another digest fails at `upload` with `acceptance_mismatch`. A listener whose certificate is outside the CA bundle fails at `upload` with `connection` before any request is sent. An unknown credential is refused at `upload` with the server's code. A retention minimum on the canary partner gives `passed` with `cleanup` `deferred`. Non-HTTPS URLs, URLs with paths, and out-of-range sizes and timeouts are refused before any connection. Eight code mutations were each caught by this test.
- `TestTransferCanaryTraceJoinsTheServersRequestSpans` (real PostgreSQL and HTTPS) runs the canary and a real server against one OTLP collector. The canary exports one `freightctl transfer canary` CLIENT span and one stderr line with the result's `trace_id`. The server's three request spans (upload, download, deletion) all sit under it in the same trace, and nothing exported names the tenant, partner or credential. The same test runs `delivery-work` through the ordinary command entry point: with `--log-format json` it writes one failed `freightctl delivery attempt` line, and without the switch it writes nothing.
- `TestCanaryRulesNameOnlyWrittenMetrics` fails if a rule names a metric the canary never writes, if any rule has no firing unit test, or if the unit test's expected annotations drift from the rule.
- In the `Stock Prometheus and OpenTelemetry observability` CI workflow, the digest-pinned stock `promtool` runs `check rules` on the file and `test rules` on [freightctl-canary.rules.test.yml](../deploy/prometheus/freightctl-canary.rules.test.yml). The test feeds synthetic series for five situations: healthy, failing then stale, a stopped timer, passing with deferred cleanup, and no metrics. Each must produce exactly the expected alerts, labels and annotations, at the right time and no earlier.

## Limits

- It proves the HTTPS API path on the listener it reached: TLS, authentication, intake, PostgreSQL, custody storage and retention deletion. It does not exercise SFTP, FTPS, AS2 or outbound delivery to a partner, and says nothing about a partner's own network.
- Each run stores up to `--size-bytes` until deletion, counted against the shared custody quota. When cleanup is deferred, those bytes stay until the canary partner's retention allows deletion.
- Behind a load balancer one run tests whichever instance answered.
- Deployment as a timer, and the alerts reaching a person, are proven only by the tests above. No assisted or independent production deployment has run it yet.
