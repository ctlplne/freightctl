# Transfer load measurement

`freightctl transfer-load` runs a fixed, repeatable workload against a real
freightctl HTTPS listener and reports what happened. Think of a bridge test
with a known number of trucks of a known weight: it measures how much got
across per second, how often the bridge said "wait" and how often something
actually broke, and it keeps those three apart.

Each file goes through the same cycle as the [transfer canary](transfer-canary.md):
upload random bytes, download them and compare every byte, then delete them.

```bash
freightctl transfer-load --url https://files.example.net:8443 --tenant <tenant UUID> --partner <partner UUID> --token-file .private/load.token --files 200 --size-bytes 1048576 --concurrency 8
```

Use a dedicated partner and credential for load runs. The workload is bounded:
1–10,000 files, 1 byte–16 MiB each, 1–64 transfers in flight, and a whole-run
deadline of 1 second–30 minutes. Memory is about one file per transfer in
flight. `--delete=false` keeps the files.

## The report

One JSON object on standard output:

| Field | Meaning |
| --- | --- |
| `result` | `passed` (every file verified), `refused` (some were declined by admission, none failed) or `failed` (at least one failure, or files left unstarted at the deadline); `failed` exits non-zero |
| `workload` | the files, size, concurrency and delete setting that ran |
| `completed`, `refused`, `failed`, `not_started` | counts that add up to `files` |
| `verified_bytes_per_second`, `files_per_second` | verified round trips divided by wall time |
| `stage_latency_seconds` | `upload`, `download` and `delete`: count, p50, p95, p99 and max. Percentiles are nearest-rank, so every value is a latency one transfer actually had |
| `refusals_by_code` | admission refusals: `capacity_busy` (the server is [full](api.md#how-many-requests-at-once), HTTP 503) and `storage_quota_reached` (custody's byte quota, HTTP 507) |
| `failures_by_stage_and_code` | everything else, as `stage:code`, for example `upload:unauthorized` or `download:integrity_mismatch` |
| `cleanup` | `deleted`, `kept`, `deferred` (retention or legal hold) or `failed` |

A refusal is the server protecting itself, and the client may retry later. A
failure means a transfer did not work and needs a person. The command makes no
retries, so a refusal count shows directly how often admission said no.

## A textfile for Prometheus

Add `--metrics-file /var/lib/node_exporter/textfile/freightctl-load.prom` and
each run also replaces that file with the same numbers as gauges, for the
node_exporter textfile collector, like a scoreboard by the bridge that a
dashboard can graph run after run. The file is written beside its final
name and renamed into place (mode 0644), so the collector never reads half
of it, and a failed run writes it too.

| Metric | Labels | Value |
| --- | --- | --- |
| `freightctl_transfer_load_success` | | 1 when every file was verified |
| `freightctl_transfer_load_last_run_timestamp_seconds`, `_wall_seconds` | | when the run started and how long it took |
| `freightctl_transfer_load_workload_files`, `_workload_size_bytes`, `_workload_concurrency` | | the workload that ran |
| `freightctl_transfer_load_files` | `outcome` = `completed`, `refused`, `failed`, `not_started` | counts that add up to the workload |
| `freightctl_transfer_load_verified_bytes_per_second`, `_files_per_second` | | verified throughput |
| `freightctl_transfer_load_stage_seconds` | `stage`, `percentile` = `p50`, `p95`, `p99`, `max` | nearest-rank latencies |
| `freightctl_transfer_load_stage_samples` | `stage` | transfers that finished each stage |
| `freightctl_transfer_load_refusals` | `code` | admission refusals |
| `freightctl_transfer_load_failures` | `stage`, `code` | failures |
| `freightctl_transfer_load_cleanup` | `outcome` | deleted, kept, deferred or failed |

Label values are only freightctl's own closed words (lower-case letters,
digits and `_`); any other code a server answers with is counted as `other`,
so nothing a server says can change the file's shape.

## What the first measurements show

`TestTransferLoadMeasuresThroughputRefusalsAndFailuresSeparately` runs four
workloads against the real HTTPS API, PostgreSQL and custody on one shared
development Mac (numbers depend on the machine and are not a performance
claim):

- 24 × 256 KiB, 4 at a time: all verified and deleted, about 314 KB/s
  verified, upload p50 0.33 s, download p50 1.9 s, delete p50 0.73 s.
- 16 × 256 KiB under a 2 MiB custody quota, kept: exactly 8 verified, 8
  refused `storage_quota_reached`, none failed.
- 96 × 64 KiB, 32 at a time against the server's 8
  [turns](api.md#how-many-requests-at-once): all 96 verified in 17 s, none
  refused. Before requests waited for their turn, the same run verified 8
  and refused 88 with `capacity_busy`.
- A credential the server does not know: 3 failures `upload:unauthorized`,
  non-zero exit.

Two findings follow. First, downloads were slow. Every read of a stored
revision is its own authority transaction (credential, scope, release and
share state checked again in PostgreSQL), about 13 ms on this machine whatever
the read size. `http.ServeContent` copied in 32 KiB pieces, so one 256 KiB file
paid for eight checks. Downloads now copy in the reader's 256 KiB window: one
check per window, the same bound [share links](shares.md) already promise for
revocation. In back-to-back runs the download p50 fell from 0.27–0.30 s to
0.12–0.16 s. Later the check itself became cheaper: its dozen questions to
PostgreSQL now travel in six trips instead of fourteen, and downloads became two
to three times faster on the same busy machine. The earlier 1.9 s was mostly a busier shared machine; the
measurement is relative, not a performance claim. Second, a client that sent
more at once than the server worked on got little done, because everything
beyond the eighth request was refused at once. Requests now wait up to 5
seconds for their turn; only a server that is really full answers
`capacity_busy`, and clients should then wait as `Retry-After` says.

`TestTransferLoadMeasuresThroughputRefusalsAndFailuresSeparately` writes the
textfile for the quota run and the failure run and checks their numbers; with
`FREIGHTCTL_PROMTOOL` set it also has stock `promtool check metrics` lint
each file (promtool 3.17.0 found no problems). `TestLoadMetricsAreTheReportAsGauges`
checks every metric has its HELP and TYPE once and that an unexpected code is
written as `other`.

Not yet done: a reference machine and published baseline, large files,
sustained or soak runs, mixed protocols (SFTP, FTPS, tus), and server-side
resource measurements alongside the client report.
