# Accelerated download

`freightctl accelerated-download` reads one stored file over a long or lossy
network faster than one connection can, using the same lane controller as
[accelerated upload](accelerated-upload.md) and the same fairness rules. It is
built from standard parts: TLS 1.3, HTTP/1.1 range requests and ordinary
kernel TCP. It has no vendor wire compatibility.

Think of emptying a warehouse shelf down a bumpy road. One van that brakes
at every pothole crawls, so several vans each take a numbered box, but only
while the road is empty. The receiver keeps a checklist of boxes already
unloaded. The file is handed over only when the whole delivery weighs
exactly what the warehouse said it would (the SHA-256).

## What happens

1. **Describe.** One request for the first byte (`Range: bytes=0-0`) returns
   the revision's size (`Content-Range`), SHA-256 (`X-Content-SHA256`), ID
   and ETag. Nothing is written yet.
2. **Prepare.** `--out` must not exist. The bytes go to
   `OUT.freightctl-partial`, created exclusively (mode 600) at the file's
   full size. `OUT.freightctl-partial.json` (the journal) lists the
   segments already on disk.
3. **Lanes.** Each lane is one TCP connection asking for one segment
   (`Range: bytes=a-b`, default 4 MiB) with `If-Match: <ETag>`. The ETag
   names the revision ID and its SHA-256, so every lane reads the same
   immutable revision or gets `412` and stops. Each answer must be `206`
   with exactly that `Content-Range`, length, ETag and SHA-256 header.
4. **Record.** A segment is written at its offset and the partial file is
   flushed (`fsync`). Only then is the segment added to the journal, which is
   replaced atomically (written to a temporary file, flushed, renamed). A
   crash therefore loses at most the segments in flight.
5. **Verify.** When every segment is on disk, the receiver hashes the whole
   partial file. A match hard-links it to `--out` (atomic, never replaces an
   existing file), then removes the partial file and journal. A mismatch
   cannot be blamed on one segment, so the partial file and journal are
   removed and nothing appears at `--out` (`sha256_mismatch`).

An interrupted run leaves the partial file and journal. `--resume` checks
that the journal names this file, size, SHA-256, ETag and a valid segment
size, and that the partial file has the right size
(`partial_describes_other_bytes` otherwise). It then fetches only the
missing segments. Running without `--resume` over a partial file is refused
(`partial_exists_use_resume`), so a forgotten flag never restarts a long
transfer silently.

## How the receiver sees a queue

A sender learns the path's RTT from its own kernel, because every data
packet it sends is acknowledged. A receiver sends only acknowledgements, so
its kernel has almost no RTT samples (and macOS keeps no receive-side RTT at
all). The receiver therefore measures the path itself. Three times per tick,
on its own connection, it sends a tiny `GET /healthz`, which the server
answers without storage or PostgreSQL. The answer crosses the bottleneck
behind the download's own bytes. When the bottleneck queue grows, the probe
time grows with it.

The tick uses the median of the last three probes, so one lost probe packet
(a retransmission) does not read as a queue. A probe still unanswered after
a whole tick counts as at least its wait so far. Throughput is simply the
bytes read from the lanes. Bytes a receiver has read have crossed the path,
so no kernel queue correction is needed. The decisions are the same table as
for uploads; a server busy answer is `download_capacity_busy` or
`download_lanes_busy`.

## Running it

```text
freightctl accelerated-download \
  --url https://files.example.net:8443 --tenant <tenant-uuid> --partner <partner-uuid> \
  --token-file .private/reader.token --ca-file partner-ca.pem \
  --file <file-uuid> --out ./large-export.tar
```

Options: `--resume`, `--segment-size` (64 KiB multiples up to 8 MiB, default
4 MiB; a resumed run keeps the journal's), `--max-lanes` (1–8, default 8),
`--timeout` (default 6 h) and `--progress` (one JSON line per tick on
stderr; `sent_bits_per_second` there is the bytes received). The final JSON
on stdout includes the result (`verified` or `failed`), the stage and refusal
code, segment counts, the lane timeline, base RTT and the largest queueing
delay seen.

## Server protection

Ranged reads of a file (`GET …/files/{id}` with a `Range` header) wait in
their own pool of 16 slots, never in the 8 slots of the general control API.
Eight slow WAN lanes therefore cannot stop status reads, approvals or
sign-in. One credential holds at most 8 ranged reads at once. A ninth is
answered `503 download_lanes_busy` with `Retry-After: 1`, and the receiver
sheds a lane. Every 256 KiB read within a range still rechecks the caller's
current authority and the file's release state, as for every download.
Whole-file reads keep the ordinary path.

## Proof

`TestAcceleratedDownloadWANBenchmarkLossLatencyAndCompetingTraffic`
(`internal/api`, tags `integration wanbench`) uses the upload benchmark's
world: a task-owned Alpine client, a `socat` relay in front of the listener
and the serve command's timeouts with real PostgreSQL and storage. Download
bytes flow toward the client, so the netem link sits on the relay's egress,
in a `prio` band that a `u32` filter selects for packets to the client. Download
data, probe answers and a stock `iperf3 -R` CUBIC flow from the relay share
that one queue; the relay's own leg to the listener stays unshaped. Every run
must leave exactly the 128 MiB payload at `--out` (checked with `sha256sum`).
The stock `curl` baseline reads the first 8 MiB as one range.

[F720](qualification/evidence/F720-accelerated-download-wan.json) measured
(Docker Desktop on Apple silicon, CUBIC, 128 MiB):

| Link | Receiver | Goodput | Lanes (peak / mean) |
| --- | --- | --- | --- |
| 100 ms, 1% loss, 100 Mbit/s | stock `curl`, one range (8 MiB) | 2.3 Mbit/s | 1 |
| 100 ms, 1% loss, 100 Mbit/s | freightctl held to one lane | 1.8 Mbit/s | 1 / 1.0 |
| 100 ms, 1% loss, 100 Mbit/s | freightctl accelerated | 9.7 Mbit/s | 8 / 5.5 |
| 100 ms, clean, 100 Mbit/s | one lane / accelerated | 55.2 / 48.3 Mbit/s | 1 / 1.05 |
| 100 ms, 20 Mbit/s, CUBIC flow there first | one lane / accelerated | 4.5 / 6.3 Mbit/s | 2 / 1.04 |
| 100 ms, 1% loss, with a CUBIC flow | accelerated | 9.2 Mbit/s | 8 / 5.1 |

The competing flow kept 12.8 Mbit/s beside the accelerated receiver and 14.6
beside one lane on the full link (alone 19.1), and 1.9 Mbit/s, the same as
alone, on the lossy one. On the clean link the receiver tried a second lane
once, saw its own queue and went back to one; it finished at 0.87x of the
one-lane run.

## Limits

- Each segment must arrive within the server's 90-second request limit: at
  4 MiB that is about 0.4 Mbit/s per lane. Slower links need a smaller
  `--segment-size`.
- Integrity is proved once, for the whole file. A damaged segment is found
  only at the end, and the whole download is then discarded.
- At most 16,384 segments (64 GiB at 4 MiB, 128 GiB at 8 MiB).
- The output is a hard link, so `--out` must be on the same file system as
  its partial file (it always is: they share a directory).
- On a clean link it was 0.87x of one lane: a lane probe costs a little
  even when it is given back.
- The probe adds three tiny requests per second to the server.
- Benchmarks use emulated links (netem) on one machine. Real
  intercontinental paths, AQM (fq_codel, CAKE), BBR competitors and the
  licensed GoAnywhere comparison remain unqualified.
