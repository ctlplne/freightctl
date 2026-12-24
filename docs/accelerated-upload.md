# Accelerated upload

`freightctl accelerated-upload` sends one large file over a long or lossy
network faster than a single connection can, without taking bandwidth that
belongs to other traffic on the same link. It is freightctl's own transport
built from standard parts: TLS 1.3, HTTP/1.1 and ordinary kernel TCP. It does
not speak, imitate or interoperate with any vendor's accelerator (GoAnywhere
Fast File Transfer, Aspera FASP, Signiant and similar). Equivalent outcomes
are measured, not claimed as wire compatibility.

## Why one connection is slow on a long, lossy link

TCP treats every lost packet as a sign of congestion. It halves its sending
window, then grows it back by about one packet per round trip. At 100 ms
round trip and 1% random loss (a satellite hop, a busy Wi-Fi, a long
intercontinental path), the window never grows large. One stream then moves
a few Mbit/s on a link that can carry a hundred, no matter how fast the
endpoints are.

Several ordinary connections recover from their losses independently, so
together they keep more bytes in flight. Opening more connections is easy.
The real question is when it is fair to do so.

## When more connections are fair, and when they are not

- **Random loss** (radio, bad cabling, a lossy middle hop) drops packets
  without building a queue. The link has idle capacity, and extra connections
  use it without hurting anyone.
- **Congestion** (the link is full) also drops packets, but first it fills
  the bottleneck's queue. A full queue shows up as round-trip time above the
  path's minimum. Extra connections here only take bandwidth from the other
  flows sharing the link.

The sender watches its own connections' smoothed RTT, which the kernel
already measures (Linux `TCP_INFO`, macOS `TCP_CONNECTION_INFO`), and decides
once per second:

| Observation | Decision |
| --- | --- |
| Queueing delay above the target (the larger of 10 ms and a fifth of the base RTT) | Remove one lane; above twice the target, halve the lanes. |
| RTT swings over the last 20 seconds by more than the target | Same as a queue. A loss-based competitor that was there first saws its window up and down, so the queue it builds swings even when the true minimum RTT is hidden. |
| Server answers `upload_lanes_busy` or `capacity_busy` | Remove one lane. |
| Calm path for 10 seconds, and the last added lane bought at least a quarter of an average lane's throughput | Add one lane, up to `--max-lanes` (at most 8). |
| Calm path, but 5 to 15 seconds after adding it the last lane still bought nothing (limited by CPU, disk or the server) | Give that lane back and wait longer before probing again. |
| Fewer segments remain than lanes (the end of the file) | Hold: an idle lane says nothing about the path. |
| No RTT available (platforms other than Linux and macOS) | Stay at one connection: resumable, not accelerated. |

Throughput is what the receiver acknowledged: bytes written minus bytes the
kernel still holds unsent or unacknowledged (`SIOCOUTQ` on Linux, the send
buffer count on macOS). Counting written bytes alone would credit a whole
send buffer as delivered the moment it was filled.

A new connection's slow start lifts total throughput for several seconds
before loss settles it down. On the 1% loss link each new lane added about two
lanes' worth for 3 to 6 seconds. So the controller compares medians, accepts
an evident gain early, decides "this lane bought nothing" only from the
seconds after that burst, and takes the baseline for the next lane only from
a period at least 10 seconds old. An earlier rule that used 5-second means
read four real lane gains in one run as plateaus and gave the lanes back.

Every lane is an ordinary TCP connection with the kernel's normal congestion
control. Nothing paces packets, ignores loss or bypasses the kernel. When the
link is full, the transfer falls back to one connection, which is a fair share
by TCP's own rules.

## How the bytes stay exact

1. The CLI hashes the whole file (SHA-256) and creates a **segmented upload
   session**. This is an ordinary [resumable upload ticket](protocols/resumable-uploads.md)
   with `segment_size` set (a multiple of 64 KiB, at most 8 MiB, at most
   4,096 segments; the CLI default is 4 MiB).
2. Each lane reads segment *N* from the file, hashes it and sends it with
   `PATCH .../uploads/{id}` at offset *N × segment_size*. Segments arrive in
   any order. The server stages each one durably, then records it in
   PostgreSQL with its digest in the same transaction as its event.
3. PostgreSQL enforces the shape: each segment must start on a segment
   boundary and be exactly that segment's length. There is one row per
   offset, so segments cannot overlap. At commit, the session's received-byte
   and segment counters must equal the stored segments. The same bytes sent
   again change nothing. Different bytes for a held segment are a conflict,
   never a replacement.
4. `POST .../uploads/{id}/complete` reassembles the segments in order and
   accepts the file only if the whole thing has exactly the expected length
   and SHA-256. Nothing is published before that. A configured intake policy
   still holds the file for checks and release.

If the run is interrupted, the CLI prints the session ID. Run the same
command with `--resume <id>` instead of `--path`: it reads the
`received_ranges` the server holds and sends only the missing segments. A
resume with a different file is refused (`session_describes_other_bytes`),
and so is one after the session [expired](protocols/resumable-uploads.md#when-an-upload-expires)
(`session_aborted`): run the command again with `--path`.

## Running it

```text
freightctl accelerated-upload \
  --url https://files.example.net:8443 --tenant <tenant-uuid> --partner <partner-uuid> \
  --token-file .private/sender.token --ca-file partner-ca.pem \
  --file ./large-export.tar --path /incoming/large-export.tar
```

Options: `--segment-size` (default 4 MiB), `--max-lanes` (1–8, default 8;
the controller decides how many to use), `--timeout` (default 6 h) and
`--progress` (one JSON line per controller tick on stderr). The final JSON
on stdout includes the lane timeline, base RTT, largest queueing delay seen,
retries and the accepted file ID.

## Server protection

A segment on its way holds [a place in the server but no turn](api.md#how-many-requests-at-once),
so slow WAN lanes cannot stop status reads, approvals, sign-in or anybody
else's uploads, however many there are. One credential sends at most 8
segments (or ordinary `PATCH` or tus chunks) at once. A ninth is answered
`503 upload_lanes_busy` with `Retry-After: 1`, and the sender sheds a lane.

The server checks authority, the open session and the segment's exact place
before reading any body byte. It then receives the body (at most 8 MiB) at
network speed, with no lock held, into a private file whose room is reserved
first; up to 256 KiB is received in memory. One short transaction then
checks everything again and adds the segment to its upload.

tus, SFTP and FTPS keep their contiguous-offset contract and refuse segmented
sessions (`tus_requires_contiguous_upload`, and a state error for the
protocol paths). The browser lists segmented sessions and shows their received
bytes, but resumes them only through the CLI, because a browser's HTTP/2
connection would put every lane on one TCP flow.

## Proof

`TestAcceleratedUploadWANBenchmarkLossLatencyCPUAndCompetingTraffic`
(`internal/api`, tags `integration wanbench`) runs the real CLI in a
task-owned Alpine container. The container's only way out is a netem link
with a set delay, random loss, a 100 Mbit/s rate and a bounded queue, with
segmentation offloads off so netem sees 1,500-byte packets. A stock `iperf3`
CUBIC flow to a second container shares the same bottleneck. The client
reaches the listener through a plain `socat` TCP relay container on the same
network, like a WAN client in front of an edge proxy. Without it, Docker
Desktop ended container-to-host TCP inside its own userspace proxy, and one
`iperf3` stream still moved 52.9 Mbit/s at 1% loss: the loss never reached the
sender's congestion control. Through the relay one stream moves 2.7 Mbit/s
and four move 10.3, as real TCP does; the unshaped relay leg carries over
90 Mbit/s. The listener runs on the host with the serve command's timeouts,
real PostgreSQL and real storage. Every run must end in the server's verified
acceptance of the exact 128 MiB payload (32 segments of 4 MiB); the stock
`curl` baseline sends its first 8 MiB in one request, which is what one
request can carry within the 90-second request limit at 1% loss.

The stock flow is judged from the ninth second of its own clock on, with and
without a transfer beside it. A fresh TCP connection races ahead until its
first losses, so those seconds would credit it with a speed that it cannot
keep. On the lossy link it is judged for two minutes by itself, because random
loss makes a short sample a lucky or an unlucky one. For the same reason the
stock `curl` baseline is five requests in a row, not one.

The full run in [F718](qualification/evidence/F718-accelerated-upload-wan.json)
(Docker Desktop on Apple silicon, CUBIC client, 128 MiB) measured:

| Link | Sender | Goodput | Lanes (peak / mean) |
| --- | --- | --- | --- |
| 100 ms, 1% loss, 100 Mbit/s | stock `curl`, one request (8 MiB) | 2.6 Mbit/s | 1 |
| 100 ms, 1% loss, 100 Mbit/s | freightctl held to one lane | 1.9 Mbit/s | 1 / 1.0 |
| 100 ms, 1% loss, 100 Mbit/s | freightctl accelerated | 8.4 Mbit/s | 8 / 5.0 |
| 100 ms, clean, 100 Mbit/s | one lane / accelerated | 56.6 / 56.4 Mbit/s | 1 / 1.0 |
| 100 ms, 20 Mbit/s, CUBIC flow there first | one lane / accelerated | 6.0 / 6.4 Mbit/s | 1 / 1.0 |
| 100 ms, 1% loss, with a CUBIC flow | accelerated | 9.8 Mbit/s | 8 / 5.2 |
| 100 ms, 1% loss, client at half a CPU | accelerated | 9.2 Mbit/s | 8 / 5.6 |

The competing CUBIC flow kept 12.7 Mbit/s beside the accelerated sender and
13.0 beside one lane on the full link, and 1.9 Mbit/s (the same as alone) on
the lossy one. Every run ended with the server accepting exactly its bytes.

## Limits

- This page covers uploads. Downloads use the same controller through
  parallel ranged reads: see [Accelerated download](accelerated-download.md).
- The session ceiling is the upload ticket's 1 GiB. The 100 GiB resumable and
  1 TiB streaming gates remain open.
- Segments are kept as separate staged objects until completion assembles
  the file, so a completed upload temporarily uses twice its size on disk.
- Only Linux and macOS senders read kernel RTT; other platforms send on one
  connection.
- The end of a file is slow on a lossy link: the last segments each ride one
  lane at single-stream speed, and nothing re-sends a slow segment on an idle
  lane. On the 1% loss link the final 4 MiB segments took about 20 seconds.
- Benchmarks so far use emulated links (netem) on one machine. Real
  intercontinental paths, active queue management (fq_codel, CAKE), BBR
  competitors and the licensed GoAnywhere comparison remain unqualified.
