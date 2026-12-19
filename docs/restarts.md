# What a restart does to sessions and transfers

When a freightctl process restarts, is upgraded or loses its database to a
failover, some things carry on, some resume from a recorded point and some
must start again. None of it is seamless: a connection that was open is
closed, and the client notices. What freightctl promises is that nothing it
acknowledged is lost, nothing partial is published, and a retry with the
same key or ticket does not repeat a finished command. This page says, per
surface, which of the three applies; each row links to the page that shows
it.

| Surface | What survives | What the client or operator does |
| --- | --- | --- |
| Browser sign-in | The session: it is kept in PostgreSQL with an absolute lifetime. | Reload; an unexpired session is restored without signing in again ([browser](browser.md)). |
| Browser upload | Every chunk the server committed. | Choose **Resume** under **Saved uploads** and pick the same file; it continues from the committed offset ([browser](browser.md)). |
| HTTPS upload tickets and tus | The ticket and its committed offset, in PostgreSQL. | Continue with the same ticket from the offset the server reports; the storage must be the same one ([resumable uploads](protocols/resumable-uploads.md), [tus checkpoints](protocols/tus-core-checkpoints.md)). |
| HTTPS single-request upload and other commands | Any command that finished. | Send the same request with the same `Idempotency-Key`: a finished one is answered again as it was, an unfinished one runs ([API](api.md)). |
| SFTP | Nothing of the connection; uploads to a resumable ticket path keep their checkpoint. | Reconnect. Continue a ticket upload with `reput` from the stored checkpoint; an ordinary `put` that was cut off was not published, so send it again ([resumable uploads](protocols/resumable-uploads.md), [SFTP](protocols/sftp.md)). |
| FTP and FTPS | Nothing of the control connection; ticket paths keep their checkpoint. | Reconnect. Resume a ticket upload with `REST` (proven with stock lftp); send other uploads again ([resumable uploads](protocols/resumable-uploads.md), [FTPS](ftps.md)). |
| Outbound deliveries | The delivery and its last recorded step. | Nothing at first: another worker picks it up when the stopped worker's lease ends, within 30 seconds. One stopped while publishing becomes `ambiguous` and is reconciled from the receiver, never resent blindly ([upgrades](upgrades.md), [recovering queued work](prepublication-recovery.md)). |
| OFTP2 sending | The delivery. | A resend starts the file from octet 0 under the same delivery; freightctl offers no OFTP restart ([OFTP2 delivery](oftp2-delivery.md)). |
| PeSIT sending | The delivery. | `delivery-reconcile` hands the same transfer over again marked restarted; a server holding part of it may resume from its checkpoint, otherwise it goes whole ([PeSIT delivery](pesit-delivery.md)). |
| Schedules and collections | Every occurrence and its lease. | Nothing: due occurrences start again under the schedule's missed-run rule ([scheduled workflows](scheduled-workflows.md)). |
| Remote agents | The agent's jobs and their leases. | Nothing: when a job's lease passes it is picked up again with a higher fence, and a late report from the old pickup is refused ([agents](agents.md)). |
| PostgreSQL failover | Every committed command. | A command whose commit outcome was lost answers `commit_outcome_unknown_retry_same_key`: retry with the same key ([PostgreSQL failover](postgresql-failover.md)). |

For the clocks that decide when a lease has ended, see [clocks](clocks.md).
