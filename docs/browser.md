# Browser file exchange

The HTTPS service now serves a file workspace at `/`. It supports enrolled-account sign-in, file browsing, bounded upload, pause/reload/resume, intake inspection, required checks, separate release review and native streaming download. These actions use the existing PostgreSQL custody and permission services.

This is a development profile. A clean installer, first-admin/partner onboarding, human identities, SSO (local [two-step sign-in](mfa.md) exists), delegated review, broad browser/platform coverage and independent operator qualification remain required. Real malware detection and the fresh independent signature regression are still open. Local inference stays off.

## Connect an enrolled account

Follow [the development setup](development.md) to initialize task-owned PostgreSQL, enroll the account and start `freightctl serve` with its TLS certificate and custody store. Open its HTTPS origin. Enter the tenant and partner UUIDs and select the protected account credential file. The server establishes a session under exactly that account's current permissions.

Use a dedicated trusted HTTPS hostname for an actual deployment. Browser cookies belong to a host, not a TCP port; unrelated applications on that host are part of its trust boundary. The loopback qualification uses synthetic identities in an isolated browser context and an explicit fixture certificate SPKI pin. It changes no host/browser certificate trust store. Reverse-proxy and production deployment profiles remain unqualified.

The account credential is read into a bounded byte buffer for sign-in, then cleared where the application controls it. No account token, file contents or filename is saved in localStorage, sessionStorage or an application database in the browser. The browser necessarily retains its short-lived session cookie. It is HttpOnly/Secure/SameSite=Strict; JavaScript cannot read it. Browser/HTTP libraries and JavaScript strings make copies the application cannot reliably lock or erase. No RAM-erasure or browser-at-rest certification is claimed.

An account with [two-step sign-in](mfa.md) on is asked for an authentication code after choosing its credential file; the chosen file is kept for that second step only.

**Share links** gives one exact file revision to someone without an account. A link opened in any browser shows a passcode page instead of the workspace; see [share links](shares.md).

**Guest packages** sends a set of exact file revisions to someone without an account, once a colleague you name approves the exact list. The approver reviews and decides in the same tab. A package link opens a passcode page that lists only that package's files; see [guest packages](packages.md).

**Guests** lets an inviter invite someone outside the company into one folder an account manager delegated to them, with list, read and/or write and an expiry, and recover or revoke them. Account managers also delegate folders there. The invitation link opens a passcode page that hands the guest their own credential file once; they then sign in like any account. See [guest accounts](guests.md). Its **Sign-up forms** section publishes a form people use to ask for a guest account, and lists their requests to approve or decline; the sign-up link and each person's request link open their own pages with no sign-in. See [guest sign-up](guest-sign-up.md). Under **Accounts**, managers keep [account templates](account-templates.md) and make accounts from them, one at a time or from an imported list of people, each with its own home folder if the template says so. Account managers set the partner's [branding](branding.md) (name, accent colour, welcome line and logo) under **Accounts**; link pages and the workspace show it.

**Forms** publishes a secure form: a few questions and one file from someone without an account, bound to an approved workflow version you check by its ID. The link is shown once. Its page removes the link from the address bar, checks each answer as you type it in, fingerprints the file in a background worker (files up to 1 GiB in the browser) and sends the exact bytes; the receipt shows the SHA-256 fingerprint of what arrived. The owner sees each submission, starts a workflow a crash left unstarted, downloads every submission as formula-safe CSV and closes the form. See [secure forms](forms.md).

Sessions default to ten minutes. The server flag `--browser-session-seconds` selects an absolute lifetime of 1–600 seconds for a deployment; clients cannot extend it. Reload restores an unexpired session without rereading the account credential. Expiry, sign-out, changed account policy or parent credential changes stop later actions and bounded reads. Sign in again to resume owned work. Login replay retains its original expiry. Signing out revokes the session in PostgreSQL and clears its cookie; it does not delete files or checkpoints.

## Send and resume a file

Choose **Upload file**, select the source and review its absolute virtual destination. The destination is inside the account's mounted workspace, never a host filesystem path. The current UI creates new paths; it refuses an existing file rather than silently replacing a revision.

To find something by name, type at least two characters into **Find by name** above the folder listing. It searches the current folder and everything below it, ignoring upper and lower case, and lists each match with its folder, an **Open folder** button and, where you may read, a download link. Like asking a librarian for every book whose title holds a word, in the rooms you may enter: a match appears only if you could have seen it by opening its own folder, so a search never names a file a listing would hide. `%` and `_` are ordinary characters. Results come 50 at a time with **More results**.

To organize a folder, use **New folder** (an account with `write`) and the selection boxes beside each name (an account with `manage_paths`). A new folder admits only its creator to add files (mode `0750`) unless **Other accounts of this partner may add files here** is ticked (`0770`). Select one item to **Rename…** it, or any number to **Move…** them to another folder (written as a path from the top, such as `/archive`) or **Delete…** them; **Select everything on this page** selects the page. Think of each item as its own signed work order: it names the revision the list showed, so something changed since is refused for that item alone ("It changed since this list was shown") rather than overwritten, a name already taken at the destination is never replaced, and a folder is deleted only when empty. Each item reports its own result, the others continue, and items that were refused stay selected with their current revisions for another try. Moving keeps the very same stored file; deleting removes the name, and the stored file is kept until the partner's [retention policy](retention.md) allows deleting it. `TestFileManagerNativeBrowserMakesRenamesMovesAndDeletes` (build tag `sharebrowser`) drives this in a real sandboxed browser and checks every name, mode and stored file in PostgreSQL.

To send several files at once, open the folder they belong in and drop them on **Upload several files**, or use its **Choose files** button (the keyboard and screen-reader way in; the drop zone is only a convenience). Think of a stack of letters handed over the counter: each one is still checked and stamped on its own. Before reading any byte, the page lists every file with what will happen to it and refuses, with the reason, any file over the server's size limit, with a name the server cannot store (for example `CON`, a trailing dot, a colon or more than 255 bytes), sharing a name with another file in the batch, or beyond the 50 a batch takes. **Upload N files** then sends them one after another, each as its own durable upload: its exact size and SHA-256 are fixed first, its chunks are confirmed by the server, and a progress bar and a spoken status follow it. A file whose name already exists in the folder fails on its own row and is never replaced; the others continue. **Stop** interrupts the current file at once (the server keeps only the chunks it confirmed) and starts no more; that file stays a saved upload you can resume under **Uploads**, and choosing **Upload** again in the same batch continues the same saved uploads instead of starting new ones. If the page itself goes away mid-batch (a reload, a crash, a closed laptop), it remembers nothing, but the server keeps every saved upload: open the same folder and choose or drop the same files again. Each file is hashed first and matched to your own saved upload with the same destination, size and SHA-256, never by name alone. An unfinished one continues from the server's confirmed position ("Continuing its saved upload from byte N"), one that finished before the interruption is reported as uploaded if the folder still holds exactly that file, and the rest start as usual, so no byte the server confirmed is sent twice and no second upload of the same file is started. Dropping a folder is refused; open it and drop its files. `TestBatchUploadNativeBrowserDropsAndChoosesSeveralFiles` (build tag `sharebrowser`) drives this in a real sandboxed Chromium-family browser on real PostgreSQL, including a batch cut in its large file's second chunk by a page reload and chosen again, and checks every accepted file's exact bytes and that each interrupted file has exactly one saved upload storing each byte once.

The client computes SHA-256 in one worker using 1 MiB slices. This is the file's byte fingerprint. It then opens an actor-owned upload ticket fixing destination, length and digest. Each bounded chunk is acknowledged only after the existing durable checkpoint transaction. Progress shows the last server-confirmed offset, not bytes merely sent over the network.

**A file larger than the server accepts** is refused before its fingerprint is computed or a byte is sent. The session carries the deployment's largest file size (`max_file_bytes`), so the alert names both sizes, for example "This file is 33.0 MiB (34,603,008 bytes), but this server accepts files up to 32.0 MiB (33,554,432 bytes)". It then gives the two ways forward: choose a smaller file, or ask an administrator to raise the limit. No upload ticket is created.

**Pause upload** cancels the current request. The server might already have committed that chunk. After reconnect/reload, find the ticket in **Saved uploads**, select **Resume**, and choose the original complete file. The client verifies its full length/fingerprint, obtains current server progress and sends only the missing suffix. Another file cannot replace the ticket's source. Another account, including a same-partner administrator, cannot list or resume its private ticket.

Saved-upload listing is keyset-paginated, at most 100 records per request. It filters actor, current mount and authority revision. A separate boolean reports whether older open jobs need access-policy review without revealing paths under an old mount. Current UI pages use 50 records. **Stop upload** marks an open ticket aborted; retained pieces remain charged and are not automatically deleted. Cleanup, governed rebind, batch upload and larger estate qualification remain work.

Completion means the server verified and durably accepted the exact full bytes. The receipt distinguishes integrity-only acceptance from held intake. It does not establish malware clearance, dispatch, recipient consumption or business acknowledgment. A completed ticket retains its original acceptance meaning after later policy changes or release.

## Prepare and inspect a transfer-client ticket

To prepare a file for an enrolled SFTP or FTPS client, open **Uploads**, choose the original file and its destination, then select **Prepare transfer ticket**. The browser computes its full SHA-256 and saves the expected size and destination without sending file bytes. The saved details show the ticket's exact **SFTP transfer path** and **FTPS transfer path**. Use your verified server identity and enrolled account in the transfer client; FTPS requires binary mode. These paths identify a private receiving job, not a published file.

Select **Refresh upload status** to read the receiver's committed offset. After a server crash, send the suffix starting at that recorded offset; bytes sent after it may need to be sent again. Reloading the page discovers the same actor-owned ticket under **Saved uploads**. Another account cannot inspect it merely because that account administers the same partner.

If the final transfer reply was lost, refresh or reload and inspect the saved acceptance record, its **Accepted file ID**, digest and acceptance boundary before sending again. A full progress bar without completed acceptance is insufficient. A held file still needs its required checks and separate reviewed release; **Inspect intake check** uses the ordinary intake controls. This read recovers the committed file identity and acceptance state; it does not invent a transport reply or prove downstream business delivery. See [the shared ticket profile](protocols/resumable-uploads.md).

The selected browser/FTPS journey passes on actual native Linux x86 Chrome in [F067](qualification/evidence/F067-ftps-browser-tickets.json): both listener modes, real server kills, reload/foreign-authority/receipt recovery, reviewed release replay and independently reopened bytes. The original stock/CLI/browser profile also passes. Broader browser/platform, independent operator and whole-journey qualification remain open.

## Inspect and release held revisions

**Intake checks** shows this account's held revisions and current result. A required detached signature can be attached as a bounded public sidecar (at most 32 KiB). Private signing keys remain with their owner. The existing signature parser rejects unsupported/private/mixed packets and binds the artifact to the exact source, policy and check revision. Fresh positive independent signature qualification for the current candidate remains open because the offline peer cannot start; the UI does not relax the age policy.

**Run required checks** invokes the ordinary bounded check service. Signature, selected scanner and CSV rules execute in their required order. A missing/unverified scanner fails the check; rejected or failed bytes remain held. The UI cannot override the scanner, choose another signer, force a clean result or bypass an attempt limit. Operational scanner enrollment remains a separate administrator CLI operation using protected local references.

A passing check remains held. **Review release** opens a separate dialog with source SHA-256, policy SHA-256, report SHA-256 and expected check revision. **Release file** submits precisely that decision. The server rechecks current access, revisions, policy, proof expiry and actual bytes in its normal transaction. A stale decision fails. Normal path permissions and current intake policy still govern later downloads.

Downloads stream through the browser's native download manager, with the authorized virtual basename as the suggested filename. Payloads do not become an in-memory JavaScript Blob. The server validates exact storage bytes and rechecks current authority/release before bounded reads. A pre-stream refusal provides a readable browser page; ordinary API clients keep machine-readable JSON. Already-delivered bytes cannot be recalled.

## Build and local verification

The runtime server needs the committed embedded assets; it does not fetch a CDN or run Node. Frontend development uses exact versions in `web/package-lock.json`. Runtime dependency notices are retained in `web/THIRD_PARTY_NOTICES.txt` and the embedded notice asset. Core distribution still requires the owner's final licensing approval.

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web run typecheck
npm --prefix web run build
npm --prefix web run check-built
PLAYWRIGHT_BROWSERS_PATH="$PWD/.cache/freightctl-playwright" node web/node_modules/playwright/cli.js install chromium --only-shell
python3 scripts/qualify-browser.py
```

Run from the root on local main. `check-built` rebuilds in memory and compares every artifact. Go tests also verify embedded output/source hashes. Browser acquisition is explicit and uses the task cache. The native journey uses one headless browser at a time, real loopback PostgreSQL, actual storage, and stock curl as an independent byte observer. It covers pause/reload, process restart, wrong-source refusal, CSV checking, exact release, native download, private actor/tenant views, expiry and selected accessibility scans. It retains protected raw outputs and safe references. It does not close the complete clean-install/business-file journeys or substitute for all required security, adoption, platform, performance and release gates.

| Operational bound | Current profile |
| --- | --- |
| Active browser sessions | Eight per actor; original-key replay creates no new session. |
| Session expiry | 1–600 seconds, selected by server configuration; no silent renewal. |
| Distinct logout receipts | Sixteen per session; identical-key replay adds no new event. |
| Client file buffering | One 1 MiB hash slice and one bounded transfer chunk at a time; native download streaming. Actual browser/OS overhead is separate. |
| JSON response | At most 256 KiB in the client. |
| Chunk/file/ticket bounds | Server [upload-ticket profile](protocols/resumable-uploads.md) and custody configuration remain authoritative. |
| Processing deadline | Normal check budget, at most 60 seconds; separate bounded HTTP wait. |

These protect a development deployment; they are not commercial limits or benchmark results. Fair scheduling, retention, recovery/rebind and production capacity remain required.
