# freightctl status

Updated 2026-12-26. Owner decision S009 resumes the full [GOAL.md](GOAL.md)
from actual local main `9d823e64385ff28e3abac6fec6251288d9b35b4f`. All 83 whole
parity rows, twelve full journeys and AX01–AX08 remain open. Assisted deployment,
independent adoption and enterprise readiness remain separately unqualified.

[F1103](docs/qualification/evidence/F1103-ssh-key-management.json) lets partners
and account managers [register and remove SFTP keys](docs/ssh-keys.md) in the
browser, over HTTPS and from the CLI. A retry recovers the original receipt
without bringing back a removed key (D257). Local OpenSSH, browser, schema
upgrade and metadata restore passed. Native CI and queued outbound rotation
remain open.

[F1102](docs/qualification/evidence/F1102-licences-in-every-copy.json) lets every
copy of the program and the container image carry its [license](docs/license.md) and
those of the 28 libraries in it: `freightctl licenses`.

[F1101](docs/qualification/evidence/F1101-one-worker-for-the-calendars.json) adds
[`freightctl worker`](docs/worker.md), one process that does everything that is due in
a workspace: it follows everybody's schedules, fetches what partners put out, and
sends. Until now each schedule needed a process of its own with the credential of the
person who had approved it. The [evaluation deployment](docs/containers.md) starts one
by itself.

[F1100](docs/qualification/evidence/F1100-patient-collections.json) makes fetching
as patient as sending: a [collection](docs/collection-workflows.md) waits for about a
day while a partner's server is away, and a [scheduled
one](docs/scheduled-collections.md) keeps looking until its window closes (D256).
Until now it gave up after four minutes, or at the first look that failed.

[F1099](docs/qualification/evidence/F1099-one-worker-for-everybody.json) lets one
worker send what everybody in a workspace has approved, with an account that may do
nothing else ([in the owner's place](docs/delivery-worker.md#in-the-owners-place)).
Until now each person who approves needed a worker process of their own, and people
who sign in through an identity provider could have none.

[F1098](docs/qualification/evidence/F1098-workflows-over-every-storage.json) lets
workflows send to S3, Azure Blob Storage, Google Cloud Storage, SharePoint, SMB
servers, WebDAV and NATS JetStream, by hand, by the calendar or with files that
they collected before ([kinds of steps](docs/workflows.md)). Until now they knew
SFTP and FTPS only.

[F1097](docs/qualification/evidence/F1097-every-server-by-name.json) lets
deliveries of every kind name their server (D254). PostgreSQL still refused
names for S3, Azure, Google Cloud Storage, SharePoint, SMB, AS4, OFTP2 and
PeSIT, so nothing could go to Amazon, Microsoft or Google.

[F1096](docs/qualification/evidence/F1096-interrupted-uploads.json) lets an
upload that broke off go on where it stopped, and leaves no half file with the
partner ([how](docs/delivery-worker.md#when-the-line-breaks-in-the-middle-of-a-file),
D253). Until now each attempt began with the first byte, and over FTPS and
WebDAV a break during the upload left the outcome uncertain.

[F1095](docs/qualification/evidence/F1095-several-at-once.json) lets a delivery
worker send several files at once, with one hand always free for the other
partners ([who comes
first](docs/delivery-worker.md#several-files-at-once-and-who-comes-first)).
Looking up uncertain outcomes and collecting files now have the time that
large files need on slow lines, too.

[F1094](docs/qualification/evidence/F1094-large-files.json) lets large files
reach partners who are far away or on slow lines ([large
files](docs/delivery-worker.md#large-files-and-partners-far-away), D252).
Until now nothing above about 8 MB could cross an ocean, because the sender
waited for the answer to every 32 KiB and had 90 seconds for all of it.

[F1093](docs/qualification/evidence/F1093-patient-deliveries.json) keeps
trying a delivery for about a day while the partner's server is away, instead
of three minutes, and lets its owner try again at once (D251). A
[delivery worker](docs/delivery-worker.md) sends whatever an account has
approved, one partner in turn after the other.

[F1092](docs/qualification/evidence/F1092-network-rules.json) lets freightctl
reach real partner servers, by IP address or DNS name, and lets the operator
decide which networks they may be in ([where freightctl may
connect](docs/networks.md), D250). Until now SFTP and FTPS reached only this
machine. GitHub confirms the fixes D246, D247 and D248.

Owner decision S010 gives freightctl a license: the source-available
[Business Source License 1.1](LICENSE), free for production use, with each
version converting to MPL-2.0 four years after it is published ([in plain
words](docs/license.md)). Its exact wording waits for the owner's reading
before it is pushed.

[F1091](docs/qualification/evidence/F1091-keycloak-reference-age.json) finds why
a required one-time code from Keycloak sometimes counted for nothing: our
guide left out how long Keycloak must remember it (D249). The log now names
what a provider confirmed when a sign-in is refused.

[F1090](docs/qualification/evidence/F1090-link-grace.json) lets account
managers set how many days after somebody's sign-in through an identity
provider their share links, packages, forms, invitations and guests keep
working ([links that outlast a sign-in](docs/link-grace.md)). Until now they
stopped with the sign-in, by default after 15 minutes.

[F1089](docs/qualification/evidence/F1089-edge-folder-mode.json) keeps the
gateway edge's folder private (0700) whichever Docker version built the image
(D248). GitHub confirms the fixes D243, D244 and D245.

[F1088](docs/qualification/evidence/F1088-slow-line-measurement.json) gives the
slow-line download test, the last one without a place, its step on GitHub,
and measures the stock programs in both slow-line tests as long as freightctl.

[F1087](docs/qualification/evidence/F1087-room-and-full-storage-answers.json)
takes a small file over OFTP2, PeSIT and AS4 whenever it fits, instead of
asking for the room of the largest one (D246), and lets SCP and SFTP name a
full storage (D247). The full-disk tests now run on Linux too.

[F1086](docs/qualification/evidence/F1086-gateway-session-counts.json) makes the
edge gateway's own numbers agree: a finished session is no longer counted as
still crossing for a moment (D245).

[F1085](docs/qualification/evidence/F1085-docker-tests-and-sealed-script-umask.json)
runs approved scripts on Linux under umask 077 (D244) and gives six more tests
a place on GitHub: sealed scripts, a full database disk, a stock SFTPGo
estate, the container deployment and the restore drill.

[F1084](docs/qualification/evidence/F1084-optional-smime-type.json)
receives AS1, AS2 and AS3 messages without the optional `smime-type` label
(D243). OpenSSL 3.0 leaves it off, so partners on Ubuntu 24.04 were refused.
AS1 sending now has a place on GitHub too. GitHub's hosts confirmed F1081 and
D242.

[F1083](docs/qualification/evidence/F1083-partner-and-sign-in-tests-on-linux.json)
names 12 more tests in the workflows: AS4, OFTP2 and every sign-in through a
directory or an identity provider. Three of them had an outdated expectation
that nobody could notice. 9 tests with stock peers are left.

[F1082](docs/qualification/evidence/F1082-every-test-runs.json)
runs 35 browser, mail and partner tests on GitHub that no workflow named, and adds
a check that names every test that nothing runs. The 23 that
remain stand there with their reasons.

[F1081](docs/qualification/evidence/F1081-looking-holds-nobody-up.json)
lets everybody look at approval policies, proposals and reviews without
holding up a delivery or a received message, and shows a saved storage limit
at once (D242). GitHub's hosts confirmed F1080 below.

[F1080](docs/qualification/evidence/F1080-account-change-fails-nobody.json)
repairs D241: a request, or a message a partner sends, could fail with a vague
503 because somebody changed an account or opened a list of reviews in the same
moment. It now waits up to 2 seconds.

[F1079](docs/qualification/evidence/F1079-storage-rule-for-every-partner.json)
lets a tenant administrator limit all partners at once with one rule, which a
partner's own limit replaces (migration 205). GitHub's hosts confirmed F1078
below.

[F1078](docs/qualification/evidence/F1078-estate-storage-limits.json)
moves what each partner may store with the estate to another installation.
GitHub's hosts confirmed F1077 below, except that a check there still expected
the old number of alert rules; that is corrected.

[F1077](docs/qualification/evidence/F1077-storage-warning.json)
warns in Attention, by mail and by alert once a tenant or one of its partners
has used 80 percent of what it may store (migration 204). GitHub's hosts
confirmed F1076 below.

[F1076](docs/qualification/evidence/F1076-storage-limit-of-one-partner.json)
lets a tenant administrator see what each partner stores and limit a single
one, in the browser, over HTTPS and on the command line (migration 203).
GitHub's hosts confirmed the two repairs below.

[F1075](docs/qualification/evidence/F1075-storage-limit-of-one-tenant.json)
adds `storage-limit`, which gives a single tenant a storage limit of its own,
larger or smaller than everybody's, and repairs a security check of two
internal database roles that could not fail (D240, migration 202).

[F1074](docs/qualification/evidence/F1074-sftp-session-end.json)
makes a cut-off SFTP session wait for its last reply before its channel
closes (D239). GitHub's hosts confirmed the form repair below.

[F1073](docs/qualification/evidence/F1073-form-requests-at-once.json)
stops a form from reporting a failure to someone who clicks twice although
the file was stored (D238).

[F1072](docs/qualification/evidence/F1072-expiry-search-any-index.json)
repairs the search for expired files again: on GitHub's hosts it still met the
time limit with 30,000 files (D237). GitHub's hosts confirmed the repair.

[F1071](docs/qualification/evidence/F1071-refused-files-expire.json)
lets a retention policy delete files that failed their check sooner than
others (migration 201).

[F1070](docs/qualification/evidence/F1070-retention-by-itself.json)
adds `retention-worker`, which deletes expired files by itself, and repairs
the sweep: with 20,000 files nothing ever expired (D235), and interrupted
deletions were never finished (D236).

[F1069](docs/qualification/evidence/F1069-clients-behind-the-gateway.json)
lets every server know the clients behind the gateway by their own addresses
(`--proxy-from`), so that a few slow ones no longer shut out the rest.

[F1068](docs/qualification/evidence/F1068-storage-per-tenant.json)
adds `--tenant-storage-percent`, so that one tenant cannot fill the storage
all tenants share, and `storage-tenants`, which lists what each holds.

[F1067](docs/qualification/evidence/F1067-windows-finished-uploads.json)
lets a Windows server finish uploads (D234). A Windows host confirmed it.

[F1066](docs/qualification/evidence/F1066-windows-references.json)
lets PostgreSQL store Windows paths for a mail password and a clamd socket
(D233, migration 199).

[F1065](docs/qualification/evidence/F1065-windows-second-handles.json)
repairs uploads, agents and `sync` on Windows (D232), and tests that hung or
failed on GitHub. A Windows host confirmed it.

[F1064](docs/qualification/evidence/F1064-storage-that-was-moved.json)
stops a server from storing files in a directory that was moved away under it
(D231).

[F1063](docs/qualification/evidence/F1063-large-folder-trees.json)
lets a partner keep a million files without slowing its uploads (D230). They
took nine seconds each before, since every new file counted all others.

[F1062](docs/qualification/evidence/F1062-agent-clock-and-linux-tests.json)
lets an agent check in although its host's clock is ahead (D229), and repairs
three tests for GitHub's Linux hosts.

[F1061](docs/qualification/evidence/F1061-retention-sees-every-check.json)
repairs retention, which F1059 had broken before it was pushed (D228).

[F1060](docs/qualification/evidence/F1060-form-files-in-pieces.json)
lets a large file sent through a form link go in pieces and continue after a
broken line or a closed page. Its sender has a day instead of an hour.

[F1059](docs/qualification/evidence/F1059-held-files-of-all-accounts.json)
lets whoever manages intake check and release every account's held files, by
hand or with `check-worker`, and stops refused files from closing an account
for good (D227).

[F1058](docs/qualification/evidence/F1058-fewer-trips-per-transaction.json)
asks PostgreSQL the same questions in fewer trips (D226). Downloads became two
to three times faster on the same busy machine; every check and its order
stayed.

[F1057](docs/qualification/evidence/F1057-ftps-waits-for-its-own-answer.json)
stops the FTPS server from ending a session while it is still working on that
client's transfer (D225).

[F1056](docs/qualification/evidence/F1056-files-stored-side-by-side.json)
removes the lock that made all tenants store one file at a time (D224), and
with it a case where an AS2 receipt that had arrived was not kept. The storage
check needs no lock either.

[F1055](docs/qualification/evidence/F1055-a-store-holds-a-million-files.json)
removes a wall for the whole server (D223): at 10,000 stored objects, all
tenants together, every upload was refused. The store now keeps a tally and
takes a million objects by default. Uploads beside a million files, the
recount after a restart and a storage check of a million files were measured
on the built server.

[F1054](docs/qualification/evidence/F1054-forms-with-held-files.json)
makes secure forms work where new files are held for checks (D221): until now
every submission there failed. It also ends a way to strand a submission for
good, in any workspace, by stopping at the wrong moment (D222). A release now
starts the form's workflow by itself.

[F1053](docs/qualification/evidence/F1053-partner-receivers-fair-shares.json)
does the same for the AS2, AS3, AS4, OFTP2, PeSIT and mail receivers (D220),
which two silent callers could close to all partners. Callers prove who they
are within 20 seconds, and a message holds only the memory of what arrived.

[F1052](docs/qualification/evidence/F1052-sftp-ftps-fair-shares.json)
shares SFTP and FTPS out between addresses, accounts and tenants (D219). Two
slow uploads of one account used to make everybody else's fail, and sixteen
silent connections closed the server. Stock OpenSSH and curl runs pass.

[F1051](docs/qualification/evidence/F1051-slow-servers-leave-turns-free.json)
does the same for slow servers (D218): a silent mail relay, directory or
identity provider no longer keeps everybody else waiting, and deliveries,
scans and long reads have small pools of their own.

[F1050](docs/qualification/evidence/F1050-slow-clients-take-places-not-turns.json)
fixes a more serious defect (D217): eight connections that each sent one byte
and stopped, from anyone and without an account, took the whole HTTPS server
down, health check included. A request now has a turn only while the server
works for it. Beside 40 slow clients of each kind everybody else is served.

[F1049](docs/qualification/evidence/F1049-slow-senders-hold-up-nobody.json)
fixes a defect that crossed tenants (D216): while one sender's bytes arrived,
everybody else's uploads waited, and an anonymous person with a form link was
enough to cause it. Uploads now reserve their room first and hold no lock
while they arrive. Stock curl, OpenSSH and NFS runs pass; native CI is owed.

[F1048](docs/qualification/evidence/F1048-upload-tickets-expire.json)
makes an unfinished upload expire after 7 days (a server setting), so an
abandoned one no longer holds its place and pieces for ever; every client is
told plainly. Upgrading a real store with a paused upload caught, and now
passes, a migration fault that fresh databases never showed.

[F1047](docs/qualification/evidence/F1047-finished-uploads-give-back-their-pieces.json)
removes an upload's pieces once it ends. They used to stay for ever, so
every resumable upload stored its bytes twice and about ten 1 GiB uploads
would have stopped the server from accepting files. Upgrading an existing
store and stock curl and OpenSSH clients pass.

[F1046](docs/qualification/evidence/F1046-ci-security-checks-run-again.json)
gets three security checks in CI running again. A stale route list had
skipped the whole PostgreSQL suite, which holds the tenant-isolation tests,
and the check that a restored backup keeps every access rule refused every
current database (D214, D215). Both pass locally; their native CI run is owed.

[F1045](docs/qualification/evidence/F1045-native-audit-history-browser.json)
drives the served audit-history screen in sandboxed Chromium over real
HTTPS and PostgreSQL. An ordinary reader has no history tab; a root
auditor explicitly searches, pages three exact events, and sees no
private payload. Two accessibility checks and ordinary/race runs pass.
Browser CI is added but has not run on this source. The owner then
paused the goal, so no push followed.

[F1044](docs/qualification/evidence/F1044-native-audit-history-cli.json)
proves the built audit-history CLI on fresh PostgreSQL. It pages five
events without duplicates or private payloads, makes no journal writes,
and denies an ordinary reader, another tenant and a changed-filter cursor.
Ordinary and race runs pass. Native Linux CI is added but has not run on
this source; served browser/operator, independent operator and whole
O-HISTORY/J06 qualification remain due.

[F1043](docs/qualification/evidence/F1043-audit-history-postgresql-runtime.json)
replays the unchanged audit-history service and HTTPS contracts on fresh
PostgreSQL. Six same-time events page without skips; changed filters or
identity cannot reuse a cursor; private payloads stay out of responses.
A confined or revoked reader is denied, and searches make no writes.
Ordinary and race runs pass. Native CLI/browser, independent operator and
whole O-HISTORY/J06 qualification remain due.

[F1042](docs/qualification/evidence/F1042-stock-curl-collection-overwrite.json)
adds a real stock curl WebDAV collection overwrite journey for full COPY,
shallow COPY and MOVE. Exact source and destination revisions gate each
command; the whole old target disappears without a merge, while old file
custody and the original private receipt remain. The first shallow test
assertion incorrectly expected a copied child and is retained; corrected
ordinary and race runs pass. Native Linux and full C-WEBDAV/J02 proof remain due.

[F1041](docs/qualification/evidence/F1041-native-held-recipient-revocation.json)
extends that native held journey through a second notice for the released
revision. B sees it in a live stock MCP session; removing B's read grant
then blocks the same session and HTTPS byte retrieval. A's receipt keeps
retrieval and receiver persistence unknown, and another daemon restart
preserves denial. Ordinary and race runs pass. Full AX-J01 and native CI
remain due.

[F1040](docs/qualification/evidence/F1040-native-held-agent-release-recovery.json)
extends held-byte proof to the actual executable. A's accepted revision
stays held after a daemon kill; a passing CSV check remains insufficient
after a second kill. An exact release survives a third kill, and A's
original stock MCP offer key lets B discover and retrieve the exact bytes
with stock curl. Ordinary and race journeys pass on real PostgreSQL and
verified loopback TLS. Power-loss, multi-host and full AX-J01 proof remain due.

[F1039](docs/qualification/evidence/F1039-held-exchange-scope-isolation.json)
extends that held/released journey with a third authenticated participant.
Its stock MCP and HTTPS reads cannot disclose B's released exchange or
bytes. B's own credential cannot open MCP under another tenant or partner.
The focused ordinary and race tests pass; wrong-scope HTTPS retrieval and
the full AX-J01 matrix remain due.

[F1038](docs/qualification/evidence/F1038-stock-mcp-held-artifact-release.json)
proves the held-byte gate with real PostgreSQL, custody storage, verified
HTTPS and separately authenticated stock MCP agents. A CSV check alone, or a
wrong-digest release, cannot publish A's held revision. Its exact release
permits the original keyed offer and B's exact-byte retrieval; a second
same-content held revision stays unavailable. The focused ordinary and race
integration tests pass. Native CI and the complete AX-J01 profile remain due.

[F1037](docs/qualification/evidence/F1037-native-agent-notice-revocation.json)
adds a second offer to the native two-agent journey. B sees the exact
pending revision through its stock MCP session; an operator then removes
B's read authority before byte retrieval. That same session and HTTPS
refuse access, while A's receipt reports unavailable with retrieval still
unknown. The full CLI and estate journey passed ordinarily and on an
unchanged race replay. One earlier race run reached the parent test's
existing deadline in a later CLI check; native CI remains due.

[F1036](docs/qualification/evidence/F1036-native-interrupted-agent-upload.json)
adds a real incomplete upload to the two-agent process journey. A pinned
TLS client sends half the promised body; the daemon remains pending and is
killed. PostgreSQL shows no accepted file or delivery intent after restart.
The same key then accepts the complete 25 bytes once. The full CLI, MCP,
stock curl and estate journey passes locally with race detection. Native CI,
power-loss recovery and the full AX-J01 profile remain due.

[F1035](docs/qualification/evidence/F1035-native-two-agent-reply.json)
extends the real executable exchange through a separate reply. After A's
offer recovery and B's revocation, an operator grants B send authority and
registers the reverse endpoint. B cannot reuse A's source; it uploads new
bytes and offers them through stock MCP. A discovers the reply through its
own MCP session, and HTTPS plus stock curl match the accepted bytes. The
complete CLI, process and estate journey passes locally with race detection.
Native CI and the full AX-J01 matrix remain due.

[F1034](docs/qualification/evidence/F1034-native-as2-certless-receipt-regression.json)
corrects the stock OpenSSL receipt test's stale certificate-free assertion
after F1028. The pinned verifier accepts that signed CMS and refuses a
changed report without output. The exact native AS2 CI command now passes
locally with race detection under OpenSSL 3; the receipt test also passes
under OpenSSL 4. The original Linux jobs remain red and need terminal log
inspection and native replay.

[F1033](docs/qualification/evidence/F1033-native-mcp-exchange-process-recovery.json)
extends the real executable exchange journey across stock MCP. After a
committed HTTPS offer reply is lost and the daemon is killed, agent A's
MCP retry recovers the original keyed receipt and agent B's MCP session
discovers the same offer. HTTPS and stock curl agree on the original
receipt and 25 bytes; three process kills preserve one offer and current
revocation. The full CLI, estate and restore journey passes locally with
race detection. Native CI and the complete AX-J01 profile remain due.

[F1032](docs/qualification/evidence/F1032-native-as2-tls-proof-boundary.json)
repairs the new macOS architecture failure: the native AS2 slow-sender
test now opens its pinned loopback TLS connection through internal/crypto.
The exact import guard, focused TLS refusals and original receiver journey
pass locally with race detection and real PostgreSQL. The original CI
job remains red; its separate route-index mismatch is deferred under S003.

[F1031](docs/qualification/evidence/F1031-as2-pkcs1-key-transport-refusal-regression.json)
adds a native stock OpenSSL regression for F1030's wrong key transport.
OpenSSL opens the exact signed CBC message using RSA PKCS#1 v1.5;
freightctl publishes nothing under its explicit RSA-OAEP-SHA256 route.
The full focused test passes with race detection, and the AS2 guide now
states how the offline opener selects the CBC profile.

[F1030](docs/qualification/evidence/F1030-stock-openas2-sender-key-transport.json)
captures one unmodified OpenAS2 4.16.0 sender after its copied partnership
selected AES-256-CBC and SHA-256 signing. Stock OpenSSL decrypted the exact
wire, verified its signature and recovered the 40-byte file. Its CMS key
transport was RSA PKCS#1 v1.5; freightctl correctly refused it before
plaintext under the approved RSA-OAEP-SHA256 inbound profile. This tested
sender configuration does not qualify a full inbound exchange. The two
bounded task containers, network and Go cache were removed.

[F1029](docs/qualification/evidence/F1029-stock-openas2-async-duplicate-contract.json)
tests the same stock OpenAS2 4.16.0 profile with a separate asynchronous
receipt callback on an isolated task network. Two exact encrypted requests
returned ordinary HTTP acknowledgments and produced two different positive
signed MDNs, both verified by freightctl, and two identical inbox files.
The asynchronous mode also fails the exact-replay receiver contract in this
tested profile. Its bounded containers, network and Go cache were removed.

[F1028](docs/qualification/evidence/F1028-stock-openas2-receipt-and-duplicate-contract.json)
tests an exact encrypted request twice against the stock OpenAS2 4.16.0
receiver with current RSA-3072 AS2 certificates and verified TLS. Both
positive signed MDNs now pass freightctl's pinned verifier: OpenAS2 omits the
certificate from its streaming CMS, so the verifier resolves that signer
only from the configured pin while checking the signer ID and signature.
The retry produced a different signed MDN and a second identical inbox file.
This tested receiver profile cannot meet the outbound exact-replay contract.
The task container and network were removed after capture; native CI and a
contract-capable independent receiver remain due.

[F1027](docs/qualification/evidence/F1027-native-cli-exchange-process-recovery.json)
executes the existing F121 process-recovery profile locally. The actual
freightctl executable survived three selected process kills across accepted
custody, a lost committed offer response and recipient revocation; stock curl
verified exact bytes, and PostgreSQL kept one original offer and receipt.
The complete CLI journey, including estate export and restore, passed with
Go race detection after its stock XLSX fixture directory was supplied.
Native CI and multi-host recovery remain due.

[F1026](docs/qualification/evidence/F1026-as2-slow-sender-admission.json)
proves the native AS2 listener's two-slot admission limit with real TLS and
PostgreSQL. Two senders leave bodies incomplete; a stock OpenSSL client gets
an unsigned busy response within 26 ms. Closing those connections leaves no
receipt and restores an exact signed retry. The full receiver journey passes
locally with Go race detection; native Linux replay and the wider AS2 bounds
remain due.

[F1025](docs/qualification/evidence/F1025-as2-concurrent-conflicting-ciphertext.json)
extends the native AS2 receiver journey with two valid encrypted requests
that race under one Message-ID but have different ciphertext. One gets the
stock OpenSSL-verified signed receipt and a held file; the other gets 409
without that receipt. Retries preserve both outcomes, with one new PostgreSQL
file and receipt. The original journey passes locally with Go race detection.
The prior push's Windows job is still running, so native CI remains due.

[F1024](docs/qualification/evidence/F1024-mcp-recipient-revoked-after-notice.json)
extends the stock MCP two-agent exchange. B sees a new offer through its
live tool session; an operator revokes B before byte retrieval. The same
session cannot list or inspect the offer, its HTTPS download returns 401,
and A's receipt says unavailable with retrieval still unknown. The full
journey passes locally with real PostgreSQL, TLS, stock MCP and Go race
detection. A focused native Linux CI step is pending the previous push.

[F1023](docs/qualification/evidence/F1023-current-metadata-ci-profile.json)
repairs the current migration profile behind the last pushed core security
workflow's qualification-refusal failure. A fresh PostgreSQL database has
190 migrations, 155 tables and 154 tables with forced row security; the
runtime role cannot bypass it. The stale profile said 87/90/89. The original
failed suite now passes 76 local refusal tests and the historical schema-87
case remains explicit. The original GitHub run stays failed; native replay
waits for the previous push's Windows job to finish.

[F1022](docs/qualification/evidence/F1022-stock-as2-duplicate-contract.json)
tests an exact encrypted AS2 request twice against an isolated, unmodified
stock Mendelson b69 receiver. The first request produced a signed positive
receipt and one inbox file. The identical retry kept one file but returned a
different signed processing error, so this tested receiver profile cannot
provide the original receipt required by the outbound replay contract. The
receipt-signing fixture certificate was expired; signature integrity was
checked without time validation, and current-certificate interoperability
remains open. The task container and network were removed after capture.

[F1021](docs/qualification/evidence/F1021-native-browser-as2-replay.json)
adds a native Chromium walk of the contracted AS2 retry. The owner inspects
the exact ambiguous delivery and confirms its replay contract; after the
browser loses the success reply, it retries with the same key and displays
the queued state. The worker sends the original sealed request once under a
new fence and receives the first contact's saved signed receipt. The local
browser, PostgreSQL, receiver and accessibility checks pass. Native CI,
stock AS2 application retry and independent use remain due.

[F1020](docs/qualification/evidence/F1020-as2-replay-across-surfaces.json)
opens the existing contracted AS2 replay decision to HTTPS, a scoped MCP
agent and the browser's reviewed delivery control. A stock MCP client queues
one retry after a lost signed reply; HTTPS and CLI recover the same keyed
receipt, and the worker makes one fenced resend of the sealed request to the
receiver fixture, which returns its original signed receipt. An uncontracted
reply is refused. The original 14-case AS2 journey passes locally. Native
browser replay, stock AS2 application interoperability and CI remain due;
the previous push's Windows job is still running, so this work is local.

[F1019](docs/qualification/evidence/F1019-agent-outbound-delivery-decisions.json)
adds agent tools to queue, cancel or release an exact outbound delivery under
the same current authority, revision and idempotency receipt as HTTPS and CLI.
The stock MCP client and real PostgreSQL prove each decision, cross-surface
replay and refusal of a limited caller. Approval and release only queue work;
the worker still checks dispatch approval before contacting a receiver.
Native CI and independent operation remain due.

[F1018](docs/qualification/evidence/F1018-j04-share-download-resume.json)
extends the full J04 browser walk: after the guest's upload resumes, the
outside recipient's share response stops at 1 MiB. Chromium requests the
remaining range and saves the exact file. PostgreSQL records one completed
retrieval with one resume and one counted download. The local walk passes;
native CI, independent adoption and large-file targets remain due.

[F1017](docs/qualification/evidence/F1017-browser-reinvite-mail-retry.json)
proves the browser's retry after a stock mail relay keeps a re-invitation but
loses its success reply. The same guest stays pending, both withdrawn links
refuse redemption, and a fresh third email activates the guest. Local
PostgreSQL and native browser race checks pass. The new Linux CI step and
independent adoption remain due.

[F1016](docs/qualification/evidence/F1016-pending-guest-reinvitation.json)
lets an inviter replace a lost link for a guest who has not accepted yet.
PostgreSQL keeps the guest account and its limits, withdraws the old link,
and issues a fresh one. The browser, HTTPS, CLI, stock mail relay and stock
curl journeys pass locally; a failed re-invite email leaves that guest
pending. Native CI and independent adoption remain due.

[F1015](docs/qualification/evidence/F1015-j04-partial-chunk-server-crash.json)
strengthens J04's server crash walk: a separate HTTPS request sends 256 KiB
of the guest's next 1 MiB chunk before the server process is killed. The new
process still reports only the first complete checkpoint; the guest sends
the missing chunks and finishes the share, retrieval, recall and revocation
walk. Native Linux CI, the 100 GiB target and independent adoption remain
due.

[F1014](docs/qualification/evidence/F1014-j04-guest-server-crash.json)
kills a separate HTTPS server process with the guest's next upload chunk
pending. A new server PID uses the same PostgreSQL and custody; the guest
signs in, reads the saved ticket and sends the missing chunks. The full J04
share, retrieval, recall and revocation walk and both earlier variants pass
locally. Native Linux CI and partial-chunk server death remain due.

[F1013](docs/qualification/evidence/F1013-j04-guest-browser-crash.json)
walks J04 again after killing the real browser process during the guest's
upload. A fresh process signs in, reads the saved upload ticket from
PostgreSQL and sends the missing chunks of the same 24 MiB file. The
original reload walk and the new crash walk both passed through sharing,
retrieval, recall and revocation. Native Linux CI and a server-crash walk
remain due.

[F1012](docs/qualification/evidence/F1012-macos-openssl-signature-gate.json)
repairs the native macOS security test's tool prerequisite. The prior CI
runner's stock OpenSSL refused the Ed25519 verification option. The job now
selects Homebrew OpenSSL 3 before the unchanged independent signature test;
the local failing and passing versions and workflow syntax were checked.
The prior push's Windows job is still running, so this correction has no
new native result or source push yet.

[F1011](docs/qualification/evidence/F1011-browser-guest-download-resume.json)
lets a native browser finish a cut share or package download from the byte
where it stopped. A short-lived encrypted cookie works for one retrieval
path and only for a range request; the original permissions and byte limits
still apply. The share and package browser journeys, stock curl replays,
cookie boundary checks and affected static checks passed on local
PostgreSQL. A package status read now uses one database snapshot so member
counts and retrieval history describe the same moment. Native Linux/Windows,
independent adoption, and the full acceptance journeys remain open.

[F1010](docs/qualification/evidence/F1010-guest-download-ticket-guards.json)
keeps header probes and refused resumes from spending guest download tickets.

[F1009](docs/qualification/evidence/F1009-package-download-resume.json)
lets a cut guest-package download pick up where it stopped.

[F1008](docs/qualification/evidence/F1008-package-two-approvers.json)
lets a partner require two approvers for every guest package.

[F1007](docs/qualification/evidence/F1007-sync-reads-only-changed-files.json)
lets folder sync skip reading local files that have not changed.

[F1006](docs/qualification/evidence/F1006-sync-large-files-in-pieces.json)
lets folder sync move large files in pieces that survive a stop.

[F1005](docs/qualification/evidence/F1005-public-sign-in-methods-route.json)
lists the sign-in page's methods route as public, as it was built.

[F1004](docs/qualification/evidence/F1004-form-limits-follow-the-server.json)
stops forms from promising larger files than the server stores.

[F1003](docs/qualification/evidence/F1003-transfer-load-textfile.json)
lets transfer-load write its results for Prometheus.

[F1002](docs/qualification/evidence/F1002-package-approver-list.json)
lets a package sender pick the approver by name.

[F1001](docs/qualification/evidence/F1001-sync-watcher.json)
lets folder sync keep running on an interval, one sync per folder at a time.

[F1000](docs/qualification/evidence/F1000-manager-removes-one-passkey.json)
lets an administrator remove one lost passkey without a full reset.

[F999](docs/qualification/evidence/F999-sync-approved-deletions.json)
lets folder sync carry out a deletion a person approved, one path at a time.

[F998](docs/qualification/evidence/F998-passkeys.json)
lets people use a passkey or security key instead of the two-step code.

[F997](docs/qualification/evidence/F997-mail-tables-row-security-recheck.json)
puts the four email tables back under the per-transaction row-security recheck.

[F996](docs/qualification/evidence/F996-webauthn-verification-core.json)
adds the WebAuthn verification core for passkeys, not yet wired to sign-in.

[F995](docs/qualification/evidence/F995-saml-step-up.json)
lets SAML sign-in require the identity provider's extra step.

[F994](docs/qualification/evidence/F994-file-request-drop.json)
lets people drop files onto a file request.

[F993](docs/qualification/evidence/F993-file-requests.json)
lets a form with no questions collect several files at once.

[F992](docs/qualification/evidence/F992-emailed-sign-up-passcodes.json)
lets freightctl email an approved sign-up's passcode to the address the person gave.

[F991](docs/qualification/evidence/F991-recover-only-active-guests.json)
stops offering Recover for guests the server cannot recover.

[F990](docs/qualification/evidence/F990-browser-recovery-by-email.json)
lets the browser email a guest's recovery invitation.

[F989](docs/qualification/evidence/F989-package-mail-database-refusal.json)
tests PostgreSQL's own refusal to open an unsent emailed package.

[F988](docs/qualification/evidence/F988-oidc-amr-requirement.json)
lets OIDC sign-in require the identity provider's amr methods too.

[F987](docs/qualification/evidence/F987-oidc-step-up.json)
lets OIDC sign-in require the identity provider's extra step.

[F986](docs/qualification/evidence/F986-emailed-form-links.json)
lets freightctl email secure form links too.

[F985](docs/qualification/evidence/F985-container-evaluation-deployment.json)
builds a non-root, shell-free container image and a four-container evaluation deployment with PostgreSQL behind the gateway edge.

[F984](docs/qualification/evidence/F984-emailed-guest-packages.json)
lets freightctl email guest package links too.

[F983](docs/qualification/evidence/F983-emailed-guest-invitations.json)
lets freightctl email guest invitations too.

[F982](docs/qualification/evidence/F982-emailed-share-links.json)
lets freightctl email a share link itself.

[F981](docs/qualification/evidence/F981-pinned-function-search-path.json)
makes every guard function read the real tables whatever search path a session sets.

[F980](docs/qualification/evidence/F980-active-ftps-through-gateway.json)
carries active-mode FTPS through the gateway.

[F979](docs/qualification/evidence/F979-cross-site-provider-sign-in.json)
makes the OIDC and SAML browser walks cross sites like real IdPs.

[F978](docs/qualification/evidence/F978-browser-saml-sign-in.json)
walks the SAML button through Keycloak in a real browser.

[F977](docs/qualification/evidence/F977-browser-radius-sign-in.json)
adds the password-and-code (RADIUS) form to the sign-in page.

[F976](docs/qualification/evidence/F976-browser-sign-in-choices.json)
puts SSO buttons and a directory form on the browser sign-in page.

[F975](docs/qualification/evidence/F975-gateway-proxy-protocol.json)
lets the FTPS server judge the real client behind the gateway.

[F974](docs/qualification/evidence/F974-ftps-through-gateway.json)
carries FTPS passive data through the gateway.

[F973](docs/qualification/evidence/F973-sync-case-clashes.json)
stops sync guessing between names that differ only in case.

[F972](docs/qualification/evidence/F972-form-passcode.json)
lets a secure form ask for a passcode on top of its link.

[F971](docs/qualification/evidence/F971-partner-config-browser-workflow.json)
walks a partner file with a workflow through the browser.

[F970](docs/qualification/evidence/F970-guest-delegation-folder-chooser.json)
lets an account manager pick guest delegation folders from Files.

[F969](docs/qualification/evidence/F969-oftp2-certificate-reload.json)
proves the OFTP2 listener takes a new certificate on SIGHUP too.

[F968](docs/qualification/evidence/F968-share-download-resume.json)
lets a cut share download pick up where it stopped.

[F967](docs/qualification/evidence/F967-listener-certificate-reload.json)
lets every TLS listener change its certificate on SIGHUP.

[F966](docs/qualification/evidence/F966-serve-certificate-reload.json)
lets serve change its certificate on SIGHUP while a download keeps going.

[F965](docs/qualification/evidence/F965-mfa-key-rotation.json)
rotates the MFA key without breaking anyone's authenticator app.

[F964](docs/qualification/evidence/F964-guest-open-sessions.json)
stops a guest's open SFTP or FTPS transfer when the guest is suspended or revoked.

[F963](docs/qualification/evidence/F963-gateway-health.json)
lets the gateway edge report whether a partner would be carried.

[F962](docs/qualification/evidence/F962-agent-rotation-live-job.json)
rotates an agent in the middle of an upload that still finishes.

[F961](docs/qualification/evidence/F961-gateway-live-rotation.json)
rotates gateway identities while sessions run, without a restart.

[F960](docs/qualification/evidence/F960-emergency-access.json)
opens time-limited, audited emergency access when every administrator is locked out.

[F959](docs/qualification/evidence/F959-form-choosers.json)
chooses a secure form's inbox and workflow instead of typing them.

[F958](docs/qualification/evidence/F958-cancel-from-runs.json)
cancels a workflow run from the browser's Runs list.

[F957](docs/qualification/evidence/F957-rising-signup-proof.json)
raises the sign-up proof of work as a form gets busy.

[F956](docs/qualification/evidence/F956-agent-workflow-rollback.json)
lets agents propose a workflow rollback over MCP.

[F955](docs/qualification/evidence/F955-guest-inviter-chooser.json)
chooses a guest inviter by name in the browser.

[F954](docs/qualification/evidence/F954-partner-config-schedules.json)
keeps schedule selections in the declarative partner file too.

[F953](docs/qualification/evidence/F953-partner-config-workflows.json)
keeps workflow definitions in the declarative partner file.

[F952](docs/qualification/evidence/F952-workflow-rollback.json)
rolls a workflow back to an earlier version as a new draft to approve.

[F951](docs/qualification/evidence/F951-package-files-from-files.json)
chooses a guest package's files from Files instead of typing IDs.

[F950](docs/qualification/evidence/F950-source-host-key-changed.json)
names a changed host key on a partner server you collect from.

[F949](docs/qualification/evidence/F949-estate-legal-holds.json)
moves legal holds with the files they hold.

[F948](docs/qualification/evidence/F948-estate-retention-policy.json)
moves the retention policy with the estate.

[F947](docs/qualification/evidence/F947-held-deliveries-together.json)
decides several held deliveries together in the browser.

[F946](docs/qualification/evidence/F946-estate-exchange-endpoints.json)
moves exchange endpoints with the estate.

[F945](docs/qualification/evidence/F945-estate-names-exchange-endpoints.json)
names exchange endpoints the estate does not carry.

[F944](docs/qualification/evidence/F944-run-state-filter.json)
lists your own workflow runs by state everywhere.

[F943](docs/qualification/evidence/F943-delivery-state-filter.json)
lists your own deliveries by state everywhere.

[F942](docs/qualification/evidence/F942-exit-journey-schedule.json)
runs a moved schedule in the exit journey's destination.

[F941](docs/qualification/evidence/F941-estate-incoming-evidence.json)
moves a recipient's live incoming exchange evidence with the estate.

[F940](docs/qualification/evidence/F940-restore-alert.json)
pages when a restored database is waiting for restore-hold.

[F939](docs/qualification/evidence/F939-as2-mdns-with-the-estate.json)
moves signed AS2 MDNs with the estate.

[F938](docs/qualification/evidence/F938-agent-delivery-run-lists.json)
lets agents list their own deliveries and runs over MCP.

[F937](docs/qualification/evidence/F937-lost-connection-every-way.json)
reports a lost database connection as one, however the driver says it.

[F936](docs/qualification/evidence/F936-runtime-shadowing.json)
stops runtime sessions from creating look-alike tables.

[F935](docs/qualification/evidence/F935-restore-acknowledgement.json)
refuses deliveries in a restored database until restore-hold runs.

[F934](docs/qualification/evidence/F934-restore-hold-workflow-run.json)
resumes a held workflow run once its step is released.

[F933](docs/qualification/evidence/F933-browser-held-release.json)
releases or cancels held deliveries from the browser.

[F932](docs/qualification/evidence/F932-restore-hold.json)
holds in-flight deliveries after a restore until their owner decides.

[F931](docs/qualification/evidence/F931-estate-exchange-evidence.json)
moves a sender's artifact exchange evidence with the estate.

[F930](docs/qualification/evidence/F930-browser-audit-export.json)
exports signed audit records from the browser.

[F929](docs/qualification/evidence/F929-exit-journey.json)
walks the whole exit between two clean installations.

[F928](docs/qualification/evidence/F928-audit-segments-https.json)
exports audit segments over HTTPS.

[F927](docs/qualification/evidence/F927-segmented-audit-export.json)
exports audit records of any length in signed, chained segments.

[F926](docs/qualification/evidence/F926-browser-runs.json)
lists your own workflow runs in the browser.

[F925](docs/qualification/evidence/F925-estate-run-histories.json)
moves workflow run histories with the estate.

[F924](docs/qualification/evidence/F924-workflow-run-list.json)
lists your own workflow runs over the CLI and HTTPS.

[F923](docs/qualification/evidence/F923-estate-delivery-receipts.json)
moves delivery receipts with the estate.

[F922](docs/qualification/evidence/F922-browser-delivery-list.json)
lists your own deliveries in the browser.

[F921](docs/qualification/evidence/F921-delivery-list.json)
lists your own direct deliveries over the CLI and HTTPS.

[F920](docs/qualification/evidence/F920-estate-partner-mappings.json)
carries the tenant's partner mappings in the estate.

[F919](docs/qualification/evidence/F919-queue-delivery.json)
queues a direct delivery over HTTPS and from the browser.

[F918](docs/qualification/evidence/F918-cancel-uncertain-delivery.json)
says and does what cancelling an uncertain delivery does.

[F917](docs/qualification/evidence/F917-browser-delivery-cancel.json)
cancels a direct delivery from the browser.

[F916](docs/qualification/evidence/F916-https-delivery-cancel.json)
cancels a direct delivery over HTTPS.

[F915](docs/qualification/evidence/F915-estate-entry-groups.json)
keeps restored entries' account groups and never widens one it cannot map.

[F914](docs/qualification/evidence/F914-estate-account-groups.json)
carries account groups in the estate.

[F913](docs/qualification/evidence/F913-estate-folders.json)
brings folders back with estate files, with their owners and modes.

[F912](docs/qualification/evidence/F912-estate-intake-rebinding.json)
points a restored workflow's output check at the restored intake revision.

[F911](docs/qualification/evidence/F911-estate-output-rebinding.json)
runs a processing workflow restored from the estate alone against its restored output policy.

[F910](docs/qualification/evidence/F910-browser-give-to-account.json)
lets an administrator give a file or folder to another account in the browser.

[F909](docs/qualification/evidence/F909-estate-owners-and-modes.json)
brings restored files' owners and modes back.

[F908](docs/qualification/evidence/F908-browser-file-revisions.json)
shows a file's revisions in the browser.

[F907](docs/qualification/evidence/F907-estate-file-history.json)
carries each file's revision history in estate bundles.

[F906](docs/qualification/evidence/F906-file-revision-history.json)
lists the revisions published at a file path.

[F905](docs/qualification/evidence/F905-shared-refusal-words.json)
gives every shared refusal plain browser words.

[F904](docs/qualification/evidence/F904-database-unavailable.json)
says when the connection to PostgreSQL was lost, on every surface.

[F903](docs/qualification/evidence/F903-worker-database-partition.json)
shows a worker cut off from PostgreSQL stop writing and never publish.

[F902](docs/qualification/evidence/F902-browser-run-cancel.json)
cancels a scheduled run from its browser view.

[F901](docs/qualification/evidence/F901-cancel-while-staging.json)
cancels a delivery or a run while it stages, before anything is delivered.

[F900](docs/qualification/evidence/F900-honest-stop-reasons.json)
reports why a stopped delivery attempt or an interrupted isolation check stopped.

[F899](docs/qualification/evidence/F899-estate-files-progress.json)
reports estate file export and restore progress.

[F898](docs/qualification/evidence/F898-migration-progress.json)
reports a migration copy wave's progress.

[F897](docs/qualification/evidence/F897-clock-offset.json)
measures and alerts on each server's clock offset from PostgreSQL.

[F896](docs/qualification/evidence/F896-certificate-report-as2-preparations.json)
reports the certificates AS2 preparations pin.

[F895](docs/qualification/evidence/F895-arrival-words.json)
says in a run's timeline whether its file came in time.

[F894](docs/qualification/evidence/F894-as1-receiver-certificate.json)
warns before an AS1 partner's mail server certificate expires.

[F893](docs/qualification/evidence/F893-pause-reports-digests.json)
pauses scheduled reports and digests with a partner's automation.

[F892](docs/qualification/evidence/F892-bulk-reactivation.json)
reactivates several stopped accounts at once in the browser.

[F891](docs/qualification/evidence/F891-database-full.json)
names a full database volume and recovers without restart.

[F890](docs/qualification/evidence/F890-config-group-inactivity.json)
sets a group's unused-accounts rule from a partner configuration file.

[F889](docs/qualification/evidence/F889-group-inactivity.json)
gives an account group its own, stricter unused-accounts rule.

[F888](docs/qualification/evidence/F888-attention-delivery-reasons.json)
says in Attention why each delivery waits.

[F887](docs/qualification/evidence/F887-presented-host-key.json)
names the host key a partner's SFTP server showed when it is not the pinned one.

[F886](docs/qualification/evidence/F886-host-key-announcement.json)
announces the next SFTP host key so OpenSSH clients learn it before a rotation.

[F885](docs/qualification/evidence/F885-run-timeline.json)
shows each workflow run as a timeline from expected arrival to outcome.

[F884](docs/qualification/evidence/F884-demo-seed.json)
ships safe, made-up sample data for trying freightctl.

[F883](docs/qualification/evidence/F883-host-key-transition.json)
keeps the old server's SSH host keys so partners see no host key change.

[F882](docs/qualification/evidence/F882-pause-and-drain.json)
adds pause and drain: schedules stop starting work while what is under way finishes.

[F881](docs/qualification/evidence/F881-migration-freeze.json)
adds migration freeze windows: no cut-over while one is in force.

[F880](docs/qualification/evidence/F880-refusal-codes.json)
documents every refusal code the server can send and checks it (D200).

[F879](docs/qualification/evidence/F879-idempotency-replays.json)
replays every keyed command in the HTTPS suite against its first answer (D199).

[F878](docs/qualification/evidence/F878-migration-comparisons.json)
files every migration comparison for the browser and binds cut-over to one; answers give times in UTC (D198).

[F877](docs/qualification/evidence/F877-row-security-recheck.json)
rechecks forced row-level security on every table with tenant rows (D197).

[F876](docs/qualification/evidence/F876-estate-files.json)
moves a whole folder's files with the estate, in plain tar bundles and an inventory.

[F875](docs/qualification/evidence/F875-runtime-contract-check.json)
checks every API answer in the HTTPS suite against its published contract.

[F874](docs/qualification/evidence/F874-platform-contracts.json)
completes body contracts for all 367 HTTPS operations.

[F873](docs/qualification/evidence/F873-sign-in-contracts.json)
publishes contracts for every sign-in and browser session route.

[F872](docs/qualification/evidence/F872-workspace-contracts.json)
publishes body contracts for the partner directory, identity, audit export and events.

[F871](docs/qualification/evidence/F871-ai-proposal-contracts.json)
publishes body contracts for AI assistance jobs and processing proposals.

[F870](docs/qualification/evidence/F870-dispatch-contracts.json)
publishes body contracts for outbound dispatch approvals.

[F869](docs/qualification/evidence/F869-agent-contracts.json)
publishes body contracts for remote agents and their jobs.

[F868](docs/qualification/evidence/F868-onboarding-flow-contracts.json)
publishes body contracts for onboarding releases, hand-offs and approvals.

[F867](docs/qualification/evidence/F867-onboarding-plan-contracts.json)
publishes body contracts for onboarding plans, probes and tests.

[F866](docs/qualification/evidence/F866-schedule-contracts.json)
publishes body contracts for workflow schedules and expected arrivals.

[F865](docs/qualification/evidence/F865-collection-contracts.json)
publishes body contracts for workflow collections, routing and hand-offs.

[F864](docs/qualification/evidence/F864-check-contracts.json)
publishes body contracts for intake checks, rechecks, scanners and keys.

[F863](docs/qualification/evidence/F863-file-contracts.json)
publishes body contracts for file bytes, uploads, tus and folders.

[F862](docs/qualification/evidence/F862-account-workflow-contracts.json)
publishes body contracts for accounts and typed workflows.

[F861](docs/qualification/evidence/F861-openapi-validation.json)
checks every published API contract with a stock OpenAPI validator in CI.

[F860](docs/qualification/evidence/F860-stop-notices-attention.json)
puts accounts whose stop notice bounced in Attention, digests and an alert.

[F859](docs/qualification/evidence/F859-estate-restore-processing.json)
runs an estate-restored processing workflow end to end to the source's exact output.

[F858](docs/qualification/evidence/F858-estate-restore-delivery.json)
proves a restored estate delivers: encrypted, to a stock SFTP server, with the new deployment's own key.

[F857](docs/qualification/evidence/F857-stop-notice-outcomes.json)
shows managers what became of each stop notice.

[F856](docs/qualification/evidence/F856-account-notices-browser.json)
lets a manager turn stop notices on, and an account set where its notice goes, from the browser.

[F855](docs/qualification/evidence/F855-account-stop-notices.json)
mails an account before the unused-accounts rule stops it.

[F854](docs/qualification/evidence/F854-account-notice-address.json)
lets an account carry the address its stop notice will go to.

[F853](docs/qualification/evidence/F853-drag-move.json)
moves files by dragging them onto a folder in the browser.

[F852](docs/qualification/evidence/F852-folder-picker.json)
lets the browser choose where to move files by browsing folders.

[F851](docs/qualification/evidence/F851-graph-receiver-certificate.json)
warns before a OneDrive or SharePoint endpoint's certificate expires.

[F850](docs/qualification/evidence/F850-provider-agent-process-kills.json)
kills a real freightctl process during a provider-signed-in agent's exchange.

[F849](docs/qualification/evidence/F849-migration-waves-view.json)
shows where each migration wave stands over HTTPS and in the browser.

[F848](docs/qualification/evidence/F848-estate-openpgp-keys.json)
carries OpenPGP keys in an estate and rebinds encrypted workflows to them (D193).

[F847](docs/qualification/evidence/F847-estate-policies.json)
carries intake and output policies in an estate and restores them.

[F846](docs/qualification/evidence/F846-digest-https-create.json)
makes attention digests over HTTPS and from the browser, not only with the CLI.

[F845](docs/qualification/evidence/F845-estate-restore-connections.json)
restores connections with destination credentials and rebinds workflows to them.

[F844](docs/qualification/evidence/F844-estate-restore.json)
restores an estate archive in another workspace as drafts for its own approval.

[F843](docs/qualification/evidence/F843-estate-approved-workflows.json)
puts every approved workflow in an estate, not only ones a schedule could use
(D192).

[F842](docs/qualification/evidence/F842-estate-export.json)
exports every account, connection, workflow and schedule an account may read
as one checksummed archive.

[F841](docs/qualification/evidence/F841-support-bundle-metrics.json)
adds a /metrics snapshot to support bundles.

[F840](docs/qualification/evidence/F840-as2-pinned-certificates.json)
covers AS2's own signing and the partner's encryption certificates in the
certificate report.

[F839](docs/qualification/evidence/F839-pinned-certificate-report.json)
reports and alerts on the certificates delivery definitions pin.

[F838](docs/qualification/evidence/F838-digest-sections.json)
lets an attention digest mail only the sections it names.

[F837](docs/qualification/evidence/F837-signed-support-bundle.json)
signs support bundles so their receiver can verify them with a trusted key.

[F836](docs/qualification/evidence/F836-listener-certificate-alerts.json)
warns before the certificates freightctl's own listeners present expire.

[F835](docs/qualification/evidence/F835-rollback-deletions.json)
lets a cut-over rollback carry deletions back to the incumbent, only for
exact copies.

[F834](docs/qualification/evidence/F834-as3-receiver-certificate.json)
warns before an AS3 partner's FTPS certificate expires.

[F833](docs/qualification/evidence/F833-provider-agent-loss-and-revocation.json)
repeats a lost offer answer and revocation between notice and retrieval for
agents signed in through stock Keycloak.

[F832](docs/qualification/evidence/F832-object-store-receiver-certificate.json)
warns before an S3, Azure Blob or Cloud Storage endpoint's TLS certificate
expires.

[F831](docs/qualification/evidence/F831-oftp2-pesit-receiver-certificate.json)
warns before an OFTP2 or PeSIT partner's TLS certificate expires.

[F830](docs/qualification/evidence/F830-jetstream-receiver-certificate.json)
warns before a NATS server's TLS certificate expires.

[F829](docs/qualification/evidence/F829-as4-receiver-certificate.json)
warns before an AS4 partner's TLS certificate expires.

[F828](docs/qualification/evidence/F828-attention-rules-unit-test.json)
proves every attention alert with stock promtool unit tests and fixes the
stale counts in the stock Prometheus test (D191).

[F827](docs/qualification/evidence/F827-as2-receiver-certificate.json)
warns before an AS2 partner's TLS certificate expires, as for FTPS and WebDAV.

[F826](docs/qualification/evidence/F826-digest-surfaces.json)
shows each person the digests that mail their Attention list and lets them
stop one, over HTTPS and in the browser.

[F825](docs/qualification/evidence/F825-attention-digests.json)
mails an account its own Attention list on a cadence, as counts only.

[F824](docs/qualification/evidence/F824-reserved-drive-reconciliation.json)
extends that recognition to OneDrive/SharePoint and SMB deliveries.

[F823](docs/qualification/evidence/F823-reserved-reconciliation.json)
lets restored WebDAV, S3, Azure Blob and Cloud Storage deliveries recognize
their own earlier publication instead of sending again (D190).

[F822](docs/qualification/evidence/F822-attention-stopping.json)
puts accounts about to be stopped on the Attention list and its alerts.

[F821](docs/qualification/evidence/F821-stop-dates.json)
shows when the unused-accounts rule will stop each account, and how many
stop within the week.

[F820](docs/qualification/evidence/F820-config-inactivity.json)
lets a reviewed partner configuration file set the unused-accounts rule.

[F819](docs/qualification/evidence/F819-account-inactivity.json)
stops accounts nobody has used for a partner's chosen number of days, until
a manager reactivates them.

[F818](docs/qualification/evidence/F818-bulk-permission.json)
lets managers add or remove one permission for several accounts at once.

[F817](docs/qualification/evidence/F817-account-search.json)
lets managers find accounts by label or ID in the browser, HTTPS and the CLI.

[F816](docs/qualification/evidence/F816-signup-proof.json)
makes each public guest sign-up request carry a small proof of work, checked
before any database work.

[F815](docs/qualification/evidence/F815-bulk-expiry.json)
lets the browser give several accounts one expiry date at once.

[F814](docs/qualification/evidence/F814-bulk-revoke.json)
lets the browser revoke several accounts in one confirmed action.

[F813](docs/qualification/evidence/F813-sftp-login-names.json)
lets account managers give accounts short SFTP login names, set once, from
the browser, HTTPS and the CLI.

[F812](docs/qualification/evidence/F812-template-groups.json)
lets an account template name a group that every account made from it joins.

[F811](docs/qualification/evidence/F811-config-groups.json)
lets a partner configuration file declare account groups and the group each
folder names.

[F810](docs/qualification/evidence/F810-account-groups.json)
adds account groups: a folder that names a group gives its group permissions
only to the group's members, enforced in Go and in PostgreSQL.

[F809](docs/qualification/evidence/F809-folder-access.json)
lets the browser set a folder's access and delete a folder with its contents
after the word delete is typed.

[F808](docs/qualification/evidence/F808-config-browser.json)
puts the partner configuration plan and apply in the browser: the plan is
shown as a table and only that exact plan is applied.

[F807](docs/qualification/evidence/F807-file-manager.json)
lets the browser make folders and rename, move and delete one or several
files and folders, each bound to the revision the list showed.

[F806](docs/qualification/evidence/F806-partner-config.json)
adds declarative partner configuration: one file declares folders, account
templates, retention and branding; a plan names every change and the revision
it found, and apply makes exactly the reviewed plan.

[F805](docs/qualification/evidence/F805-batch-resume.json)
lets an interrupted batch upload continue: choosing the same files again
continues each file's saved upload from the server's confirmed byte.

[F804](docs/qualification/evidence/F804-sign-in-branding.json)
brands the sign-in page: a partner's sign-in link fills in both workspace IDs
and shows the partner's sign above the ordinary form.

[F803](docs/qualification/evidence/F803-account-import.json)
adds account import: a list of people becomes accounts from one template
revision, each with its own credential file, and running the same list again
finds the accounts already made instead of making new ones.

[F802](docs/qualification/evidence/F802-account-templates.json)
adds account templates: an account manager's approved folder, permissions and
lifetime for new accounts, optionally with a new home folder for each account,
made in the same transaction. D189 is fixed: the route index had listed the
guest sign-up and branding link routes as needing a credential.

[F801](docs/qualification/evidence/F801-file-search.json)
adds finding files by name below a folder; a match appears only where a
listing would show it.

[F800](docs/qualification/evidence/F800-operations-runbooks.json)
adds the operator's runbook index and uninstall guidance that keeps data
unless deleted on purpose; a test checks every command and link it names.

[F799](docs/qualification/evidence/F799-partner-branding.json)
adds partner branding: a name, readable accent colour, welcome line and a
redrawn PNG logo on every link page and the workspace.

[F798](docs/qualification/evidence/F798-batch-upload.json)
adds drag-and-drop and batch upload in the browser: each file is still its
own verified, resumable upload.

[F797](docs/qualification/evidence/F797-support-bundle.json)
adds `support-bundle`: installation facts and the ends of named logs, with
secrets and email addresses redacted, in a new owner-only zip.

[F796](docs/qualification/evidence/F796-signup-attention.json)
lists sign-up requests waiting for a decision in Attention.

[F795](docs/qualification/evidence/F795-guest-sign-up.json)
adds self-service guest sign-up: people ask through a form an inviter
publishes, asking grants nothing, and the inviter approves or declines.

[F794](docs/qualification/evidence/F794-dav-expired-certificate.json)
shows a WebDAV delivery refusing a receiver's expired certificate end to end:
it says so and leaves the receiver empty.

[F793](docs/qualification/evidence/F793-dav-certificate-expiry.json)
extends the partner-certificate warning to WebDAV deliveries.

[F792](docs/qualification/evidence/F792-partner-certificate-warning.json)
warns before an FTPS partner's certificate expires: deliveries record its
expiry, and Attention plus the shipped alert rules list it ahead of time.

[F791](docs/qualification/evidence/F791-server-certificate-expiry.json)
reports when the HTTPS certificate serve presents expires, so an alarm warns
before partners' clients start refusing it.

[F790](docs/qualification/evidence/F790-custody-free-space-gauges.json)
reports the custody filesystem's free and total bytes on the installation
metrics, so an alarm can warn before uploads are refused for a full disk.

[F789](docs/qualification/evidence/F789-changed-host-key.json)
names a changed SFTP host key (D188): a receiver presenting another key than
the pinned one is recorded as receiver_host_key_changed, not as a network
failure, against stock OpenSSH.

[F788](docs/qualification/evidence/F788-receiver-certificate-refusals.json)
says why an FTPS or WebDAV partner was refused (D187): an expired, untrusted
or wrong-name certificate is recorded as such instead of looking like a
network outage ([refused partner certificates](docs/receiver-certificates.md)).

[F787](docs/qualification/evidence/F787-full-custody-disk.json)
names a full custody disk instead of reporting a generic outage (D186):
uploads get 507 storage_full (FTP 452), keep their confirmed position, and
resume to exact bytes once space returns ([when storage is full](docs/storage-full.md)).

[F786](docs/qualification/evidence/F786-restored-schedule-no-duplicate.json)
fixes a duplicate after disaster recovery (D185): a schedule resumed from a
restored backup used to send its file again under a new name. Scheduled work
now keeps the same identity after a restore, and the SFTP worker recognises
the copy the receiver already holds.

[F785](docs/qualification/evidence/F785-upgrade-queued-work.json)
upgrades from the F779 release to this one while deliveries are queued, mid-
transfer, uncertain and in draft: every row survives, each delivery finishes
exactly once, and the pre-upgrade backup restores for the old release without
sending anything twice ([upgrading with work in flight](docs/upgrades.md)).

[F784](docs/qualification/evidence/F784-share-from-file-row.json)
lets a person share a file from its row in Files: the share form opens with
that exact file chosen instead of asking for a typed file ID.

[F783](docs/qualification/evidence/F783-j04-browser-walk.json)
walks journey J04 in one browser run: an invited guest's large upload is cut
and resumed after a reload, the staff member who invited them shares it, a
recipient with no account downloads it, and the link is recalled and the guest
revoked. An oversized file now gets a refusal that names both sizes.

[F782](docs/qualification/evidence/F782-person-sign-in-renewal.json)
lets people who sign in through OIDC, SAML, LDAP or RADIUS renew like agents:
signing in again with the same groups keeps their authority, so approvals they
gave and offers waiting for them survive, and the browser sessions a sign-in
replaces are recorded as ended.

[F781](docs/qualification/evidence/F781-agent-mcp-session.json)
shows a provider-signed-in agent using the stock MCP Go SDK with its
exchanged credential, while one it renewed away cannot open a session.

[F780](docs/qualification/evidence/F780-agent-renewal.json)
renews an agent's credential without moving its authority while its approval
is unchanged, so two provider-signed-in agents can trade an artifact and a
reply through endpoints that survive their routine re-exchanges.

[F779](docs/qualification/evidence/F779-agent-token-exchange.json)
lets agents, applications and systems sign in with an access token from the
customer's own identity provider (RFC 8693 token exchange): the delegated
credential ends no later than the token, proven with stock Keycloak 26.8.2.

[F778](docs/qualification/evidence/F778-cbc-damage-claims.json)
corrects what decrypting an OFTP2 file can prove: padding catches some damage,
not all, so integrity comes from TLS, signed EERPs and signed files; the
chance-dependent test that failed CI is now deterministic.

[F777](docs/qualification/evidence/F777-msgraph-upload-resume.json)
resumes an interrupted OneDrive/SharePoint upload from the byte the session
expects, sends no chunk twice, and waits out Microsoft's Retry-After within a
bound.

[F776](docs/qualification/evidence/F776-remote-collection-calendars.json)
lets WebDAV and OneDrive/SharePoint folders wait on a calendar for each due
time's ready manifest, telling "not published yet" apart from "cannot look".

[F775](docs/qualification/evidence/F775-pesit-acknowledgements-browser.json)
shows PeSIT partners' acknowledgements in the browser and API.

[F774](docs/qualification/evidence/F774-msgraph-drive-collection-contract.json)
lets workflows collect manifest-named files from a OneDrive or SharePoint
folder, read-only, into custody.

[F773](docs/qualification/evidence/F773-msgraph-drive-delivery-contract.json)
adds OneDrive and SharePoint delivery through Microsoft Graph: sealed until
one commit, read back in full, proven against a contract fake on real
PostgreSQL; the live journey waits for an owner-provided Microsoft 365
tenant.

[F772](docs/qualification/evidence/F772-rclone-peer-security-triage.json)
moves the stock rclone DAV peer to v1.76.1, which fixes two of its
dependency advisories; two x/net advisories still hold its security gate
red until upstream updates (D180).

[F771](docs/qualification/evidence/F771-pesit-delivery-acknowledgements.json)
lists those acknowledgements on the PeSIT delivery they confirm.

[F770](docs/qualification/evidence/F770-pesit-acknowledgement-stock-waarp.json)
records PeSIT partners' messages, so a partner's "we processed your file"
note arrives with the transfer it is about and is kept.

[F769](docs/qualification/evidence/F769-secure-mail-portable-relay.json)
lets the secure mail journeys run on Linux CI with stock Ubuntu nginx.

[F768](docs/qualification/evidence/F768-ci-oftp2-as4-peer-runs.json)
records native Linux CI, on both x86 and ARM, running the stock OFTP2 and AS4
peer journeys green.

[F767](docs/qualification/evidence/F767-nfsv3-custody-refused.json)
tried custody on NFSv3: a replaced storage folder went unnoticed for reads,
so freightctl now refuses NFSv3 storage and asks for NFSv4.

[F766](docs/qualification/evidence/F766-pesit-serve-reads-stock-waarp.json)
lets partners collect files from freightctl's PeSIT server: each partner reads
from its own outbox, and each collection is signed for only when the counts
match.

[F765](docs/qualification/evidence/F765-pesit-read-stock-waarp.json)
collects files from a partner's PeSIT server: freightctl asks for a file by
name, keeps it, and only then signs for it.

[F764](docs/qualification/evidence/F764-pesit-restart-stock-waarp.json)
lets a broken PeSIT transfer continue where it stopped, both ways: each
signed checkpoint is on disk before it is acknowledged, and a resumed
transfer picks up after the last one.

[F763](docs/qualification/evidence/F763-pesit-send-stock-waarp.json)
sends files over PeSIT too: a reviewed delivery writes a file to a partner's
PeSIT server inside TLS 1.3 and counts as delivered only when the partner
confirms exactly the bytes and records sent ([PeSIT delivery](docs/pesit-delivery.md)).

[F762](docs/qualification/evidence/F762-pesit-receive-stock-waarp.json)
starts PeSIT: a PeSIT E server inside TLS 1.3 that takes binary files from a
partner's requester and says "received" only after they are kept, proven
with stock Waarp Gateway ([how it works](docs/pesit.md)).

[F761](docs/qualification/evidence/F761-as4-pull-username-token.json)
adds a second lock to AS4 pulls: a username and a one-time digest of a
shared password, sent when freightctl pulls and checked when it is pulled.

[F760](docs/qualification/evidence/F760-as4-pull-several-channels.json)
lets one AS4 pull responder serve several channels: the channel a partner
asks for picks the one certificate allowed to pull it.

[F759](docs/qualification/evidence/F759-oftp2-nerp-to-stock-sender.json)
shows a stock OFTP2 station taking freightctl's signed "no" for a file its
checks rejected, alongside the "yes" for the file they released.

[F758](docs/qualification/evidence/F758-oftp2-clearing-centre-routing.json)
lets OFTP2 letters pass through a post office: files from other stations
arrive through a partner, files go to stations behind it, and each answer
finds its way back the same route.

[F757](docs/qualification/evidence/F757-as4-send-callback-receipts.json)
lets an AS4 courier mail the signed slip back later: the delivery waits, and
freightctl's receipt counter completes it when the slip arrives (shown with
freightctl's own receiver; stock Holodeck did not post its slip).

[F756](docs/qualification/evidence/F756-as4-pull-encrypted.json) unlocks
AS4 parcels freightctl collects itself, not only those delivered to it.

[F755](docs/qualification/evidence/F755-oftp2-send-records.json) reads a
ledger out line by line: OFTP2 text, fixed and variable record files now
leave with their record breaks, and a stock receiver confirmed each.

[F754](docs/qualification/evidence/F754-as4-receive-several-agreements.json)
does the same for AS4: one post room, a pigeonhole per contract, each
message checked against its own partner's seal.

[F753](docs/qualification/evidence/F753-oftp2-receive-several-partners.json)
gives one OFTP2 loading dock a named bay per supplier: several partner
stations call the same port, and each one's files and receipts stay its own.

[F752](docs/qualification/evidence/F752-secure-mail-html-bodies.json) reads
a rich-text covering note aloud: secure mail now quotes the words of an
HTML-only message and drops its markup, links and tracking images.

[F751](docs/qualification/evidence/F751-as4-send-encrypted.json) does the
reverse: AS4 parcels leave sealed with freightctl's stamp and then locked
for the partner alone, and a stock receiver unlocked and receipted them.

[F750](docs/qualification/evidence/F750-as4-receive-encrypted.json) opens
AS4 parcels locked for freightctl alone: the partner's seal is checked
first, then the parcel is unlocked and its exact contents kept.

[F749](docs/qualification/evidence/F749-oftp2-secure-authentication.json)
makes both OFTP2 stations prove who they are before any file moves: each
opens a note sealed to its own certificate and reads it back.

[F748](docs/qualification/evidence/F748-oftp2-send-encrypted.json) locks
the parcel in a box only the partner can open, once, and keeps that box: an
OFTP2 file can now leave encrypted (and signed and compressed inside), and a
stock receiver opened it with its own key.

[F747](docs/qualification/evidence/F747-oftp2-send-signed-compressed.json)
seals the letter, then vacuum-packs it: an OFTP2 file can now leave signed
and compressed at once, and a stock receiver unpacked it and checked the
seal.

[F746](docs/qualification/evidence/F746-oftp2-receive-layered.json) opens
boxes inside boxes: an OFTP2 file that is signed, compressed and encrypted
at once is decrypted, unpacked and its signature checked, in that order,
before the original is kept.

[F745](docs/qualification/evidence/F745-oftp2-receive-records.json) keeps
the lines of a ledger: OFTP2 fixed and variable record files arrive with their
record breaks intact, and a file whose record count does not add up is turned
away.

[F744](docs/qualification/evidence/F744-oftp2-send-restart.json) does the same
from the sending side: a cut OFTP2 send picks up where the receiver's back
room left off instead of starting the parcel again.

[F743](docs/qualification/evidence/F743-oftp2-receive-restart.json) lets an
OFTP2 parcel arrive in two trips: what came in before the break is kept in
the back room, the partner resumes from there, and only the complete parcel
reaches the shelf.

[F742](docs/qualification/evidence/F742-notifications-by-mail.json) wires a
doorbell to a letterbox too: the same note can go by mail through the
operator's relay, and SFTPGo's "email someone on upload" rules translate.

[F741](docs/qualification/evidence/F741-oftp2-responses-follow-checks.json)
stops saying "delivered" too early: an OFTP2 file held at customs (intake
checks) gets its receipt only once cleared, and a signed "refused" (NERP)
if turned back. [F740](docs/qualification/evidence/F740-oftp2-nerp-layout.json)
fixed how freightctl reads a partner's "refused" note (D182), and
[F739](docs/qualification/evidence/F739-notifications-browser.json) puts
the doorbells in the browser.

[F738](docs/qualification/evidence/F738-oftp2-receive-encrypted.json) opens
locked courier bags: a partner may encrypt OFTP2 files to freightctl's station
certificate; freightctl opens them with its own key as they arrive and shelves
the contents only if every lock and seam checks out.

[F737](docs/qualification/evidence/F737-oftp2-send-signed.json) seals outgoing
OFTP2 files with freightctl's own stamp, one the partner already holds a copy
of; mendelson checked the seal and kept the exact letter.

[F736](docs/qualification/evidence/F736-oftp2-send-compressed.json) packs
outgoing parcels too: with the receiver's written promise to unpack them,
freightctl vacuum-packs an OFTP2 file the same way every time, so it can
weigh the pack, sign for it and ship it straight from the shelf; mendelson
unpacked a 2.8 MB file from 8.5 KB.

[F735](docs/qualification/evidence/F735-oftp2-receive-signed.json) checks wax
seals: a signed OFTP2 file is compared with the partner's known stamp (the
pinned certificate) after its last octet and before it reaches the shelf;
stock mendelson's signed files went in, a forged seal was turned away.

[F734](docs/qualification/evidence/F734-oftp2-receive-compressed.json) opens
vacuum-packed parcels: an OFTP2 partner may now send files compressed in a
CMS envelope; freightctl unpacks them as they arrive, shelves the original,
and signs the receipt over the pack exactly as it travelled, which stock
mendelson checked.

[F731](docs/qualification/evidence/F731-file-published-notifications.json) adds
[doorbells](docs/notifications.md): when a complete file lands in a watched
folder, PostgreSQL writes the bell card in the same transaction, and a worker
rings the subscriber's HTTPS endpoint with a signed note (path, id, size,
SHA-256; never the bytes), retrying with the same card number until it is
answered. [F732](docs/qualification/evidence/F732-sftpgo-rule-translation.json)
rewires SFTPGo's "on upload, call this URL" rules into those doorbells.

[F730](docs/qualification/evidence/F730-sftp-login-aliases.json) keeps the
partner's name on the door: after the move it signs in to freightctl's SFTP
with the same username and key it used at SFTPGo; only the address and host
key change.

[F729](docs/qualification/evidence/F729-sftpgo-account-import.json) moves the
people too ([accounts](docs/sftpgo-migration.md#import-accounts-first-then-copy-as-each-account)):
each SFTPGo user gets new house keys that open the same rooms as before and no
more, its files are carried in by that account so they are its own, and the
partner signed in to freightctl with the very key it used at SFTPGo.

[F728](docs/qualification/evidence/F728-migration-cutover-rollback.json) adds
controlled [cut-over and rollback](docs/sftpgo-migration.md#cut-over-and-roll-back):
a wave goes into effect only when the walk-through finds the old room and the
new identical, and undoing it carries back only what arrived since, never
throwing anything out at the incumbent. PostgreSQL keeps each wave's steps in
order, once each.

[F727](docs/qualification/evidence/F727-sftpgo-estate-copy.json) starts the
migration journey past planning ([copy and compare](docs/sftpgo-migration.md#copy-an-accounts-files-and-compare-them)):
moving house with an inventory. freightctl copies a stock SFTPGo account's
files read-only, box by box with fingerprints, never twice and never over
another box, then walks through the old house to name what changed, appeared
or vanished since. It also fixed SFTP to multi-key servers (only the pinned
key type is offered now) and the stale test-template pins behind most red CI.

[F726](docs/qualification/evidence/F726-secure-mail-relay-sign-in.json) lets
secure mail sign in to the company relay: the envelope is sealed (STARTTLS)
before the password is shown, a relay that will not seal it gets nothing,
and a refused sign-in withdraws the links.

[F725](docs/qualification/evidence/F725-secure-mail-recipients.json) lets one
secure mail reach up to eight outside recipients: one parcel in one locker,
a separate key card for each courier, and the sender told exactly who got
one when the relay refuses somebody.

[F724](docs/qualification/evidence/F724-as4-callback-receipts.json) lets an
AS4 partner take its receipt later
([Asynchronous receipts](docs/as4-receive.md#asynchronous-receipts)): the
counter says "got it" at once and mails the signed slip to the partner's own
office a moment later. Mailing it at once raced stock Holodeck, which then
sent the parcel again; a lost slip still ends with one parcel and a new slip.

[F723](docs/qualification/evidence/F723-as4-pull-offer.json) is the other
direction ([Letting the partner pull](docs/as4-delivery.md#letting-the-partner-pull)):
freightctl leaves a sealed AS4 parcel at its own counter for one named
courier. Only a pull signed by that partner's pinned certificate collects
it, the parcel is exactly what a push would send, and the delivery is done
only when the partner's signed slip comes back. A lost slip means the
parcel is offered again after 30 seconds and the partner keeps one copy.
Proven with stock Holodeck B2B pulling over TLS.

[F722](docs/qualification/evidence/F722-as4-pull-initiation.json) lets
freightctl collect AS4 messages a partner keeps for it
([Pulling from a partner](docs/as4-receive.md#pulling-from-a-partner)),
like fetching registered post from the partner's counter: freightctl signs
the request so only it can empty its own channel, every parcel passes the
same checks as a delivered one, and the signed slip goes back afterwards.
If the slip is lost, the partner offers the parcel again and freightctl
recognises it. Proven against stock Holodeck B2B behind TLS.

[F721](docs/qualification/evidence/F721-as4-send-compression.json) lets an
[AS4 delivery](docs/as4-delivery.md) shrink-wrap its file: when the partner's
reviewed contract says it unwraps gzip, freightctl signs and sends one gzip
member, and the receipt must repeat the signature over exactly that member.
Stock Holodeck B2B unwrapped a 4,484-byte member into the exact 1,488,000
accepted bytes, once.

[F720](docs/qualification/evidence/F720-accelerated-download-wan.json) adds
accelerated download ([Accelerated download](docs/accelerated-download.md)):
the same vans now drive the other way. Each lane asks for one numbered box of
the file (a byte range pinned to the exact revision), the receiver ticks it
off in a journal once it is safely on disk, and the file appears under its
name only when the whole thing hashes to the server's SHA-256. A receiver's
kernel cannot see the road's queue, so a tiny probe request three times a
second measures it. Through a 100 ms, 1% loss link: 9.7 Mbit/s against stock
curl's 2.3 and one lane's 1.8; a CUBIC flow that was there first kept 0.88x of
its share; on a clean link 0.87x of one lane. Real WAN paths remain.

[F719](docs/qualification/evidence/F719-secure-mail.json) starts secure
mail from an ordinary mail client ([Secure mail](docs/secure-mail.md)). Think of
a front desk that will not let parcels leave in a courier's bag: each
attachment goes into its own locker (a share link), the recipient is posted
the locker addresses and the sender gets the combinations to pass on another
way. The mail client hears "sent" only after the operator's relay took both
letters; if the relay is down, refuses, or goes silent after taking a letter,
every lock is changed before the client is told to retry. Only an address
bound to the signed-in credential may send, and only to allowlisted domains.
Stock Python smtplib and curl through a stock nginx + Python smtpd relay passed
send, resend, refusals, a down relay, a lost reply and a refusal. Microsoft
Outlook itself, an add-in, relay sign-in and the GoAnywhere comparison remain.

[F718](docs/qualification/evidence/F718-accelerated-upload-wan.json) starts
accelerated upload ([Accelerated upload](docs/accelerated-upload.md)). Think
of moving house down a bumpy road: one van that brakes hard at every pothole
crawls, so several ordinary vans share the load, but only while the road is
empty. If a queue forms at the junction, the extra vans go home. The file is
cut into numbered 4 MiB boxes that may arrive in any order; PostgreSQL checks
each box's place and size, and the whole file is accepted only if its
SHA-256 matches. On a netem link with 100 ms and 1% loss the sender moved
128 MiB at 8.4 Mbit/s against 2.6 for stock curl and 1.9 for one lane; on a
clean link it matched one lane (56.4 vs 56.6); beside a stock CUBIC flow that
was there first it stayed at one lane and left that flow 0.98x of its share.
Docker Desktop's own host path hid the loss, so the client now goes through
a relay container. Download, real WAN paths, AQM and BBR competitors, a Linux
CI run and the GoAnywhere comparison remain, so P-ACCELERATION is
implementing.

[F717](docs/qualification/evidence/F717-oftp2-send-mendelson.json) starts
OFTP2 sending as delivery schema 13 ([OFTP2 delivery](docs/oftp2-delivery.md)).
Think of a recorded courier to a partner factory: the parcel goes with a
fixed delivery note (dataset, date, time), the gatekeeper's "received" (EFPA)
is not proof, and only the factory's signed confirmation naming that note
and the parcel's fingerprint (EERP) counts. Confirmations come back per
partner, often with the next courier, so freightctl logs every one before
signing it off (RTR). Stock mendelson OFTP2 1.1b53 held a 2 MiB CSV and a
SHA-512-suite file once each, proven by its signed EERPs after it refused
the identical resend as a duplicate; an EERP from an unpinned key stayed
ambiguous; a changed certificate blocked before connecting; a session cut
mid-file stayed ambiguous because mendelson cannot restart it. File
encryption, restart, clearing centres, a commercial station and the JSCAPE
comparison remain, so P-OFTP2-SEND is implementing.

[F716](docs/qualification/evidence/F716-oftp2-receive-mendelson.json) starts
OFTP2 receive with `serve-oftp2` ([OFTP2 receive](docs/oftp2-receive.md)).
Think of a goods-in dock for one supplier: the driver shows a badge (partner
code and password), every parcel arrives with a delivery note checked before
unloading, the parcel goes onto one labelled shelf and is counted against
the note, and only once the shelf, the paperwork and the logbook are
committed together does the dock say "received in good order" (EFPA). Later
it hands back a signed delivery confirmation (EERP) for every parcel, until
the driver signs for it (RTR). Stock mendelson OFTP2 1.1b53 sent 4 MB,
106-byte and 1 MiB files over TLS 1.3 and verified every SHA-256 and
SHA-512 signed EERP; a wrong password was turned away with ESID 04. Sending,
encrypted, signed or compressed files, restart, NERPs, a commercial station
and the JSCAPE comparison remain, so P-OFTP2-RECEIVE is implementing.

[F715](docs/qualification/evidence/F715-as4-receive-gzip.json) lets
`serve-as4` receive AS4-compressed payloads ([Compressed payloads](docs/as4-receive.md#compressed-payloads)).
The partner shrink-wraps the parcel before sealing it, so freightctl checks
the seal over the wrapping while unwrapping exactly one gzip member straight
onto the shelf. The shelf limit counts what is unwrapped: a 32 KiB parcel
that unwraps to 16 MiB, a damaged or doubled member, or bytes stuck on after
it are refused with EBMS:0303, and wrapping changed after sealing is still a
forgery (EBMS:0101). Stock Holodeck 8.1.1 gzipped a 4 MB CSV that was stored
byte for byte with its receipt accepted. Pull, asynchronous receipts,
encryption, several attachments and an independent production access point
remain, so P-AS4-RECEIVE stays implementing.

[F714](docs/qualification/evidence/F714-agent-systemd-service.json) lets a
service manager run remote agents ([Running as a service](docs/agents.md#running-as-a-service)).
The agent's exit status is the instruction: 75 "start the release I just
installed", 78 "the server refused me, do not restart", anything else "try
again". `freightctl agent-service` writes a hardened systemd unit; under
stock systemd 257 the real agent collected inside its sandbox, restarted into
signed release 2 and after a SIGKILL, and stayed stopped once revoked. The
Windows service and separate Linux and Windows agent hosts remain, so E-AGENT
stays implementing.

[F713](docs/qualification/evidence/F713-agent-recurring-jobs.json) gives remote
agents recurring jobs ([Recurring jobs](docs/agents.md#recurring-jobs)): a
standing collect or deliver order that becomes an ordinary job only when the
agent asks for work and it is due, never over a run that is still open. A
draining collect runs again at once after a full run that moved files out, so
the real agent emptied a folder of 250 files in three runs within 19 seconds
against an hour-long interval, leaving a permanent conflict in place. Writing
that journey caught a rule that would have rerun forever on files that never
leave; the database now refuses it too. Service packaging and separate Linux
and Windows agent hosts remain, so E-AGENT stays implementing.

[F712](docs/qualification/evidence/F712-agent-browser-view.json) puts remote
agents in the browser ([Remote agents](docs/agents.md#browser)). A manager
sees which agents are online, late or never checked in, what release each
runs, and every job with what it did; each change (queue, cancel, rotate,
revoke) goes through a review dialog and the same API checks as the CLI.
A real sandboxed browser did each of these; the rotation dialog had to show
exactly the fingerprint the agent proposed, and afterwards the database had
to hold exactly the history the screens showed. The run caught job times
leaving the server in the database's local zone instead of UTC, now fixed.
Recurring jobs, service packaging and separate Linux and Windows agent hosts
remain, so E-AGENT stays implementing.

[F711](docs/qualification/evidence/F711-agent-signed-updates.json) gives remote
agents [signed updates](docs/agents.md#signed-updates). The release builder
seals each release with an Ed25519 key; the agent host's operator keeps a
copy of the seal from enrollment, so the server is only the post office: it
carries the sealed manifest and the program but cannot forge either. The
agent installs a release only if the seal matches, the platform is its own,
the number is higher than the release it already runs, and the downloaded
bytes hash to the sealed digest; it then swings its `current` link over in
one step and exits with status 75 so its service manager starts the new
program. The real agent turned away a foreign seal, swapped bytes, another
platform and a garbage manifest without changing anything, installed
release 2 and came back as release 2, then refused the genuine release 1 as
a downgrade. Service packaging, a browser view, recurring jobs and separate
Linux and Windows agent hosts remain, so E-AGENT stays implementing.

[F710](docs/qualification/evidence/F710-remote-agent-jobs.json) gives remote
agents work to do ([jobs](docs/agents.md#jobs)): collect a local folder into
custody, or deliver a custody file into a local folder. The agent host's
operator names the folders; head office can only refer to them by name.
Each pickup of a job is a numbered ticket with a deadline: the agent renews
the deadline while it works, and if it vanishes the job goes back on the
counter and the next pickup gets a higher number, so a late report from the
vanished attempt is turned away. Uploads carry a key made from the file's
content, so a retry never stores a second copy, and nothing ever overwrites a
file of the same name on either side. The real agent was killed in the
middle of a 160 MiB upload; after its lease ran out it finished the job with
ticket 2 and one stored copy, and ticket 1's report was refused. Signed
updates, a browser view, recurring jobs and agents on separate Linux and
Windows hosts remain open.

[F709](docs/qualification/evidence/F709-remote-agent-enrollment.json) starts
E-AGENT ([remote agents](docs/agents.md)): a small freightctl process on another
host can now join with a one-time pass and keep a badge of its own. Think of
head office writing a single-use pass for a courier who will work in one
aisle: the courier shows it once, cuts its own key (freightctl only ever sees
the key's fingerprint), and gets a badge with file permissions in that aisle
only. The pass works once, expires, and is void if the manager who wrote it
has lost their own key. The courier checks in regularly and shows the
fingerprint of the next key it has already cut; when a manager rotates, the
lock switches to exactly that key, so the courier carries on without
stopping. A cancelled badge stops it. PostgreSQL enforces these rules
itself, so neither a manager nor an agent can forge a check-in or a
registration. Real `serve`, manager CLI, `agent-enroll` and `agent` processes
passed through a server outage, a live rotation and a revocation. The jobs
an agent runs (collect and deliver, with leases), signed updates, the browser
view and agents on separate Linux and Windows hosts remain open.

[F708](docs/qualification/evidence/F708-nfs-custody-ganesha.json) starts
C-NETWORK ([custody on NFS](docs/network-storage.md)): the custody directory
can live on an NFS share. Think of a warehouse across the street: freightctl
signs the delivery slip only after the warehouse says the parcel is on the
shelf. A hard mount makes the courier wait at the door while the street is
closed, so freightctl now refuses to start on a soft mount, which would give
up and lose parcels. If someone swaps the warehouse for a copy, freightctl's
old keys stop working: after a failed operation it checks whether the
address now points to a different building, reads the nameplate, and asks the
sender to come back once; a building with another or no nameplate is
refused and nothing is put inside. Against stock NFS-Ganesha and the Linux
kernel client, the real daemon gave no answer while the NFS server was killed
mid-upload, stored the file exactly once afterwards, reopened a replaced
directory and refused an empty one. Two peer defects surfaced: Ganesha 6.5
rejects the newest Linux clients' directory-delegation request (the local
run used NFSv4.0), and the Linux client keeps resolving a replaced directory
from its cache for up to a minute, during which requests are refused. The
Linux CI step on NFSv4.2, other NFS servers, SMB, cloud shares and shared
storage for several hosts remain open.

[F707](docs/qualification/evidence/F707-as4-receive-holodeck.json) starts
P-AS4-RECEIVE ([AS4 receive](docs/as4-receive.md)): a partner's AS4 access
point can now push signed messages straight into custody with `serve-as4`.
It works like a registered-mail counter for one known sender: the clerk
checks the wax seal against the stamp on file before opening anything,
fingerprints the parcel while weighing it and refuses it if the fingerprint
differs from the one under the seal, shelves it under its tracking number,
and hands back a slip stamped with freightctl's own pinned key. A sender who
lost the slip and comes back gets a new slip; the shelf still holds one
parcel. Stock Holodeck B2B as the sender proves exact bytes, a cut answer
resent and stored once, an unpinned signer and a wrong action refused, and a
broken receipt key answered with "try later" until it is fixed. Of 30 code
mutations 25 are caught and 5 remove a check that a second one repeats; one
survivor exposed a receiver that would have said "try later" for ever when
someone had already put another file at the message's path. Pull,
asynchronous receipts, encryption and a production access point remain open.

[F706](docs/qualification/evidence/F706-as4-delivery-holodeck.json) starts
P-AS4-SEND ([AS4 delivery](docs/as4-delivery.md)): freightctl can send an
accepted file to a partner's AS4 access point, the signed-message gateway
that e-invoicing and customs networks use. It works like registered mail with
a tamper seal: freightctl seals the envelope (an XML signature over the
header, the body and the file's exact SHA-256) and counts it as delivered only
when the partner returns a slip stamped with the pinned partner certificate
that lists exactly those seals. If the slip is lost, freightctl sends the
identical envelope again; the partner recognises its tracking number and files
it once. Stock Holodeck B2B behind nginx proves lost receipts, cut requests,
an unpinned receipt key, unknown signers and actions, a swapped signing key
pair and forged receipts; 19 of 20 code mutations are caught and the 20th
removes a duplicated check. The journey also found a shared HTTPS bug: any upload
slower than 10 seconds was cut while it was still sending. Pull, receiving,
encryption and a production access point remain open.

[F705](docs/qualification/evidence/F705-postgresql-failover-rehearsal.json)
starts R-FAILOVER on the database side
([PostgreSQL failover](docs/postgresql-failover.md)): when the database server
dies, nothing freightctl already acknowledged is lost. It works like a shop
that writes every sale into two ledgers: the counter copy and a back-room
copy. A receipt is handed over only after the back room has the line. If
the clerk cannot reach the back room, the answer is "not sure, ask again
with the same ticket", never a receipt. PostgreSQL itself can say "done"
with only a warning when that wait is cancelled, and it never times the
wait out, so freightctl bounds every commit and treats both cases as unknown.
When the operator promotes the standby, running processes reach it on
their next connection. If the old primary comes back writable, they
recognise its older timeline and skip it. Two stock PostgreSQL 16.15
servers prove pause, operator cancel, kill, promotion and return with all
acknowledged files kept, and each check is mutation-tested. A real
multi-host estate with independent disks and worker hosts is still needed
to qualify the row.

[F704](docs/qualification/evidence/F704-smb-delivery-samba.json) starts
C-SMB ([SMB delivery](docs/smb-delivery.md)): freightctl can deliver an
accepted file into a folder on a partner's Windows-style network share. It
works like an office in-tray behind glass. freightctl writes the letter at a
side desk under a "not ready" note (a hidden partial name), reads it back,
and only then slides it into the tray under its real name. The slide is
refused if a letter with that name is already there, even with different
capital letters, so nobody else's file is ever pushed out. Upstream go-smb2
always pushed, so freightctl carries a pinned copy with that one fix.
Everything said through the glass is sealed (SMB 3.1.1 encryption); a guard
refuses any unsealed frame, so a server that will not encrypt gets no
bytes. Stock Samba proves broken uploads, lost and refused renames, racing,
same-byte and swapped files, refused servers and forged receipts; 20 of 20
mutations are killed. A Windows Server or NAS share is still needed to
qualify the row.

[F703](docs/qualification/evidence/F703-saml-keycloak-sign-in.json) starts
I-SAML ([SAML sign-in](docs/saml-sign-in.md)): people can sign in to the
browser workspace through a SAML 2.0 identity provider such as Keycloak,
Entra ID or Okta. It works like a sealed letter of introduction the person
carries. freightctl writes "please introduce the bearer, reference _abc" and
seals the reference in that browser's cookie. The IdP writes back a letter
sealed with a signature freightctl has pinned in advance. freightctl reads
only the sealed letter, never the envelope around it (which defeats
signature wrapping), and accepts it only if it quotes this browser's
reference, names freightctl and its exact return address, and is still in
date. The person's groups then map to the same delegated, expiring account
that OIDC, LDAP and RADIUS sign-in use. Stock Keycloak proves replay,
tampering, an assertion meant for another service provider, a wrong pin,
over-delegation and group removal; 22 of 22 non-equivalent mutants are
killed. Commercial IdPs, encrypted assertions and single logout remain open.

[F702](docs/qualification/evidence/F702-gcs-delivery-testbench.json) starts
C-GCS ([Cloud Storage delivery](docs/gcs-delivery.md)): freightctl can
deliver an accepted file as one object into a partner's Google Cloud Storage
bucket, signing each request with a short-lived token made from a service
account key that never leaves the machine. It works like a claim ticket at a
parcel desk. The ticket (a resumable upload) is opened with the parcel's
fingerprints (MD5 and CRC32C) and the rule "only if the slot is empty"
(ifGenerationMatch=0). The pieces (8 MiB chunks) wait out of sight, and only
the last piece makes the desk check the whole parcel and shelve it. Nobody
else holds the ticket number, so nobody can slip in a piece. Afterwards
freightctl reads back every byte of exactly the shelved version (the
generation), so a parcel swapped in later never enters the receipt. Google's
own storage-testbench, driven by the operator's own Google client, proves
broken chunks, racing and swapped objects, trust refusals, lost
finalizations and forged receipts; 18 of 18 mutations are killed. The
testbench does not check credentials, so a real Google Cloud project is
still needed to qualify the row.

[F701](docs/qualification/evidence/F701-azure-blob-delivery-azurite.json)
starts C-AZURE ([Azure Blob delivery](docs/azure-blob-delivery.md)):
freightctl can deliver an accepted file as one block blob into a partner's
Azure Blob Storage container, with a shared access signature (SAS) that
never leaves the request's query string. It works like a jigsaw laid face
down: 8 MiB pieces (blocks) are staged invisibly, each fingerprinted with MD5
and the fingerprint echoed back, and the picture turns face up only when the
list of pieces (Put Block List) is handed in. That list is refused if a
picture already hangs in the frame. Unlike S3, Azure checks the list by
labels, not contents, and cannot say what a staged piece holds. So every
attempt stages all pieces again under fresh random labels, and a writer who
swaps a labelled piece before the commit is caught by the full read-back.
The delivery then stays ambiguous; it is never called delivered. Stock
Azurite, driven by the operator's own Microsoft client, proves broken
blocks, foreign and restaged blocks, racing and swapped blobs, SAS and trust
refusals, lost commits and forged receipts; 14 of 14 mutations are killed.
A real Azure account is still needed to qualify the row.

[F700](docs/qualification/evidence/F700-s3-delivery-minio.json) starts
C-S3-COMPAT ([S3-compatible delivery](docs/s3-delivery.md)): freightctl can
deliver an accepted file as one object into a partner's S3-compatible bucket,
inside the prefix their operator granted. It works like filling a storage
locker box by box. The boxes (8 MiB parts, each fingerprinted with SHA-256
and the fingerprint echoed back by the service) stay invisible until the
"move in" form (the completion) is signed. That form is refused if the
locker is no longer empty. After an interruption, only boxes whose
fingerprints match are kept. If the stamped form is lost, nothing is sent
again; freightctl only looks inside the locker. Stock MinIO with a
prefix-limited policy proves resume, foreign parts, racing and swapped
objects, refusals and forged receipts. The journey caught a real gap: an
ETag does not name one object, because the same bytes uploaded the same way
get the same ETag. The read-back now requires the delivery's metadata on the
GET as well. The same code also starts C-S3 (Amazon S3); a real AWS account
is still needed to qualify it.

[F699](docs/qualification/evidence/F699-radius-radsec-totp.json) starts
I-RADIUS ([RADIUS sign-in](docs/radius-sign-in.md)): a person can sign in
through a RADIUS server, including its "enter the code from your app" step.
freightctl is the front desk phoning the security office over a locked line
(RadSec: TLS 1.3, pinned both ways). It checks both of the office's seals on
every answer, so a forged "accept" is refused. It relays the office's
question as a one-time, two-minute ticket. On "accept", the office's group
labels become a short-lived, delegated account. The first run passed its TLS
refusals for the wrong reason: stock FreeRADIUS kept every closed connection
for 30 s and stopped answering after 16. freightctl now reuses at most four
connections, and the journey has controls that prove each refusal is real.
Stock FreeRADIUS with TOTP proves the full flow, replay, guessing, a stopped
server, removal, revocation and expiry. Fifteen mutations were killed.

[F698](docs/qualification/evidence/F698-icap-cicap-clamd.json) starts
S-ICAP ([ICAP antivirus service](docs/scanners.md#icap-antivirus-service-s-icap)):
freightctl can now hand files to a separate antivirus desk over ICAP, the
protocol proxies use, inside TLS 1.3 with a pinned CA. Before each file it
first hands over the harmless EICAR test file and requires a "found it"
from the same pinned engine label (ISTag), so a desk that stamps "clean"
without looking is caught. It sends the whole file and trusts only an
answer that comes after the last byte. PostgreSQL accepts a clean proof
only for the scanner kind and version the profile pinned. Stock c-icap and
ClamAV clamd prove clean, infected, infected-at-the-end, a refused early
answer, a stranger CA, a changed engine and an engine outage. Nine mutations
were killed.

[F697](docs/qualification/evidence/F697-remote-sftp-openssh.json) starts
C-REMOTE-SFTP ([outbound SFTP](docs/protocols/outbound-sftp.md#remote-sftp-storage-against-stock-openssh-f697)):
the same back-of-the-locker check against stock OpenSSH. A server with the
wrong key gets nothing. A name already taken is never overwritten. When the
line drops mid-upload, nothing was published, so freightctl waits its
backoff and tries again under a new name, keeping the broken copy. When only
the "done" answer is lost, it stays unsure, never resends, and a look-only
check confirms the exact file. Three mutations were killed.

[F696](docs/qualification/evidence/F696-remote-ftps-pureftpd.json) starts
C-REMOTE-FTP ([FTPS sending](docs/protocols/ftps-sending.md#independent-receiver-stock-pure-ftpd-f696)):
the FTPS delivery now meets a server freightctl did not write. Stock
pure-ftpd, in explicit and implicit builds, is the parcel locker; the test
opens it from the back to see what truly arrived. The exact bytes land, a
rename may replace an old file (as the contract says), and a killed upload
or a lost answer stays "unsure" and is never sent twice. Recovery only
looks, and leaves the server untouched. The FTPS client's stock receiver
test also passes against it. Three mutations were killed.

[F695](docs/qualification/evidence/F695-as3-send.json) starts P-AS3-SEND
([docs/as3.md](docs/as3.md#sending)): the same sealed pouch going the other
way. freightctl seals one file with our key, locks it with the partner's key
and drops it through the partner's FTPS night-deposit slot in one upload. It
writes "sending" in PostgreSQL before the first byte, so a cut upload or a
lost answer is never sent twice; an operator decides. The delivery completes
only when the partner's signed receipt, waiting in their pigeonhole, quotes
the exact seal fingerprint. Stock pure-ftpd (built non-root from the pinned
upstream release) and OpenSSL play the partner, freightctl also sends to its
own AS3 route, and eighteen mutations were killed. The Linux CI step is wired
and not yet observed.

[F694](docs/qualification/evidence/F694-as1-receipt-reconcile.json) lets
the AS1 mail drop finish a sent delivery the moment the partner's signed
receipt lands, like a post room stamping "delivered" when the receipt comes
in rather than waiting for someone to check the pigeonholes. It runs the
same read-only check as a named delivery operator. The partner's reply never
shows any delivery's state.

[F693](docs/qualification/evidence/F693-as3-receive.json) starts P-AS3-RECEIVE
([docs/as3.md](docs/as3.md)): a night-deposit slot on the FTPS server. The
partner drops one sealed AS3 pouch per upload into its route folder.
freightctl opens and checks it while the upload is closing, and says 226 only
after the file, its record and our signed receipt are on the shelf. A bad
pouch is refused with its reason and leaves nothing behind. The partner picks
the receipt up from the same folder, and nothing else can be written there.
OpenSSL plays the partner's AS3 system, and stock curl (Homebrew, built on
OpenSSL) is the partner's FTP client on this Mac, with the stand-in
forbidden. Twenty-one mutations were killed. Next: the Linux CI stock curl
run and AS3 sending.

[F692](docs/qualification/evidence/F692-as1-send.json) starts P-AS1-SEND
([docs/as1.md](docs/as1.md)): the courier pouch in the other direction. One
accepted file is signed with our key, locked to the partner's key and handed
to the partner's mail server over TLS 1.3. freightctl records its promise
after the server says "go ahead" and before the first byte. The server's 250
is only a ticket stub: the delivery waits, is never resent, and completes
only when the partner's signed receipt comes back through our AS1 mail drop
quoting the exact seal fingerprint. Stock nginx and Python smtpd play the
partner's server and OpenSSL the partner's AS1 system. The journey includes
a lost 250, and twelve mutations were killed. Next: STARTTLS and SMTP AUTH,
and reconcile when a receipt arrives.

[F691](docs/qualification/evidence/F691-as1-receive.json) starts
P-AS1-RECEIVE ([docs/as1.md](docs/as1.md)): a locked courier pouch by email.
An AS1 mail drop route opens only mail encrypted to our pinned key and sealed
by the agreed partner's pinned certificate, from the agreed address. The file,
a record of every hash and a signed SHA-256 receipt land in custody before the
partner hears 250. The receipt is rebuilt byte for byte on a resend. Stock
OpenSSL plays the partner and checks the receipt, stock curl and Python carry
the mail, and fifteen mutations were killed. Next: mail the receipt back and
send AS1 (P-AS1-SEND).

[F690](docs/qualification/evidence/F690-jetstream-delivery.json) starts P-MQ
([docs/jetstream-delivery.md](docs/jetstream-delivery.md)): registered mail
into a message queue. One accepted file becomes one NATS JetStream message on
its own subject, tracked by the delivery id. The send is promised in
PostgreSQL before the message leaves, and is confirmed by the stream's
acknowledgement plus an exact read-back. A lost acknowledgement is never
resent: reconcile only reads the shelf. The journey runs against the stock
nats-server, with independent review, a real lost acknowledgement and ten
killed mutations. Next: inbound queue intake, then the IBM MQ/JMS and Kafka
adapters.

[F689](docs/qualification/evidence/F689-approved-script-isolation.json) starts
W-SCRIPTS ([docs/script-isolation.md](docs/script-isolation.md)): a glovebox
for legacy scripts. `script-run` opens the box only for the exact script an
operator approved, in a digest-pinned container with no network, no writable
walls, no privileges and a fixed allowance of memory, processes, time and
output; only a completed run produces a file. Process creation now exists only
in `internal/isolation`, so importers cannot execute what they read. Next: bind
runs to custody revisions as a workflow processing step with stored approvals.

[F688](docs/qualification/evidence/F688-ldap-directory-sign-in.json) starts
I-LDAP ([docs/ldap-sign-in.md](docs/ldap-sign-in.md)): the club door checks the
member list. `POST /v1/ldap/sign-in` asks the directory over TLS 1.3 to check
the password, reads the person's groups and issues the same bounded, expiring
account as OIDC sign-in, now one shared delegation path. Stock OpenLDAP behind
stock nginx proves the TLS floor, enumeration-neutral refusals, the guessing
limit, over-delegation refusal, removal, revocation and expiry against real
PostgreSQL. Next: Active Directory hands-on and directory logins for SFTP and
FTPS.

[F687](docs/qualification/evidence/F687-oidc-directory-sign-in.json) starts
I-OIDC ([docs/oidc-sign-in.md](docs/oidc-sign-in.md)): the front desk accepts
a passport. `serve --oidc-config` sends people to the identity provider, checks
the signed ID token was issued by that IdP, for this client and this attempt,
and turns their directory groups into an expiring account that can never hold
more than the configured manager. Stock Dex over a task-owned OpenLDAP proves
login, replay and tamper refusal, over-delegation refusal, removal ending an
open session, restoration and expiry against real PostgreSQL. Next: other IdPs
hands-on, logout, a browser sign-in button and the comparison.

[F686](docs/qualification/evidence/F686-rogue-transfer-evaluation.json) starts
O-ROGUE ([docs/rogue-transfers.md](docs/rogue-transfers.md)): read the
loading-dock log, not the offices. `rogue-evaluate` checks exported flow
records against the sanctioned partners and listeners and names every
transfer nothing explains; a record it cannot read makes the answer
"incomplete", never "clean".

[F685](docs/qualification/evidence/F685-smtps-mail-drop.json) starts P-MAIL
with a mail drop ([docs/mail-drop.md](docs/mail-drop.md)): a locked slot in the
warehouse wall. A partner with a key emails files to `invoices@…`, and the
"250 OK" receipt comes back only once every attachment and the packing list
are on the shelf; a resend gets the same receipt, not copies. Stock curl and
Python smtplib prove it, including refusal of a smuggled second message.

[F684](docs/qualification/evidence/F684-download-authority-window.json) traces
that slow download. Every read of a stored file re-shows its ticket at the
door: PostgreSQL rechecks credential, scope and release, about 13 ms however
much is read. Downloads were reading 32 KiB per check; they now read the
256 KiB window that revocation is already promised at. Back-to-back runs halve
download p50; most of the two seconds was a busy shared machine.

[F683](docs/qualification/evidence/F683-transfer-load.json) starts O-LOAD with
`freightctl transfer-load` ([docs/transfer-load.md](docs/transfer-load.md)), a
bridge test with a known number of trucks: it reports verified throughput,
latency percentiles, admission refusals and real failures separately. First
numbers on this shared Mac: overload is refused cleanly with no wrong bytes, and
a 256 KiB download takes about two seconds, which is a slow path to investigate.

[F682](docs/qualification/evidence/F682-perimeter-gateway.json) starts the
perimeter gateway (E-GATEWAY, [docs/gateway.md](docs/gateway.md)). It is a mail
slot in the outer wall: the DMZ edge accepts connections on labelled routes and
hands them, still sealed, to a courier that dialled out from inside. Only the
inside link knows where each label leads, client TLS and SSH are never opened
at the edge, and nothing is written there. Stock curl and scp cross separate
processes to the real API and SFTP server. FTPS data channels, client-address
forwarding, live rotation and redundant edges remain open.

W-SYNC now links its existing pieces: a producer's ready manifest is the
explicit "this batch is complete" signal ([F038](docs/qualification/evidence/F038-remote-collection.json),
[F039](docs/qualification/evidence/F039-scheduled-arrivals.json)), and folder sync
keeps both versions of a conflict and never copies a deletion
([F680](docs/qualification/evidence/F680-folder-sync.json)). A server-side
scheduled sync task against a remote endpoint remains open.

[F681](docs/qualification/evidence/F681-frozen-worker-fencing.json) starts
R-ACTIVE ([docs/protocols/outbound-sftp.md](docs/protocols/outbound-sftp.md)).
A worker frozen mid-transfer is a courier asleep holding a parcel: after its
lease runs out a second courier gets a higher fence number and delivers once,
and when the first wakes every step it tries is refused. A real frozen
delivery-work process, a stock OpenSSH receiver and saturated stream capacity
prove it; the Go checks and the database trigger each refuse the stale worker.
Measured sustained load, multi-host failover and a JSCAPE comparison remain open.

[F680](docs/qualification/evidence/F680-folder-sync.json) adds folder sync
(H-SYNC, [docs/sync.md](docs/sync.md)). `freightctl sync` keeps a local folder
and a freightctl folder in step like two copies of a shared binder: a 0600 state
file remembers the last version both sides agreed on, so a change on one side is
copied with a revision guard, a change on both sides keeps both versions and asks
a person, and a deletion is reported but never copied. The real HTTPS/PostgreSQL
journey passes and three unsafe mutations fail it. A background watcher, browser
view, approved deletion propagation and a GoDrive comparison remain open.

[F679](docs/qualification/evidence/F679-plain-ftp-compatibility.json) adds
plain FTP as an explicit compatibility option (P-FTP,
[docs/ftps.md](docs/ftps.md)). Plain FTP is a postcard: the password and file
are readable on the way, and a cut connection can look like a finished file.
So it stays off unless the operator turns it on and names the client
networks. Only a credential confined to one folder that can just move files may
log in that way. Administrators and credentials that can deliver or run
workflows are refused even with the right password. Every session greets with
a warning and is journaled as `ftp-plain`. Stock `curl` sends, lists and
fetches exact bytes against real PostgreSQL, every bypass is refused, and
`AUTH TLS` still works on the same port. Owed: other stock clients, production
listeners and a licensed GoAnywhere comparison.

[F678](docs/qualification/evidence/F678-scheduled-arrival-attention.json) puts
calendar-expected files on the operator's **Attention** list (O-MONITOR). A
scheduled arrival is like a delivery van due at 9:00. The new `arrival_missing`
section says when it is `late`, when the cutoff passed with nobody writing it
down (`missed_deadline`, which is how a stopped schedule worker looks), when
the cutoff was recorded `missing`, when a ready file `expired` unrun, and when a
failed probe waits for a retry (`attention`). The instants come from the
database, not the worker. The same counts feed Prometheus metrics and two new
shipped alerts. Before this, only ad hoc collections were listed. A long
schedule name or a "probe(s)" detail would also have broken the browser view;
both are fixed and tested. O-MONITOR now links its F639–F655 evidence and moves
to implementing. Still owed: failed-probe and expired arrivals driven end to
end, stock Prometheus evaluation in CI, and a licensed JSCAPE comparison.
Notifications rely on stock Alertmanager's retries, not a freightctl sender.

[F677](docs/qualification/evidence/F677-secure-forms.json) adds secure forms
([docs/forms.md](docs/forms.md)). A secure form works like a locked drop box
with a printed form on it. The owner picks the questions, the folder the box
empties into, the file types and size that fit, and the approved workflow that
runs on every file. Someone without an account opens the link, answers, and
sends one file. The file is stored only if it arrives exactly as declared
(same size and SHA-256 fingerprint), and then exactly one workflow run starts
on it. PostgreSQL (migration 92) checks each step against its event and the
owner's live access, so closing, expiry, a full form or a change to the owner
stops the link. Store, stock-curl HTTPS, CLI and a two-profile native browser
run pass; 12 of 12 source mutations are killed. H-FORMS is implementing.
Scanning submitted file contents under an intake policy, email delivery, list
pickers, browser uploads over 1 GiB, native Linux/Windows browser runs and the
GoAnywhere Secure Forms comparison remain open.

[F676](docs/qualification/evidence/F676-guest-accounts.json) adds temporary
guest accounts ([docs/guests.md](docs/guests.md)). A guest account works like a
visitor badge. An account manager decides which folders a colleague may hand
out badges for. The colleague invites someone outside the company into one of
those folders, with list, read and/or write, for up to 30 days. The guest
collects the badge once, with a link and a separate passcode, gets their own
credential file, and then signs in like anyone else. PostgreSQL (migration 91)
checks the guest at every sign-in and request: if the delegation narrows or is
withdrawn, or the inviter loses access or is revoked, the guest is suspended at
once. Store, stock-curl HTTPS, two-account CLI and a three-profile native
browser run pass; 8 of 10 source mutations are killed and 2 are equivalent.
H-TEMP is implementing. Email delivery, external identity for guests, an open
SFTP/FTPS session under suspension, native Linux/Windows browser runs and the
MOVEit temporary-user comparison remain open.

[F675](docs/qualification/evidence/F675-guest-packages.json) adds guest
packages ([docs/packages.md](docs/packages.md)). A package works like a sealed
box with a list taped to the lid. The sender packs 1 to 32 exact file versions
and names a colleague, who must sign that exact list before the box opens. The
recipient, who has no account, gets a link and a separate passcode. These open
this box only: no folders, no other packages, no other links. Each file has
its own download limit. PostgreSQL (migration 90) recomputes the list's
fingerprint from its rows at approval and lets only the named approver decide.
It closes the package if the sender's or the approver's authority changes,
even mid-download. Store, stock-curl HTTPS, two-account CLI and a
three-profile native browser run pass, and all 19 source mutations are killed.
H-GUEST is implementing. Email delivery, guest identity, approval policy
options, native Linux/Windows browser runs and the MOVEit Ad Hoc comparison
remain open.

[F674](docs/qualification/evidence/F674-route-index.json) publishes
[docs/api/openapi.json](docs/api/openapi.json) ([docs/api.md](docs/api.md)):
one OpenAPI 3.1 index of all 269 HTTPS routes. It works like a building
directory printed from the builder's own record of every door. The server
records each route as it registers it, and a test fails if the committed index
differs by one byte. Then every protected route is tried over real HTTPS:
with no key (401), with a real key for another tenant or partner (never
success), and with the master key but an empty command (never success, never
a server error). O-REST is implementing. Body schemas for 186 routes,
independent OpenAPI validation and the MOVEit comparison remain open.

[F673](docs/qualification/evidence/F673-share-links.json) adds share links
([docs/shares.md](docs/shares.md)). They work like a station locker: one exact
file revision, a link key carried after `#` so it never reaches logs, and a
separate passcode, both kept only as fingerprints. Links have an expiry, a
download limit, a five-failure lock and recall. PostgreSQL (migration 89)
binds each link to the creator's current credential and records every
download as admitted, started, then completed or interrupted. Every 256 KiB
read rechecks the link, so a recall stops a download in progress. The store,
stock-curl HTTPS, CLI and a two-profile native Brave run pass. H-SHARE is
implementing. Range/resume, secure mail, upload requests, guest identity,
native Linux/Windows browser runs (owed in CI) and the GoAnywhere comparison
remain open.

[F672](docs/qualification/evidence/F672-local-mfa.json) adds two-step
sign-in ([docs/mfa.md](docs/mfa.md)). It works like a second lock whose
six-digit combination changes every 30 seconds: standard TOTP codes, a seed
sealed under a key kept outside PostgreSQL, ten single-use recovery codes, a
15-minute lockout and administrator reset. Migration 88 makes PostgreSQL
itself refuse a browser session for an enrolled account unless that sign-in
just used a fresh code. Store, HTTPS, CLI and native-browser journeys pass on
real PostgreSQL, with independent Python and Node authenticators. WebAuthn,
RADIUS, identity-provider MFA, protocol-credential MFA, key rotation and the
GoAnywhere comparison remain open.

[F671](docs/qualification/evidence/F671-d29ab1d-terminal-ci.json) records
the 18 finished CI runs for d29ab1d: 14 green, 4 red, nothing new on security.
macOS unit checks ran and passed this time. The Linux reds are the same stale
table count; the next push corrects it alongside the new MFA tables.

[F670](docs/qualification/evidence/F670-collection-overwrite-postgresql-runs.json)
runs the collection-overwrite journeys that F425 could only compile, now on
real PostgreSQL. Whole-folder replacement over API and CLI passes with no
merge, and every refusal leaves both folders untouched.

[F669](docs/qualification/evidence/F669-worker-trace-logging.json)
gives workers a tracking number you can see. A delivery worker or canary run
can log and export each outbound attempt with its `trace_id`. Search the
receiver's log for that ID to find the other side.

[F668](docs/qualification/evidence/F668-browser-deletion-ledger.json)
adds the ledger to the browser's Retention tab. Save it as the same file the
CLI writes, or choose a saved ledger and, after confirming, delete its exact
bytes again.

[F667](docs/qualification/evidence/F667-deletion-ledger-https-mcp.json)
puts the shredding orders on HTTPS and MCP. Callers and agents read the ledger
page by page and re-apply it in trays of at most 100 exact entries, each under
their own credential.

[F666](docs/qualification/evidence/F666-retention-restore-drill.json)
runs the fire drill for real. Stock `pg_dump` backs up a throwaway database,
and stock `pg_restore` brings it back after a later deletion. The deleted
bytes come back as expected, and re-applying the ledger deletes exactly those
again.

[F665](docs/qualification/evidence/F665-deletion-ledger.json) keeps a
copy of the shredding orders outside the backups. `retention-ledger-export`
lists every deleted file's ID, size and SHA-256. After a whole-system restore,
`retention-ledger-reapply` deletes those exact files again, still blocked by
legal holds.

[F664](docs/qualification/evidence/F664-restore-resurrection-guard.json)
stops a backup from quietly undoing a deletion. Restoring a carried bundle
into the same partner is refused for a file whose bytes that partner deleted,
before anything is stored. Whole-system restores from before a deletion still
bring the bytes back, so operators must re-apply later deletions.

[F663](docs/qualification/evidence/F663-outbound-trace-propagation.json)
writes the trace number on outgoing parcels too. Deliveries, WebDAV
collection reads and AS2 receipt callbacks send a `traceparent`, so the
receiver's logs share freightctl's trace ID. A second real freightctl server
over HTTPS shows it: its span names the sender's span as parent. SFTP and FTPS
cannot carry it.

[F662](docs/qualification/evidence/F662-4dd06c3-terminal-ci.json) records
the 19 finished CI runs for 4dd06c3: 14 green, 5 red, nothing new on security.
The stock Prometheus, Grafana, Alertmanager and Collector run is green. The
long-red Linux FTPS recovery tests all stop at one stale count: a test expects
82 database tables and there are now 89, so it never reaches its real checks.
That fix waits for the finishing pass.

[F661](docs/qualification/evidence/F661-transfer-canary.json) adds a
transfer canary, so "the server is up" and "a file can move" are measured
separately. `freightctl transfer-canary` posts fresh random bytes through the
real HTTPS listener, reads them back, checks every byte and deletes them. It
writes a metrics file and ships five alerts. Real PostgreSQL and HTTPS prove
it catches altered bytes, a lying receipt and an untrusted listener. Stock
promtool checks of the alerts run in CI only.

[F660](docs/qualification/evidence/F660-retention-expiry-sweep.json) proves
the expiry sweep actually deletes an old file. The test moves three files'
arrival eight days back: the plain one is deleted, the held one and the one
still at a path are left alone.

[F659](docs/qualification/evidence/F659-mcp-retention-tools.json) lets agents
use retention through six MCP tools with their own credential. An agent can
delete a file only by naming its exact SHA-256, so it cannot delete something
other than what it looked at.

[F658](docs/qualification/evidence/F658-browser-retention.json) adds a
Retention tab in the browser. It shows the policy and one file's state, places
and releases holds, and deletes only after an explicit confirmation, with no
delete control while a hold is active. It is tested in a real browser engine
with canned responses.

[F657](docs/qualification/evidence/F657-retention-legal-hold-deletion.json)
starts retention. A partner sets how long files must be kept; a legal hold
freezes one file; deletion finds and removes every stored copy, even another
user's half-finished upload pieces, then keeps the size, SHA-256 and history.
HTTPS and CLI pass on real PostgreSQL. Browser controls, backups and Linux and
Windows runs remain open; this is logical deletion, not secure erasure.

[F656](docs/qualification/evidence/F656-b1ec5e4-terminal-ci.json) records
b1ec5e4's CI: 13 of 18 green. Two new reds were ours and are fixed locally:
unformatted Go and a cryptography import outside internal/crypto.

[F655](docs/qualification/evidence/F655-attention-metrics-alerts.json) turns
the attention list into Prometheus counters a tenant can alert on: missing
files, expiring credentials, held files, stuck deliveries. It also fixes the
browser rejecting an overdue report schedule. Stock Prometheus runs in CI.

[F654](docs/qualification/evidence/F654-alertmanager-delivery.json) ships an
Alertmanager routing file: critical alerts page, the rest open tickets. In CI,
closing custody storage must page a real webhook through stock Prometheus and
Alertmanager; that run is owed once pushed.

[F653](docs/qualification/evidence/F653-grafana-dashboard.json) ships a
ten-panel Grafana dashboard. A test rejects panels querying metrics that do
not exist; stock Grafana runs every query in CI once pushed.

[F652](docs/qualification/evidence/F652-otlp-span-export.json) sends one
OpenTelemetry span per request to a collector, carrying route patterns only.
A full queue drops spans instead of slowing transfers. The stock-collector CI
check has not run yet.

[F651](docs/qualification/evidence/F651-stock-prometheus-preparation.json)
prepares a CI check where real Prometheus (pinned image) validates the rules
and scrapes freightctl over TLS with the token. It has not run yet.

[F650](docs/qualification/evidence/F650-prometheus-alert-rules.json) ships
nine Prometheus alert rules. A test fails if any rule names a metric the
server does not export; PromQL itself still needs promtool.

[F649](docs/qualification/evidence/F649-ca47a3e-terminal-ci.json) records
ca47a3e's 18 terminal CI runs: 13 green, 5 long-standing red gates, and no
new security finding.

[F648](docs/qualification/evidence/F648-dependency-and-capacity-metrics.json)
adds dependency and capacity signals to metrics: whether PostgreSQL and
custody storage answer, and how full custody is against its quota.

[F647](docs/qualification/evidence/F647-missing-file-attention.json) adds
the missing-file alarm. An expected partner file whose cutoff passed was
previously invisible: the job just stayed "queued". Attention now lists it,
plus collections about to miss their cutoff.

[F646](docs/qualification/evidence/F646-trace-context-logs.json) joins
request logs to callers' distributed traces via W3C `traceparent`; malformed
headers start a fresh trace. Exporting spans to a collector is still open.

[F645](docs/qualification/evidence/F645-structured-request-logs.json) adds
one JSON log line per request, keyed by a server-made `X-Request-Id` a user
can quote. Lines carry route patterns, never tenant IDs, paths or tokens.

[F644](docs/qualification/evidence/F644-process-metrics.json) adds opt-in
`GET /metrics` in Prometheus text format, behind a scrape token. It counts
requests by route pattern, never by tenant or file, and shows admission,
database pool, readiness and runtime gauges. Tracing, dashboards and alert
rules are open.

[F643](docs/qualification/evidence/F643-delivery-attention-ordering.json)
proves deliveries needing a decision are listed ambiguous first, then blocked,
then retry, with exact attempt counts; finished deliveries are not listed.

[F642](docs/qualification/evidence/F642-held-file-attention.json) proves
the held-files attention section with files the real intake checks held and
rejected. It shows exact state and code, never file contents, and only to
the owning account.

[F641](docs/qualification/evidence/F641-browser-attention.json) puts the
attention list in the browser. Sections you cannot read say "Not shown to
you", never "nothing to do"; forged responses that hide work are refused. Brave
renders it locally; the native Chrome/PostgreSQL phase awaits CI replay.

[F640](docs/qualification/evidence/F640-delivery-and-held-attention.json)
adds blocked, ambiguous and retrying deliveries and held intake files to
attention, under each domain's existing read authority. A real blocked
delivery is listed exactly; held/ambiguous paths still need end-to-end cases.

[F639](docs/qualification/evidence/F639-operational-attention.json) adds a
permission-filtered attention list over HTTPS and CLI. It shows credentials
expiring within the horizon, report schedules overdue because no worker
claimed them, and missed report windows. Real PostgreSQL proves exact
selection; hidden sections read `visible:false`, not empty. Alert delivery,
metrics and the remaining alert kinds are open.

[F638](docs/qualification/evidence/F638-runtime-readiness.json) adds `GET
/readyz`, separate from `/healthz` liveness. It reruns the startup database
isolation and migration gate and checks storage identity. Real PostgreSQL shows
503 naming the failed check when forced RLS is weakened or storage is lost, and
200 after restore. It never claims a transfer completes; metrics, tracing and
alerts remain open.

[F637](docs/qualification/evidence/F637-native-scheduled-report-preparation.json)
prepares the native Chrome/PostgreSQL journey to schedule the saved report in
the browser. The harness runs the real worker at the due instant, then the
browser retrieves the signed result and stock OpenSSL verifies it. The local
form harness passes in Brave; the native GitHub replay is due.

[F636](docs/qualification/evidence/F636-report-schedule-https-browser.json)
adds HTTPS and browser schedule controls on the same store transitions. Real
PostgreSQL over TLS checks CSRF, bearer replay, reader refusal, stale-revision
409 and exact retrieval of a worker-signed result. Browser checks refuse forged
windows and off-cadence schedules before offering files. Requests never sign.
A served-Chrome journey, supervised worker, retention, delivery and native
replay remain open.

[F635](docs/qualification/evidence/F635-report-schedule-worker-cli.json) adds
the first unattended report worker and CLI schedule controls. Real PostgreSQL
shows an unconfigured worker journaling two expired windows and stopping. A
second worker then recovers the expired lease and signs both due windows
exactly once. Paused schedules and other tenants are untouched. Through the
CLI, a created schedule is signed once, exported with exact selectors and
verified by stock OpenSSL; stale pause revisions are refused. HTTPS/browser
controls, a supervised service, retention, delivery and native replay remain
open. [F634](docs/qualification/evidence/F634-fcd3f55-terminal-ci.json) records
all17 `fcd3f55` runs terminal:13 passed,four failed. DAV repeated only the
three known rclone advisories; Linux Go/PostgreSQL, artifact receive browser
and Windows unit remain red for FINISH diagnosis.

[F633](docs/qualification/evidence/F633-scheduled-signed-results.json) adds
migration86 for immutable actor-owned scheduled-report results. A live fenced
claim now signs one saved-definition due window, stores exact envelope bytes
and digest, and advances the schedule in the same PostgreSQL transaction.
Fresh PostgreSQL and stock OpenSSL verify the signed rows and zero bucket;
tampered signatures, stale claims, runtime rewrites, unprojected completion
events and other-tenant reads are refused. The 86-table/85-forced-RLS clone
check and prior due-claim regressions pass. Unattended polling, result
retention, delivery, user surfaces and native replay remain open.

[F632](docs/qualification/evidence/F632-report-due-claims.json) adds
event-bound report due claims in migration85. Real PostgreSQL verifies exact
missed-window counts, a bounded lease, one winner under concurrent claims,
expired-worker fencing, stale-claim refusal and unchanged 85/84 table/RLS
isolation. The `1cb79e4` CI batch is terminal:12 passed,five failed.
Windows/Linux source vulnerability jobs passed;the macOS source job was
cancelled without a failed scan step. DAV repeated the three known rclone
advisories. No automatic polling, signed run storage, retention, delivery or
schedule surfaces are claimed; native replay of this source remains due.

[F631](docs/qualification/evidence/F631-terminal-report-source-ci.json)
records all17 original `8de370a` CI workflows terminal:seven passed and ten
failed. Source vulnerability configurations passed; both stock DAV security
gates repeated the three known rclone advisories. The new FTPS consent/core
failures came from the stale migration82 metadata profile. The Linux suite
also refused an83-table/82-RLS workflow fixture before its isolation tests;
the corrected 85/84 invariant passed a fresh real-PostgreSQL clone test and
the original reviewed-onward regression locally. The other original runtime
failures remain red; the corrections need native replay.

[F630](docs/qualification/evidence/F630-report-schedule-store-and-ci-profile.json)
adds migration84 for actor-owned fixed-UTC activity report schedule plans.
Fresh real-PostgreSQL tests pass for event-bound create/pause/resume,
idempotency, actor isolation, revision/fence refusal and migration integrity.
The focused due-time test records expired windows. The CI metadata profile now
matches migrations84 and 85/84 metadata/forced-RLS tables; local metadata and
FTPS refusal contracts pass. In the prior `8de370a` CI batch, the stale
schema82 profile caused registered FTPS consent and core refusal-contract
failures before their journeys. The batch remains underway, so this repair
has no native replay. Unattended execution, signed result retention and
delivery, schedule surfaces and J12 remain open.

[F627](docs/qualification/evidence/F627-saved-activity-report-definitions.json)
adds immutable actor-owned report definitions in migration83. A saved selector
uses a bounded rolling window; each manual run fixes it to current PostgreSQL
time before the signed export. Browser,HTTPS and CLI use root audit_read and
the same normalized selector contract. Fresh real-PostgreSQL store/API/CLI
tests, browser controls,TypeScript and affected static checks pass. Automatic
scheduled runs,retention and delivery remain open. The preceding `0a113b4`
CI batch is still underway; its native artifact-browser workflow passed.
[F628](docs/qualification/evidence/F628-native-saved-report-preparation.json)
extends the native served-browser/PostgreSQL journey to save, list and run
the rolling report, download both files, and independently verify the signed
counts with stock OpenSSL. Strict summary fields make omission a red gate.
Native execution on this new source remains due.
[F629](docs/qualification/evidence/F629-0a113b4-terminal-ci.json)
records all18 original `0a113b4` workflows terminal:14success,fourfailed.
The native artifact browser and its strict signed-report export gate passed.
Core/source security passed. DAV source scans blocked on the same three known
rclone advisories on both architectures. Native Linux passed its full
PostgreSQL steps but failed the stock FTPS producer journey and metadata
restore. Windows unit and x86 FTPS receiver jobs failed;GitHub marked the
macOS unit job canceled. New saved-definition source still needs CI replay.

[F445](docs/qualification/evidence/F445-resume-native-terminal.json) preserves
all17 original workflows/37 terminal jobs:33success,fourfailed. All16 named
baseline security gates and both full stock DAV acquisition bundles pass.
Both native bearer/Basic source profiles pass at schema66. Direct delivery fails
on both architectures:stock rclone overwrites an existing exclusive stage;
the recovery proof mistakes the worker's ErrState refusal for a restart.
Rclone is unqualified for the required send contract. Preserve that failure and
all conditions;correct the recovery proof around unchanged database/network
state and qualify an independent condition-enforcing receiver. Older discovery,
receive/local-browser failures and all final-source outcomes remain owed.

F446 corrects the new lost-reply proof to require exact ErrState refusal and
unchanged complete metadata,receiver bytes and read/write counts. Focused old-
predicate red→green and affected static/compile checks pass. Production worker
code is unchanged;native replay remains owed. Rclone delivery remains unqualified.

F447 records the confirmed owner-only push to `010a3a2` and fifteen original
attempt1 workflows. New security gates block on reachable GO-2026-6859 in the
Go1.27.3 HTTP stack;Go1.27.4 contains the fix. The x/crypto OpenPGP notice is
module-only,not called. The original failures are preserved.

[F448](docs/qualification/evidence/F448-go-http-security-patch.json) pins Go
1.27.4 for freightctl builds and CI. The native macOS ARM build and live
`govulncheck` source scan pass with zero reachable findings. The converter
still fails on a reachable test finding. Original Linux, Windows, macOS and
stock rclone security gates require replay on the patched source.

[F449](docs/qualification/evidence/F449-dav-stage-create-ack.json) requires
the DAV client to receive a complete exclusive-create acknowledgment before
it reads or moves the stage. Loopback TLS tests confirm that pre-existing
matching bytes cannot authorize a MOVE. Final-path reconciliation remains
read-only. An independent receiver that enforces the same contract is still due.

[F452](docs/qualification/evidence/F452-operator-text-disclosure.json) suppresses
freeform AI requirements containing recognized credential fields. Older
text-bearing approvals fail the current-policy check before endpoint contact.
Six synthetic disclosure regressions pass. The exact native x86 PostgreSQL
regression also passes at `6412db0`. The same job's peer-image scan encountered
the two Debian glibc advisories again. [F460 replay](docs/qualification/evidence/F460-x86-disclosure-and-image-replay.json)

[F453](docs/qualification/evidence/F453-original-ci-terminal.json) records
15 original workflows and 31 jobs at `010a3a2`. Twenty-two jobs passed.
Both Linux PostgreSQL suites passed, then both independent peer-image
scans blocked on CVE-2026-100290 and CVE-2026-115819 in Debian glibc.
Debian still lists the pinned release as vulnerable. The receive browser
failure, Go source failures and stock DAV security failures remain recorded.

[F454](docs/qualification/evidence/F454-native-push.json) records the verified
fast-forward to `6412db0`. Gitleaks passed across all seven outgoing
commits. [F457](docs/qualification/evidence/F457-patched-native-replay.json)
records passing Go source security gates on all tested platforms. Both native
DAV jobs pass PostgreSQL recovery and bearer/Basic collection. Stock rclone
application and delivery remain failed. Both x86 FTPS receiver sandbox
failures recurred.

[F462](docs/qualification/evidence/F462-verified-terminal-batch.json)
records all 19 original workflows at `6412db0`. Thirty-five of 43 jobs
passed. Both PostgreSQL suites passed, including the AI disclosure refusal.
Both peer-image gates still block on the two Debian glibc advisories.

[F461](docs/qualification/evidence/F461-dav-custody-peer.json) binds DAV PUT
and MOVE to separate receiver receipt keys. Nine loopback TLS tests pass,
including the lost-reply check. [F465](docs/qualification/evidence/F465-native-dav-setup-refusal.json)
records both original native direct-custody failures. Each stopped while
setting the receiver's private staging mode, before a delivery was queued.
The native transfer and collision checks remain due.

[F463](docs/qualification/evidence/F463-owner-source-batch.json) records the
fast-forward to `2d10f84` under the owner identity. Gitleaks found no leaks
in the nine outgoing commits. [F470](docs/qualification/evidence/F470-terminal-native-and-disclosure-red.json)
records all 18 originals and 41 jobs, with 33 passing. Both full PostgreSQL
suites fail the mixed-delivery preview privacy assertion before endpoint
contact. The prior approval refusal passes. Both peer-image scans still
block on the two unfixed Debian glibc advisories.

[F474](docs/qualification/evidence/F474-overlapping-operator-text-redaction.json)
repairs the mixed-delivery disclosure failure. It masks overlapping private
paths and credential patterns as a single range. The original real
PostgreSQL test and both prior-policy refusal cases pass locally against a
synthetic responder. Native Linux replay remains due.

[F475](docs/qualification/evidence/F475-guarded-native-batch.json) records the
fast-forward to `b1145f2` after all previous originals finished. Gitleaks
reported zero leaks across all twelve outgoing owner commits. The new native
replay is underway.

[F483](docs/qualification/evidence/F483-x86-native-peer-advisories.json)
records the first x86 replay at `b1145f2`. The full PostgreSQL step and
the original AI disclosure regression pass. The independent peer image
gate blocks on five glibc advisories, three newly in the feed. Debian
lists all five as vulnerable in trixie. The original ARM replay also
passed the PostgreSQL regression and blocked on the same five advisories.
[F485](docs/qualification/evidence/F485-arm-native-peer-advisories.json)

[F487](docs/qualification/evidence/F487-original-native-batch-terminal.json)
records all 17 original workflows at `b1145f2`. Both full PostgreSQL
suites and the Windows and macOS checks passed. Five of 37 jobs failed
across the two peer-image scans, two DAV jobs and the receive browser.
Each original remains in the record.

[F488](docs/qualification/evidence/F488-guarded-portability-native-batch.json)
records the guarded fast-forward to `b7b0eb5`. All 13 outgoing commits
use the owner identity. The pre-push Gitleaks check found zero leaks.
Nineteen original workflows are now tracking the portability candidate.

[F496](docs/qualification/evidence/F496-native-security-runner-cancellation.json)
records the native source-scan matrix at `b7b0eb5`. Windows and Linux ARM
passed. GitHub marked the macOS ARM job canceled with no assigned runner
and no recorded steps. The macOS scan remains unverified.

[F498](docs/qualification/evidence/F498-native-peer-glibc-replay.json)
preserves the original `b7b0eb5` x86 image scan. The same five glibc
advisories block the peer image. The native x86 PostgreSQL step was
skipped after the FTP engine step failed. An official Node Alpine image
has pinned x86 and ARM manifests as replacement inputs.

[F499](docs/qualification/evidence/F499-shell-free-node-musl-runtime.json)
verifies the pinned ARM Node executable in a shell-free Alpine runtime.
It runs as UID 65532 with WebCrypto and all four complete Alpine package
records. Emulated x86 inspection identifies an additional `libatomic`
dependency. Build and exercise the full OpenPGP peer, then run fresh
enforcing scans on native ARM and x86.

[F500](docs/qualification/evidence/F500-stock-alpine-openpgp-peer.json)
assembles the full locked OpenPGP.js peer with the stock Node executable and
complete Alpine package records. Local ARM runs passed all eight encrypted
FTPS cases with real PostgreSQL, including lost-reply recovery and independent
authenticated readback. The x86 runtime probe passed under emulation. The
native Linux jobs still owe exact builds, workflow replay and enforcing scans.

[F501](docs/qualification/evidence/F501-portability-native-batch-terminal.json)
preserves all 19 original `b7b0eb5` workflows and 43 jobs. Eleven workflows
passed. GitHub marked two macOS jobs canceled before recording any steps.
ARM passed all eight encrypted FTPS recovery cases inside the broader failed
PostgreSQL suite. Its enforcing image scan blocked on the same five glibc
advisories as x86. No original was replaced or rerun.

[F502](docs/qualification/evidence/F502-guarded-alpine-peer-source-batch.json)
records the fast-forward to `f58dd14` after all preceding originals finished.
Gitleaks found zero leaks across all 14 outgoing owner commits. The 18 observed
original workflows include the native Alpine peer build, encrypted FTPS replay
and enforcing image scan. The active stock peer and browser workflow had no
run for this source at the first observation.

[F504](docs/qualification/evidence/F504-native-source-and-peer-build.json)
records the original stock peer workflow after it appeared. The three native
source scan jobs passed, including macOS ARM. Both native Linux Alpine peer
builds passed. The encrypted workflow replay and enforcing scans remain due.

[F506](docs/qualification/evidence/F506-native-arm-alpine-peer-pass.json)
records the original ARM Alpine peer image scan with zero findings and zero
suppressions. All eight dedicated encrypted FTPS cases passed. The full ARM
PostgreSQL suite still failed. Native x86 scan and runtime results remain due.

[F507](docs/qualification/evidence/F507-alpine-peer-native-batch-terminal.json)
records all 19 original `f58dd14` workflows and 43 jobs. Both native Alpine
peer scans passed with zero findings and suppressions. Both dedicated
encrypted FTPS replays passed. Both full PostgreSQL suites and the other
listed original runtime failures remain open.

[F508](docs/qualification/evidence/F508-guarded-operator-provisioning-batch.json)
records the guarded fast-forward to `2e14bef` after all 19 preceding originals
finished. Gitleaks found zero leaks across all six outgoing owner commits.
The initial 17 original runs include native schema 67 replay.

[F509](docs/qualification/evidence/F509-stock-ftps-producer-exchange.json)
replays the FTPS collection to agent to stock OpenSSH journey from an
independent Alpine vsftpd producer. Explicit and implicit TLS 1.3 both pass
with real PostgreSQL and stock curl. Each producer records one authenticated
session and two complete downloads, and its original bytes remain unchanged.
The stock listener exited with status 139 after serving the bytes in both
witnessed standalone runs.

[F510](docs/qualification/evidence/F510-supervised-stock-ftps-producer.json)
reproduces the standalone exit with an independent OpenSSL client after FTP
login and `QUIT`. Stock BusyBox `inetd` then starts one stock vsftpd process per
connection. That listener stays up across two complete journeys per TLS mode
with the same TLS and read-only controls. Standalone stability, native Linux
freightctl replay and the other AX-J02 profiles remain open.

[F511](docs/qualification/evidence/F511-operator-provisioning-originals-terminal.json)
records all 17 original workflows at `2e14bef`. Twelve passed. Both native
PostgreSQL, both JSON custody, both independent DAV and the receive browser
jobs failed. The Linux ARM and Windows source scans passed. GitHub canceled the
macOS scan before it assigned a runner or recorded a step.

[F512](docs/qualification/evidence/F512-guarded-stock-producer-batch.json)
records the fast-forward to `0d1e20d` after all 17 preceding originals
finished. The enabled Gitleaks guard found zero leaks across three owner
commits. The first snapshot shows 15 original runs for the new candidate.

[F513](docs/qualification/evidence/F513-native-stock-ftps-producer-harness.json)
turns the supervised replay into a checked-in harness and adds it to the
native Linux ARM and x86 matrix. Both modes passed locally on macOS ARM with
the pinned stock producer and real PostgreSQL. The runner step still needs
its own native outcomes.

[F514](docs/qualification/evidence/F514-stock-producer-originals-terminal.json)
records 15 terminal first-attempt workflows at `0d1e20d`. All three native
source scans and both independent OpenPGP peer scans passed. Seven jobs across
PostgreSQL, JSON custody, DAV and the browser remain red.

[F515](docs/qualification/evidence/F515-guarded-native-ftps-producer-harness-push.json)
records the guarded fast-forward to `8403038` after all 15 preceding originals
finished. Gitleaks found zero leaks across two owner commits. Native run
`44374127362` carries the ARM and x86 supervised producer steps.

[F516](docs/qualification/evidence/F516-stock-sftp-source-agent-exchange.json)
replays a read-only stock OpenSSH source through governed collection, scoped
HTTPS access, an agent-owned copy and separate approval to send to another
stock OpenSSH daemon. Source access uses one authenticated session. The
producer credential cannot write, and the source files remain unchanged.
Native Linux and the remaining interfaces and recovery cases stay open.

[F517](docs/qualification/evidence/F517-stock-collection-https-exchange.json)
uses stock curl for collection, endpoint enrollment, offer, copy and onward
work. HTTP and CLI source review agree. The CLI recovers the HTTP copy receipt
after the receive view closes. Repeated HTTP commands keep the original
receipts, and the revoked route refuses queued work before peer contact.

[F518](docs/qualification/evidence/F518-operator-connection-provisioning-https.json)
adds the operator's HTTPS provision and revoke command over the existing
typed service. The stock replay verifies the current authority check,
cross-partner refusal, exact recipient pins, CLI recovery of the HTTP
receipt and queued-work refusal before receiver contact.

[F519](docs/qualification/evidence/F519-browser-operator-sftp-provision.json)
adds **SFTP routes** to the operator console. Sandboxed Chromium recovered the
original assignment after the response was dropped and the console reloaded.
It then withdrew the exact registration at a compact viewport. PostgreSQL
recorded two decisions across three requests. Both changes made zero peer
connections. The separate stock OpenSSH exchange passed again. Native Linux
Chrome confirmed the same operator journey in F525.

[F520](docs/qualification/evidence/F520-native-stock-ftps-first-results.json)
records all three original workflows at `8403038`. The ARM stock FTPS producer
passed two exchanges per TLS mode. The x86 probe ended without the required
TLS 1.2 refusal alert, so its gate remains red. The next run captures bounded
client and producer diagnostics. Both original native PostgreSQL jobs failed
and both enforcing independent OpenPGP scans passed.

[F521](docs/qualification/evidence/F521-guarded-sftp-console-batch.json)
records the fast-forward to `8219fd9` after all three preceding originals
finished. Gitleaks found zero leaks across six owner commits. The first
snapshot contains eight queued original runs, including the operator browser
and stock FTPS producer replays.

[F522](docs/qualification/evidence/F522-stock-sftp-mcp-exchange.json)
replays read-only OpenSSH collection, stock MCP source review, offer and
custody copy, then separately approved delivery to another OpenSSH daemon.
Stock curl reads the exact bytes over authenticated HTTPS. The HTTPS and CLI
retries recover the same receipts. MCP and HTTPS both refuse queued work
after withdrawal, and the receiver sees no new connection. Native Linux
MCP proof and the browser exchange remain due.

[F523](docs/qualification/evidence/F523-stock-sftp-collection-worker-death.json)
kills the stock SFTP collection worker after it seals the object and before
PostgreSQL accepts it. The replacement respects the live lease, then accepts
the same object once using the same work key. The producer files are gone by
then, and its log shows one total authenticated session. The CLI reviews the
original manifest, input and file revision. Both freightctl FTPS recovery
cases pass again. Native Linux and onward-delivery death cases remain due.

[F524](docs/qualification/evidence/F524-stock-sftp-browser-exchange.json)
replays the exact collected stock SFTP revision through browser offer,
download, owned copy and separately approved onward delivery. The recipient
cannot reuse the sender's revision as its own. The browser recovers the
same work result after dropping the first HTTP reply, and a stock OpenSSH
readback confirms the delivered bytes. The replay also fixes stale onward
errors after a successful action. Native Linux and loss at the SFTP receiver
acknowledgment remain due.

[F525](docs/qualification/evidence/F525-native-operator-browser-and-source-scans.json)
records the passing native Linux Chrome operator replay at `8219fd9`. The
original Linux ARM and Windows source scans passed. GitHub canceled the
macOS ARM scan before assigning a runner, leaving its result unverified.

[F526](docs/qualification/evidence/F526-stock-sftp-onward-recovery-boundary.json)
kills an actual onward worker after stock OpenSSH publishes the file and
before PostgreSQL records success. The lease expires with one attempt and
one fence. The agent's private intent requires its own recovery path. The
legacy operator command refuses the agent without management grants and
refuses the operator's access to the agent's private intent. Both refusals
make zero receiver connections. Independent SFTP readback matches the bytes.

[F527](docs/qualification/evidence/F527-reviewed-onward-readback.json)
lets the ordinary onward actor check the registered final file using the
original reviewed run and exact delivery. Missing bytes leave the result
uncertain. Matching bytes record integrity with the original attempt and
fence. Stock HTTPS, CLI, MCP and sandboxed Chromium recover the same receipt.
The browser restores a saved pending check after a dropped reply and reload.
Native Linux qualification remains due. F531 covers SFTP acknowledgment loss
in the local stock peer replay.

[F528](docs/qualification/evidence/F528-original-batch-and-native-ftps.json)
records all 17 terminal first-attempt workflows at `8219fd9`. The independent
OpenPGP scans pass. The ARM stock producer completes both FTPS modes. The
x86 TLS 1.2 probe reports unexpected EOF with zero producer connections, so
the required refusal alert is still missing. The original native PostgreSQL,
DAV, JSON custody and receive-browser failures remain recorded.

[F529](docs/qualification/evidence/F529-guarded-onward-recovery-batch.json)
records the guarded fast-forward from `8219fd9` to `2c19ff2`. Gitleaks
reports zero leaks across eight owner commits. The first snapshot contains 17
original workflows, including the new native receiver-check replays.

[F530](docs/qualification/evidence/F530-stock-ftps-worker-start-witness.json)
reproduces the x86 FTPS EOF under emulation. The stock launcher starts a
worker that returns shell status 133 before logging a control connection.
The full ARM replay passes both modes and the required TLS 1.2 refusal.
The new witness preserves the original sandbox and transport checks. The
exact native x86 cause remains open.

[F531](docs/qualification/evidence/F531-stock-sftp-publication-reply-loss.json)
drops the successful OpenSSH hardlink reply after real publication. The
delivery becomes ambiguous. Work retries make no new receiver connection.
An explicit check under the original reviewed run reads the exact bytes from
OpenSSH in read-only mode. It keeps the original attempt, fence and inode.
F542 records the passing native Linux replays.

[F532](docs/qualification/evidence/F532-native-source-security-reviewed-onward.json)
records the default source scans for `2c19ff2`. The enforcing converter
reports zero reachable findings on macOS ARM, Linux ARM and Windows x86.
The separate native browser and live FTPS governance runtime step failed.

[F533](docs/qualification/evidence/F533-authorized-projection-lineage.json)
links a generated exchange artifact to its exact input revision and completed
record projection. The original sender sees the link under current source
read authority. Held sources and incoming views omit it. Real PostgreSQL,
the stock MCP SDK, HTTPS, the full CLI journey and browser contract checks
passed locally. F535 records the live browser replay.

[F534](docs/qualification/evidence/F534-native-recovery-and-policy-grammar.json)
records the original stock OpenSSH recovery after worker death passing on
native Linux x86 and ARM. Both enclosing unit steps failed on the same stale
MCP policy count as the core workflow. The corrected Go and browser checks
exercise all nine published policy fields against 62 custody cases. The
separate lost OpenSSH reply still needs its native replay.

[F535](docs/qualification/evidence/F535-live-browser-projection-lineage.json)
passes the actual generated-artifact lineage in sandboxed Chromium. The
same sender session sees the input link after a separate release. The
recipient receives the exact output with the source evidence withheld.
F539 records the native Linux Chrome replay.

[F536](docs/qualification/evidence/F536-original-reviewed-onward-batch-terminal.json)
records all 17 original workflows and 37 jobs at `2c19ff2`. Nine workflows
and 25 jobs passed. The stock OpenSSH browser exchange and read-only
recovery steps passed on native Linux Chrome. The terminal record keeps
each failed workflow and job visible.

[F537](docs/qualification/evidence/F537-guarded-generated-lineage-batch.json)
records the guarded fast-forward to `439881e` and 17 original first-attempt
workflows. Gitleaks scanned all eight outgoing commits and found zero leaks.
Their native results remain due.

[F538](docs/qualification/evidence/F538-recipient-https-integrity-report.json)
records the recipient's length and SHA-256 statement for an exact authorized
HTTPS read. Stock curl and PostgreSQL prove one report and one journal event
with exact retries. Receiver persistence and business processing stay unknown.
Native replay and report integration into other surfaces remain due.

[F539](docs/qualification/evidence/F539-native-generated-lineage-original.json)
records the original generated-artifact lineage step passing on Linux x86
Chrome with real PostgreSQL. The separate recipient UI step still failed.
The three exact source-scan configurations and the core workflow passed.

[F540](docs/qualification/evidence/F540-native-cli-mcp-integrity-report.json)
adds CLI report preparation, submission and inspection plus two scoped MCP
tools. The native CLI verified the local bytes, the stock MCP SDK committed
the report, and CLI and HTTPS recovered the exact receipt after retry or
restart. Native Linux replay and the browser report flow remain due.

[F541](docs/qualification/evidence/F541-stock-mcp-tls-boundary.json)
moves the stock MCP fixture's client TLS setup into `internal/crypto` and
updates the exact schema-68 fixture counts. The core import guard, stock
OpenSSH journeys and governed FTPS recovery checks pass locally.

[F542](docs/qualification/evidence/F542-original-lineage-batch-terminal.json)
records all 18 original workflows and 39 jobs at `439881e`. Both native
Linux hosts passed the lost OpenSSH reply recovery. The stock FTPS producer
passed on ARM. Its x86 worker exited with status 2 before logging a control
connection, leaving the TLS version refusal unverified.

[F543](docs/qualification/evidence/F543-guarded-integrity-surfaces-batch.json)
records the fast-forward to `7fda192` with Gitleaks checking all six outgoing
commits and finding zero leaks. GitHub created 18 original first-attempt
workflows. Exact native report and schema-68 restore results remain due.

[F544](docs/qualification/evidence/F544-native-browser-integrity-report.json)
adds browser verification of the saved file and an explicit step to submit
the recipient's report. Sandboxed Chromium rejected incorrect bytes. After
a committed reply was interrupted, the same key recovered the original
report. The sender and recipient read the same event in separate browser
sessions. Linux Chrome replay and final qualification remain due.

[F545](docs/qualification/evidence/F545-authorized-integrity-evidence.json)
puts the committed report in the v3 evidence preview and CLI export. Stock
HTTPS, Chromium, the native CLI and the stock MCP SDK read the same report.
A live policy hold hid it from the recipient. The sender retained authorized
history through the hold and closure. Native Linux replay remains due.

[F546](docs/qualification/evidence/F546-native-cli-export-authority.json)
fixes the export test setup that stopped both original Linux jobs. The CLI
refused the output directory before it could check management authority.
The same native test passed with explicitly private directories under umask
`022`. The original metadata restore and stock DAV receiver remain red.

[F547](docs/qualification/evidence/F547-private-dav-custody-stage.json)
pins the current staging-directory revision before setting owner-only access.
Two separate freightctl custody instances delivered exact bytes over TLS.
A destination collision preserved the existing bytes and kept the send
ambiguous through read-only reconciliation. The original Linux run and
independent stock receiver qualification remain due.

[F548](docs/qualification/evidence/F548-dav-stage-vacancy-worker-slot.json)
adds a read-only check for an occupied DAV stage before upload. Concurrent
upload and response checks also raced on the same PostgreSQL connection.
Serializing those checks and slot release fixed the reproduced race.
Three combined runs passed, including lost-reply recovery. Native Linux
replay and stock receiver conformance remain due.

[F549](docs/qualification/evidence/F549-original-integrity-batch-terminal.json)
records all 18 original workflows and 41 jobs at `7fda192`. Both Linux
architectures passed the stock HTTPS integrity and native CLI/MCP steps.
The broader PostgreSQL suites and both restore jobs failed. The independent
stock peer and separate recipient UI failures remain open.

[F550](docs/qualification/evidence/F550-portable-workflow-authority-fixtures.json)
fixes the private output setup in the workflow, calendar, run-history and
policy export tests. The full native processing CLI test passed under
umask `022`, including the workspace and approval checks. Native Linux
PostgreSQL replay remains due.

[F551](docs/qualification/evidence/F551-guarded-browser-integrity-dav-batch.json)
records the guarded fast-forward to `5525129` after all prior originals
became terminal. Gitleaks scanned eight owner-authored and owner-committed
commits and found zero leaks. Nineteen new original workflows were queued.

[F552](docs/qualification/evidence/F552-schema68-restore-check-parser.json)
reproduces the schema-68 restore failure and checks the original constraint
with PostgreSQL’s parser. The disposable restore passed with all 79 tables
and 78 forced-RLS tables. A changed predicate failed. The comparison rolled
back its temporary changes. Exact Linux restore and full recovery remain due.

[F553](docs/qualification/evidence/F553-authorized-received-copy-lineage.json)
adds the original source and event IDs to the outgoing evidence for an owned
copy. HTTPS, the stock MCP SDK and Chromium verified the scoped link. A
closed or changing source view hid it, and the downstream recipient could
still read the independently authorized copy. Native Linux replay remains due.

[F554](docs/qualification/evidence/F554-portable-copy-evidence.json)
verifies the protected v4 CLI export before and after source closure. The
archive matches its receipt hash and length. Wrong actor, direction and
request hash produce no file.

[F555](docs/qualification/evidence/F555-native-browser-integrity-dav-originals.json)
records that Linux Chrome passed browser integrity recovery at `5525129`.
Both native Linux architectures passed conditional delivery between
freightctl custody instances and read-only recovery after a lost DAV MOVE
reply. The separate recipient UI and stock DAV checks remain red.

[F556](docs/qualification/evidence/F556-native-browser-failure-gate-diagnostics.json)
adds a safe phase and first failed check to the original recipient browser
test. The focused regression passed with the race detector. Native Chrome
still needs to replay the authority journey that stopped after revocation.

[F557](docs/qualification/evidence/F557-stock-sftp-browser-download-target.json)
fixes the undersized integrity download link that stopped the stock SFTP
browser journey at the recipient accessibility check. The full local replay
passed with real PostgreSQL, sandboxed Chromium and separate stock OpenSSH
peers. It recovered the lost work reply with one delivery. Native Linux
Chrome replay remains due.

[F558](docs/qualification/evidence/F558-native-x86-ftps-receiver-isolation.json)
records both original ARM stock receiver profiles passing. The x86 system
profile stopped before a usable control connection. The x86 no-KTLS profile
returned the required TLS 1.2 refusal alerts, then failed during upload.
Both x86 traces repeated separate receiver sandbox failures.

[F559](docs/qualification/evidence/F559-as2-detached-mdn-verification.json)
adds offline verification for a positive signed AS2 receipt. A stock OpenSSL
signer and the native CLI verified the original message and its exact digest.
Changed bytes, wrong signers and signed warnings or failures were refused.
AS2 transport, encrypted messages and durable receipt recovery remain due.

[F560](docs/qualification/evidence/F560-original-restore-and-exchange-batch-terminal.json)
records all 19 original workflows and 43 jobs at `5525129`. Both Linux
architectures passed the full PostgreSQL integration step and the scoped
integrity replays. Both metadata restores and the independent FTPS producer
steps failed. The x86 producer missed the TLS refusal alert. The ARM peer
image failed to build before either TLS mode started.

[F561](docs/qualification/evidence/F561-guarded-as2-restore-and-exchange-batch.json)
records the guarded fast-forward to `7a74bc2`. Gitleaks found zero leaks
across ten owner-authored and owner-committed commits. The first exact
snapshot shows 19 original workflows queued, including the new AS2
verification and the corrected schema-68 restore.

[F562](docs/qualification/evidence/F562-as2-signed-receipt-capture.json)
lets the native CLI verify a complete OpenSSL signed receipt capture. The
result matched the detached report and CMS. Removing the report's final
signed CRLF failed verification. Stock AS2 HTTP and authority-bound
receipt recovery remain due.

[F563](docs/qualification/evidence/F563-as2-signed-dispositions.json)
lets the CLI observe a signed AS2 warning, processing error or failure under
an explicit profile. Stock OpenSSL fixtures verified all outcomes. A missing
MIC remains absent, and another message's MIC is refused. Durable receipt
recording and live AS2 HTTP roles remain due.

[F564](docs/qualification/evidence/F564-as2-encrypted-message-open.json)
opens an OpenSSL authenticated-encrypted AS2 capture and verifies the
inner sender signature before publishing exact read-only MIME bytes.
The native proof refused a changed encryption tag, wrong key and damaged
inner signature. Live AS2 custody and stock application proof remain due.

[F565](docs/qualification/evidence/F565-as2-encrypted-message-seal.json)
prepares the reverse signed and encrypted AS2 envelope. Independent OpenSSL
decrypted the native DER file, verified the configured signer, and recovered
the exact original MIME bytes. Durable HTTP dispatch remains due.

[F566](docs/qualification/evidence/F566-opaque-revoked-receive-discovery.json)
fixes the native browser's revoked discovery failure. The HTTPS replay
reproduced 409 and now gets the same 404 body as an absent endpoint with
either cookie or bearer authentication. Revocation still stops an
already-open reader. The original native browser replay remains due.

[F567](docs/qualification/evidence/F567-original-as2-receipt-and-restore.json)
records both original native schema-68 metadata restores and the detached
AS2 receipt checks passing on `7a74bc2`. The full PostgreSQL integration
step also passed on both architectures. Other original gates remain open.

[F568](docs/qualification/evidence/F568-terminal-as2-and-revocation-fast-forward.json)
records all 19 original workflows and 43 terminal jobs at `7a74bc2`.
Stock FTPS, stock DAV and the recipient revocation browser check still
have failed jobs. The guarded fast-forward to `41e56a3` scanned seven
owner-authored and owner-committed commits with zero Gitleaks findings.
The 18 applicable original runs include native Chrome and OpenSSL.

[F569](docs/qualification/evidence/F569-durable-as2-outbound-preparation.json)
binds a released custody revision to one signed encrypted AS2 envelope.
Independent OpenSSL recovered the exact MIME bytes. A fresh CLI recovered
the original ciphertext, Message-ID and Date with signing references
unavailable. The real schema-68 upgrade preserved its fixture and added
one forced-RLS table. Approved HTTP delivery and receipts remain due.

[F570](docs/qualification/evidence/F570-native-recipient-revocation-replay.json)
records the original native Linux Chrome recipient run passing on
`41e56a3`. The revoked endpoint check, unrelated-user refusal,
generated-artifact lineage and integrity recovery all passed.

[F571](docs/qualification/evidence/F571-approved-as2-https-and-signed-mdn.json)
uses the existing approval, lease and fence to send one prepared AS2
envelope over pinned HTTPS. The peer saw the committed POST intent, and
OpenSSL recovered the exact MIME and signed the reply. Trust-file mismatch
kept bytes local, and retry used the original body and headers. A valid
positive MDN records a recoverable observation. Lost, refused and warning
replies preserve ambiguity. Native Linux and stock AS2 application proof
remain due.

[F572](docs/qualification/evidence/F572-original-as2-closure-and-guard-refusal.json)
records all 18 original workflows and 41 terminal jobs for `41e56a3`.
Both native AS2/OpenSSL, PostgreSQL integration and metadata restore
steps passed. Stock FTPS and DAV remain red. The next source fast-forward
was refused by the enabled Gitleaks guard on a public CLI command literal
next to a test token variable in an unpublished commit. The remote ref stayed at
`41e56a3`.

[F573](docs/qualification/evidence/F573-as2-signed-receipt-capture-recovery.json)
seals the original signed AS2 receipt before committing its outcome. A
fresh CLI re-verifies and exports the exact positive or warning capture
using the retained peer certificate and verification time. Independent
OpenSSL verified the recovered MIME. A failed retention leaves ambiguity
and no resend. Native Linux and independent stock AS2 proof remain due.

[F574](docs/qualification/evidence/F574-as2-https-inbound-custody.json)
accepts a pinned sender's encrypted AS2 POST through `serve-as2`. The
decoded payload and signed acknowledgment commit together under ordinary
namespace and intake rules. Parallel stock OpenSSL clients and a restarted
listener recovered one exact receipt. Changed Date, ciphertext and
Message-ID bindings were refused. Held files stayed unreadable and a
revoked writer could not replay the receipt. Native Linux and stock AS2
application proof remain due.

[F575](docs/qualification/evidence/F575-as2-late-signed-receipt.json)
adds `serve-as2-mdn` for an exact ambiguous delivery. A positive signed
receipt on a separate HTTPS request can settle the original attempt
without another send. PostgreSQL requires the receipt capture in the same
commit and the restarted listener returns the same acknowledgment for an
exact replay. Configured asynchronous requests and callback sending remain
due, along with native Linux and independent stock AS2 application proof.

[F576](docs/qualification/evidence/F576-as2-approved-async-receipt-request.json)
binds an opt-in callback URL to the delivery and its dispatch approval.
The sender includes the reviewed URL in the once-only POST. A bare HTTP
acknowledgment leaves the delivery pending a signed receipt. The same
delivery settles when the pinned signer posts independently verified
MIME to the exact advertised callback endpoint. Receiver-side callback
sending, native Linux and independent AS2 application proof remain due.

[F577](docs/qualification/evidence/F577-as2-inbound-callback-dispatch.json)
persists an asynchronous receipt job with authenticated inbound custody.
The receiver flushes an empty HTTP 202 before the job can sign and seal a
receipt. A worker posts that exact receipt once to the configured pinned
HTTPS destination after committing its lease. A restart recovers the job,
and uncertainty after contact disables automatic resend. Native Linux and
independent AS2 application qualification remain due.

[F578](docs/qualification/evidence/F578-as2-negative-callback-evidence.json)
retains independently signed asynchronous warnings, processing errors and
failures for the original AS2 attempt. Each updates one journal revision
while the delivery remains ambiguous. Exact replay and raw export recover
the same signed capture after restart, and contradictory callbacks are
refused. Receiver-signed rejection generation and stock AS2 application
qualification remain due.

[F579](docs/qualification/evidence/F579-as2-inbound-signed-format-rejection.json)
returns a signed synchronous processing error when the pinned sender's MIME
is authentic and its payload format cannot enter custody. The rejection
retains the signed MIC and exact replay in a separate journal outcome,
without a file or namespace publication. Asynchronous rejection dispatch
and stock AS2 application qualification remain due.

[F580](docs/qualification/evidence/F580-as2-asynchronous-format-rejection.json)
queues authenticated format rejections on the existing asynchronous receipt
worker. The receiver flushes an empty HTTP 202 before signing becomes
eligible. The worker sends one signed error with the original MIC and
retains the response without creating a file. The populated upgrade
preserved an older ready job and an exact synchronous rejection replay.
Native Linux and stock AS2 application qualification remain due.

[F581](docs/qualification/evidence/F581-as2-receipt-signer-rollover.json)
lets the receiver rotate to a new primary receipt signer while queued jobs
retain their exact recorded pin. The previous key can sign old work only
during its configured overlap. Removing it or passing the cutoff stops
signing, and an exact sealed rejection can replay without the old key.
Stock AS2 application proof remains due.

[F582](docs/qualification/evidence/F582-as2-message-certificate-rollover.json)
lets the receiver overlap one former sender verification and recipient
decryption pair with its current pins. Stock OpenSSL and PostgreSQL confirmed
that complete pairs work, crossed pairs fail, and exact replay uses the
original committed outcome during overlap. A request that reached custody
before cutoff and waited past it was refused before acceptance. Sender-side
rollover, coordinated live revocation and stock AS2 application proof remain due.

[F583](docs/qualification/evidence/F583-as2-contracted-replay.json) lets an
operator queue one exact replay of a synchronous AS2 POST after a lost reply
when the approved delivery includes a live receiver contract. The worker
reused the original envelope, Date, and Message-ID at a fresh fence and
committed the saved signed receipt. An expired or missing contract permits
no replay, and a second lost reply remains ambiguous. Native Linux and stock
AS2 application proof remain due.

[F584](docs/qualification/evidence/F584-as2-outbound-receipt-rollover.json)
adds a reviewed successor receipt certificate and two PostgreSQL-enforced
verification times to outbound AS2. The sender records the actual leaf used
for inline replies, separate callbacks and the existing exact replay.
Historical exports retain the signed bytes and verification identity.
Native Linux and stock AS2 application proof remain due.

[F585](docs/qualification/evidence/F585-as2-outbound-enveloped-data.json)
adds an explicit outbound CMS EnvelopedData profile for peers that need an
AES-256-CBC envelope. The review and PostgreSQL bind the profile to the
original signed MIME, ciphertext and Message-ID. The unmodified Mendelson
b69 application parser opened the ciphertext from the native POST, and
OpenSSL verified the exact signed data. A stock server journey and inbound
EnvelopedData compatibility remain due.

[F586](docs/qualification/evidence/F586-as2-stock-mendelson-receipt.json)
records a complete native outbound HTTPS exchange to an isolated stock
Mendelson opensource AS2 1.1 build 69 server. Its inbox held the exact
original bytes. Freightctl verified, committed and exported the stock
server's signed synchronous receipt after adding bounded support for its
streaming CMS wrappers. Stock sender, asynchronous service and native Linux
qualification remain due.

[F587](docs/qualification/evidence/F587-as2-inbound-enveloped-data.json)
adds an explicit inbound CMS EnvelopedData route. OpenSSL encrypted a signed
binary MIME file with AES-256-CBC and RSA-OAEP SHA-256. The real PostgreSQL
receiver verified the sender before custody, held the exact file under its
existing intake policy, and returned a signed MDN. A GCM envelope on that
route and changed CBC ciphertext were refused before custody. Stock AS2
sender and native Linux qualification remain due.

[F588](docs/qualification/evidence/F588-as2-stock-mendelson-sender.json)
records a complete stock Mendelson b69 sender to freightctl receiver exchange.
The stock application's BER CBC envelope and inner detached signature passed
bounded conversion and pinned verification before PostgreSQL custody. The
stored 26 bytes match the original sender payload. Mendelson received a
processed synchronous MDN, verified freightctl's SHA-256 signature and
confirmed the MIC. The native inbound PostgreSQL journey and streaming
OpenSSL regression pass. Stock asynchronous service, retry and rollover,
larger streams, native Linux and full AS2 qualification remain due.

[F589](docs/qualification/evidence/F589-as2-stock-mendelson-async-mdn.json)
records a stock Mendelson b69 send with a separate signed HTTPS MDN. The
receiver committed the exact 19 byte file and ready callback job before it
stopped. A new worker process posted to the stock application's exact
`/as2/HttpReceiver` path over pinned TLS. Mendelson logged one processed MDN,
verified its SHA-256 signature and matched the original MIC. PostgreSQL moved
the same job to acknowledged; repeating work kept that revision and made no
second callback. The original callback route still passes. Stock negative
receipts, response-loss recovery, retry, rollover, larger streams, native
Linux and full AS2 qualification remain due.

[F590](docs/qualification/evidence/F590-as2-stock-negative-async-mdn.json)
records the stock asynchronous failure journey. Mendelson sent an encrypted
signed message with base64 payload transfer encoding. Freightctl authenticated
it, rejected that unsupported payload format without accepting a file, and
committed a ready callback job before HTTP 202. A separate worker sent a signed
processing-error MDN; Mendelson parsed the error and verified the signature.
Its parser skips MIC comparison for negative outcomes, so an independent
SHA-256 check matched the MDN MIC to the exact signed MIME. The job reached
acknowledged once and replay did not resend. Stock response-loss recovery,
retry, rollover, larger streams, native Linux and full AS2 qualification
remain due.

[F591](docs/qualification/evidence/F591-as2-stock-callback-response-loss.json)
records a stock callback response-loss case. Freightctl accepted the exact
31 byte sender file and sealed a signed separate receipt. Mendelson verified
one processed MDN, its signature and the matching MIC. A task-owned byte
relay withheld the HTTPS response after stock verification, so PostgreSQL
retained an ambiguous callback. A repeated worker invocation did not POST
again; the retained receipt hash matched the stock raw MDN. Stock retry,
rollover, larger streams, native Linux and full AS2 qualification remain due.

[F592](docs/qualification/evidence/F592-as2-stock-exact-sync-retry.json)
records a stock Mendelson b69 sender retry after a lost synchronous MDN.
The default stock uploader regenerated HTTP Date, so the second request
received 409 even though the first had committed one file and receipt. A
per-send Date override kept the exact message binding across both stock
uploads. After a freightctl receiver restart, the retry returned the original
signed MDN, which Mendelson verified for signature and MIC. PostgreSQL still
had one request, file and receipt with unchanged object hashes. The default
Date-changing resend, asynchronous retry, rollover, larger streams, native
Linux and complete AS2 qualification remain due.

[F593](docs/qualification/evidence/F593-as2-stock-outbound-async-mdn.json)
records the reverse asynchronous journey: freightctl sent one approved,
signed and encrypted AS2 message to stock Mendelson b69. The stock receiver
verified the signature and stored the exact 16 byte file. Its separate signed
MDN reached freightctl over pinned TLS. The delivery moved from pending to
succeeded after freightctl checked the signer, original Message-ID and MIC;
OpenSSL independently verified the exported receipt. Negative callbacks,
callback loss and retry, rollover, larger streams, native Linux and complete
AS2 qualification remain due.

[F594](docs/qualification/evidence/F594-as2-stock-negative-mdn-refusal.json)
records an open stock negative-MDN interoperability gap. With an intentionally
mismatched sender certificate, Mendelson b69 rejected the message and sent a
signed `processed/error: authentication-failed` callback. Its transmitted
MIME contained 12 bare line feeds; exact-byte CMS verification failed, while
line-ending normalization verified it. Freightctl returned 422, retained the
one pending delivery and published no receipt or stock inbox file. A repeatable
real PostgreSQL run confirms the refusal. D177 tracks an explicit peer or
reviewed compatibility contract before this negative journey can qualify.

[F595](docs/qualification/evidence/F595-as2-stock-negative-mdn-canonical.json)
adds an explicit, reviewed asynchronous receipt profile that canonicalizes
bare LF only in the human text of a signed negative MDN. The original F594
stock sender-certificate rejection now reaches freightctl as a verified
`processed/error: authentication-failed` callback: HTTP 204, ambiguous
revision 6, one outbound attempt and no stock inbox file. The exported raw
MIME matches the stock saved bytes; independent OpenSSL verifies the
canonical report. The default exact profile still refuses that capture.
D177 is resolved for this bounded peer behavior. Stock automatic callback
retry, rollover, larger streams, native Linux and full AS2 qualification
remain open.

[F596](docs/qualification/evidence/F596-as2-stock-negative-mdn-retry.json)
records the stock peer's automatic negative MDN retry after a task-owned
relay withheld freightctl's first HTTP 204 reply. The first isolated replay
returned 409: the stock peer kept the exact signed body and receipt
Message-ID but regenerated the unsigned HTTP Date. A versioned callback
hash now binds the other headers and sealed capture while accepting a new
valid Date; the installed hash form remains available for exact replay.
With fresh PostgreSQL and a clean stock queue, both posts received 204,
the same 4,470 signed bytes were delivered twice, and the original AS2
delivery stayed ambiguous at revision 6 with one artifact send. The
existing 21 AS2 delivery, callback and signer rollover cases passed on
the new code. D178 records the repaired retry defect. Stock rollover,
larger streams, native Linux and full AS2 qualification remain open.

[F597](docs/qualification/evidence/F597-as2-stock-positive-mdn-retry.json)
tests the same replay rule after a positive signed MDN. Stock Mendelson b69
verified the artifact, sent a separate signed receipt, lost freightctl's
committed HTTP 204, and retried after 30 seconds. The retry changed only
HTTP Date; both posts carried the same 3,953 signed bytes and received 204
at freightctl. The stock peer received the second 204. The delivery moved
from ambiguous revision 5 to succeeded revision 6 once, with one artifact
send and matched MIC. OpenSSL verified the exported signed report. Downstream
business acceptance and receiver durability remain unknown. Multiple retries,
listener restart, stock rollover, larger streams and full AS2 qualification
remain open.

[F598](docs/qualification/evidence/F598-as2-stock-positive-mdn-listener-restart.json)
repeats the positive stock retry across a freightctl callback listener
process restart. The first listener committed the signed receipt and the
delivery reached succeeded revision 6. The stock peer lost that 204 and
queued its retry. A distinct listener process on a new loopback port then
returned 204 for the same signed bytes; only HTTP Date had changed. The
delivery retained revision 6, one send, one fence and the same observation.
Stock logged the second acknowledgment and one 16-byte inbox file. Multiple
retries, PostgreSQL restart, stock rollover, larger streams, native Linux
and complete AS2 qualification remain open.

[F599](docs/qualification/evidence/F599-as2-stock-positive-mdn-two-retries.json)
extends the same stock positive receipt to two lost HTTP 204 replies and
two automatic peer retries. The original listener committed the receipt;
the restarted listener accepted the second and third posts. All three
signed bodies and receipt identities matched, with only unsigned HTTP Date
changing. Stock logged retry 1/10, retry 2/10 and a final HTTP 204. The
delivery remained succeeded revision 6 with one artifact send, one fence
and one receipt observation. PostgreSQL restart, stock signer rollover,
larger streams, native Linux and full AS2 qualification remain open.

[F600](docs/qualification/evidence/F600-ci-metadata-profile-schema82.json)
preserves the original `772d207` Core correctness and security failure
(run 46631187682): its qualification-refusal step stopped with 66 setup
errors before the assertions ran. The current CI profile still expected
schema 78. Fresh PostgreSQL and the current binary report 82 migrations,
83 public tables and 82 forced-RLS tables. The exact profile now expects
those counts, while schema 78 remains a separate historical profile.
The original 75 refusal tests, seven metadata summary tests and binary
schema check pass locally. The original CI run remains failed; a new
native replay and all other mandatory gates remain due.

[F608](docs/qualification/evidence/F608-native-core-metadata-replay.json)
closes that source-profile defect on the next pushed native source. The
`2536117` Core correctness and security workflow passed its original
qualification-refusal step, frontend build, dependency audit, Go reachability
scan and committed secret scan. The earlier `772d207` run remains failed in
history. Other workflows and final-source security qualification remain open.

[F604](docs/qualification/evidence/F604-as2-stock-successor-mdn-retry.json)
qualifies one positive stock Mendelson b69 MDN signed by a separately
approved successor certificate during an overlap window. The first stock
fixture lacked its private key; a file-only key import did not reach the
stock database-backed keystore; a later test relay opened TLS too early.
Those failed setups remain retained. A clean task-owned peer with the
key installed in its active stock keystore signed the MDN. Freightctl
verified that successor pin and matched MIC, committed succeeded revision 6,
and acknowledged a stock automatic retry after the first 204 was lost.
The stock application jar was unchanged. Stock GUI onboarding, actual
new-key rotation, cutoff refusal, larger streams and full AS2 qualification
remain open.

[F607](docs/qualification/evidence/F607-as2-stock-mdn-postgresql-restart.json)
repeats the successor-signed stock callback after a real PostgreSQL restart.
The first signed receipt committed succeeded revision 6, but stock lost the
HTTP 204. A task-owned persistent PostgreSQL volume kept the same delivery
and signed observation across a different server process. Stock then resent
the identical 3,953-byte MDN with only HTTP Date changed, received 204, and
freightctl retained revision 6, one attempt and one fence. F606's three
fixture failures, including a stale callback from a reused stock peer, are
retained; the clean F607 peer passed. Simultaneous listener/database restart,
operational key rotation, larger streams and full AS2 qualification remain due.

[F609](docs/qualification/evidence/F609-as2-stock-mdn-postgresql-crash-recovery.json)
tests the harder database failure after that first receipt commit. The
task-owned PostgreSQL process was killed with SIGKILL; its persistent volume
recovered through WAL redo. A fresh freightctl read found the same succeeded
revision 6 and signed observation before the stock peer retried. The peer
resent the exact MDN bytes with only HTTP Date changed, received 204, and
delivery kept one attempt and fence. Crash before receipt commit, combined
listener/database failure, operational rotation and full AS2 qualification
remain open.

[F611](docs/qualification/evidence/F611-as2-stock-expired-receipt-signer.json)
checks the stock peer's former receipt signer after its approved cutoff.
OpenSSL verified the peer's positive signed MDN and exact MIC, while
freightctl returned HTTP 422 and kept the delivery ambiguous at revision 5.
No receipt export was created. Mendelson left its 16-byte file in pending,
not its completed inbox. F610's incorrect inbox assertion is retained.
Operational rotation, later peer retries and full AS2 qualification remain
open.

[F614](docs/qualification/evidence/F614-as2-stock-successor-after-cutoff.json)
checks the approved successor after the former primary receipt signer cutoff.
A clean stock Mendelson b69 peer signed the positive MDN with the successor;
OpenSSL verified the exact capture and MIC. Freightctl committed succeeded
revision 6 with one attempt and fence, then acknowledged the identical signed
stock retry after its first HTTP 204 was lost. The first two fixture runs
stopped before stock accepted the artifact because the copied stock TLS
database still held its default certificate; both failures remain recorded.
Operational certificate enrollment and rotation, larger streams, native Linux
freightctl and full AS2 qualification remain open.

[F613](docs/qualification/evidence/F613-ftp-passive-listener-gate.json)
triages the new native x86 pinned FTP engine race-step failure at `2536117`.
One test's final independent bind found its port already in use after both
PASV errors were correct. The test now observes and requires closure of
each exact listener; the second PASV must still reacquire the same fixed
port. Ten focused local race iterations and the pinned-source inventory
checks pass. Production FTP code is unchanged; the original x86 run remains
failed and native replay is due. D181 tracks the gate.

[F615](docs/qualification/evidence/F615-native-ftp-and-security-replay.json)
records all ten terminal workflows and 24 jobs for `4f34c91`: seven workflows
and 18 jobs passed; three workflows and six jobs failed. The pinned FTP
protocol/race step passed on native Linux ARM and x86, resolving D181 on this
source while preserving its original failure. Native macOS, Windows and Linux
source scans, the core dependency/reachability/secret gates, and both exact
independent peer-image gates passed. The encrypted FTPS/OpenPGP runtime steps
stopped at a pristine workflow-template schema/forced-RLS mismatch before
transfer; those security-sensitive journeys remain red. Windows unit, stock
browser, broad PostgreSQL and metadata restore failures remain for FINISH.

[F616](docs/qualification/evidence/F616-workflow-template-current-rls.json)
updates the isolated workflow test template's exact current PostgreSQL profile
from 79/78 to 83 public tables/82 with forced RLS after migration 82. The
original clone-isolation and runtime-role denial test failed with the same
native setup error on fresh PostgreSQL, then passed on a second fresh instance.
The guard still refuses changed counts and nonempty template tables; migration
checksums and runtime-role isolation remain enforced. The failed original
encrypted FTPS/OpenPGP CI journeys stay red until native replay.

[F617](docs/qualification/evidence/F617-activity-report.json) adds a first
authorized activity report for selected immutable event kinds. CLI and HTTPS
use the same root `audit_read` permission and bounded, exact UTC selectors.
The report returns each requested kind's count and the total from one
PostgreSQL statement without reading event payloads. Fresh real PostgreSQL
store, API and CLI tests passed; independent audit-history reads recounted the
same event IDs. A test expectation was corrected after the first run showed
the intended zero-count bucket. Browser reporting, saved/scheduled exports,
signed fixed evidence, independent J12 and incumbent comparison remain open.
The previous `cfdf5f5` CI batch is still running; this local result does not
change any original native job's status.

[F618](docs/qualification/evidence/F618-native-ftps-receiver-snapshot.json)
preserves all 15 original `cfdf5f5` workflows and 31 terminal jobs: 12
workflows/24 jobs passed, three workflows/seven jobs failed. Both native Linux
real PostgreSQL and encrypted FTPS/OpenPGP steps failed because the receiver
snapshot helper still demanded 78 non-event tables after migration 82 created
82. The strict guard now requires 82 and still compares every receiver table
and original event across read-only recovery. The unchanged lost-reply test
failed on fresh PostgreSQL before the edit, then passed on another fresh
instance. Five affected recovery families, including 16 independently
decrypted GnuPG recipient cases and current revocation, passed with a pinned
bounded GnuPG peer on fresh PostgreSQL. Original native failures stay red until
replay; the AEAD/OpenPGP.js case has no local peer replay. Stock DAV source
security again blocks on D180's reachable rclone findings. Windows unit,
metadata restore and stock FTPS producer build failures remain for FINISH.

[F619](docs/qualification/evidence/F619-browser-activity-report.json) adds a
browser event-count form to the existing root Audit history workspace. The
request uses the F617 report route with pinned session and authority, bounded
UTC time, named event kinds and exact optional IDs. The typed response refuses
changed scope or filters, unexpected fields, payload claims and totals that
do not sum. Eleven focused browser tests, TypeScript, deterministic bundle and
a headless Brave form proof passed. The browser proof used an in-memory
response; the live PostgreSQL/API report path is separately proved in F617.
A whole live browser-to-PostgreSQL journey, reproducible signed reports and
independent J12 remain open. The previous `b7e4e65` native CI batch is still
running; this local result does not reclassify its original outcomes.

[F620](docs/qualification/evidence/F620-native-browser-activity-report.json)
corrects duplicate actor/resource labels between history search and report
forms. A focused rendered-label regression failed before the fix and passed
after it. The existing native artifact-exchange browser journey now prepares
two real HTTPS report requests under root audit permission: the sender's two
recorded acceptances, including a zero bucket, then one exact file. Its strict
summary requires both requests and a 32nd accessibility state. Eleven browser
tests, Go summary/exit tests, TypeScript, deterministic build, script syntax
and task-owned Brave form proof pass locally. The full served Chrome and real
PostgreSQL journey remains unqualified until the next native source replay.

[F621](docs/qualification/evidence/F621-b7e4e65-terminal-ci.json) records all
17 original `b7e4e65` workflows terminal: 12 passed, five failed. Broad real
PostgreSQL and encrypted FTPS/OpenPGP steps passed on x86 and arm64, replaying
F618's strict receiver-snapshot repair. Both Linux jobs then failed at the
stock FTPS producer journey; metadata restore failed on both architectures.
Core and native source security workflows passed. DAV source security remains
red on known D180 rclone findings; FTPS dispatch and stock-peer dependency
setup and Windows unit checks also remain red. The `6f9d409` source batch is
running separately. No whole journey or readiness gate is inferred.

[F622](docs/qualification/evidence/F622-native-report-window.json) corrects the
F620 native report proof's UTC wire expectation. The browser normalizes
whole-second `.000Z` controls to `Z`; the prepared script had compared its
POST body to the unnormalized form. A bounded helper now encloses the actual
microsecond event times with canonical whole-second UTC controls. Twenty-five
native harness tests and seven report/label tests pass; syntax and workflow
YAML checks pass. The full browser-to-PostgreSQL source replay is still due.

[F623](docs/qualification/evidence/F623-6f9d409-terminal-ci.json) records all
17 original `6f9d409` workflows terminal: 13 passed, four failed. Core and
native source security passed; both DAV jobs repeated only known D180 rclone
findings. Linux broad PostgreSQL, OpenSSL AS2 and encrypted FTPS/OpenPGP steps
passed on x86 and arm64, then both jobs failed at the stock FTPS producer
journey. Metadata restore failed on both architectures, Windows unit checks
failed while macOS passed, and artifact receive browser failed in its full UI
journey. These original reds remain open. F620/F622's report journey is a
later-source change and has not yet received native replay.

[F624](docs/qualification/evidence/F624-signed-activity-report.json) adds a
fixed signed activity report through CLI, HTTPS and browser save controls.
The same bounded selectors now read every selected event's metadata from one
repeatable-read PostgreSQL view and count those exact rows; payloads stay out.
Excess rows or bytes fail without a partial artifact. A separately trusted
Ed25519 key and stock OpenSSL verify the signature, while the independent
verifier recounts IDs, time bounds, filters, zero buckets and total. Real
PostgreSQL, HTTPS, CLI and stock OpenSSL tests pass, including separate-tenant
isolation, revoked permission and failed journal persistence. Browser Node and
headless Brave controls pass with an in-memory response. The live browser
export download, saved/scheduled reports and independent J12 remain open.
The previous `be5c90d` source CI batch is still running; its native artifact
receive browser journey has passed, without qualifying the new signed export.

[F625](docs/qualification/evidence/F625-native-signed-report-export-preparation.json)
prepares that native journey to save the signed report and exact selectors
from a real browser session, then run the independent OpenSSL verifier on the
downloaded files. The first summary test exposed a missing new counter in its
safe failure fixture; after the repair all four bounded summary/exit tests,
tagged vet and script syntax pass. The new native source replay remains due.

[F626](docs/qualification/evidence/F626-be5c90d-terminal-ci.json) records all
17 original `be5c90d` workflows terminal: 14 passed, three failed. The native
artifact receive browser now passes its F620/F622 real PostgreSQL report
journey. Core and native source security pass; the DAV source gate repeats
only known D180 findings on both architectures. Both Linux broad PostgreSQL
jobs reached and failed the stock FTPS producer step; separate metadata
restore jobs failed. Windows unit checks failed and GitHub marked its macOS
matrix job cancelled. F624/F625 signed export was added after this candidate,
so the native download and OpenSSL replay remains due.

[F612](docs/qualification/evidence/F612-native-terminal-batch.json)
preserves all seven workflows and 17 jobs from the `2536117` source push:
four workflows and 11 jobs passed; three workflows and six jobs failed.
The core security workflow passed the F600 repair. The x86 FTP engine
protocol/race step failed as D181 and is repaired locally in F613, pending
native replay. Browser, stock SFTP and restore/application failures retain
their exact job and step handles for mandatory FINISH investigation; no
failed run is reclassified.

[F605](docs/qualification/evidence/F605-native-terminal-security-triage.json)
records all 18 terminal workflows and 41 jobs from the previous `772d207`
push: eight workflows and 23 jobs passed; ten workflows and 18 jobs failed.
The core qualification-refusal failure is locally repaired in F600 but its
original run remains failed. Both native stock rclone DAV jobs stopped at
the enforcing source findings gate before protocol execution. Their pinned
unmodified rclone v1.76.0 source reports symbol-level GO-2026-6974 and
package-level GO-2026-6975; GO-2026-5932 is module-only. No finding is
suppressed. D180 tracks the upstream stock-peer blocker. Other original
application failures retain their run and job handles for FINISH triage;
native replay and final-source qualification remain due.

[F464](docs/qualification/evidence/F464-sftpgo-migration-plan.json) reads a
protected SFTPGo Community export and reports rule/action links and proposed
calendar fragments. The offline CLI passed twice on an exact stock 2.7.6
export and left its bytes unchanged. Other mapping, workflow adoption,
comparison and cutover remain open.

[F466](docs/qualification/evidence/F466-sftpgo-access-graph.json) adds
access links for user and administrator accounts, roles, groups and folder
mounts. A stock export replay resolves all four fixture links and preserves
the account's disabled state. Effective permissions and destination
enrollment still require review and proof.

[F467](docs/qualification/evidence/F467-sftpgo-key-share-scope.json) records
the stock replay for two bound credentials, an unbound user-wide key, and
a private share. The planner identifies exact source owners, keeps the
unbound credential unsupported, and omits credential and share values.

[F468](docs/qualification/evidence/F468-sftpgo-calendar-preparation.json)
prepares an ordinary schedule preview request from one exact stock calendar
row and an operator's destination choices. It passes the real calendar
compiler and refuses a changed source digest. [F469](docs/qualification/evidence/F469-migration-live-preview-test.json)
adds the real PostgreSQL preview check to the existing processing CLI journey.
[F473](docs/qualification/evidence/F473-migration-live-preview-pass.json)
records the focused local pass against PostgreSQL 16.15 with actual custody.
The preview used the exact approved workflow, refused stale authority and
a limited reader, and kept the recorded schedule list unchanged.

[F471](docs/qualification/evidence/F471-sftpgo-calendar-occurrence-comparison.json)
adds hour and weekday lists, ranges, and steps to the stock migration
planner. freightctl and the exact scheduler dependency pinned by SFTPGo
agree on 77 occurrences across two original exports. A month/day rule
remains unsupported. This compares timing before any workflow action.

[F472](docs/qualification/evidence/F472-protected-calendar-occurrence-record.json)
adds a protected source occurrence record to calendar preparation. The CLI
matches the exact stock reference and shows both sides of a one-minute shift,
even when the counts are equal. Live operational observations and workflow
effect comparisons remain due.

[F476](docs/qualification/evidence/F476-portable-file-bundle.json) exports
selected readable revisions as a checksummed USTAR bundle. Stock tar
extracted both files and ordinary upload restored their exact bytes in a
clean database and storage root. Held, cross-scope, tampered and revoked
exports were refused at their relevant boundaries. Full estate exit remains open.

[F477](docs/qualification/evidence/F477-portable-recovery-lineage.json) restores
one verified archive member through ordinary intake with an atomic source
link. PostgreSQL replay returns the original receipt, and a fresh key
cannot overwrite an existing path. A governed destination still holds
the restored bytes for checks and later release.

[F478](docs/qualification/evidence/F478-portable-workflow-export.json) exports
an exact workflow revision and its dependency references. A real PostgreSQL
round trip handed an approved processing definition back through ordinary
draft creation with the same definition hash and a new unapproved identity.
Destination rebinding and broader configuration export remain open.

[F479](docs/qualification/evidence/F479-portable-calendar-export.json) exports
an active schedule's exact frozen clock rules and a destination preview
selection. Two local PostgreSQL runs verified the clock-rule round trip
across daylight-saving transitions. The recovered schedule stayed a new
draft that required current authority and approval.

[F480](docs/qualification/evidence/F480-portable-connection-export.json)
exports a connection revision as a template that requires credential
enrollment. With its source key unavailable, the native CLI exported SFTP
peer settings from PostgreSQL and enrolled a different client key in a
separate database. The reviewed registration preserved the public host
pin and received a new connection identity.

[F481](docs/qualification/evidence/F481-portable-output-policy-export.json)
exports a producer-bound processing policy with its exact checks and source
binding. The PostgreSQL CLI restored a revoked source revision as a new
policy after explicit enrollment under a distinct destination producer.
The new policy had the same definition hash and left destination intake
unconfigured.

[F482](docs/qualification/evidence/F482-portable-intake-policy-export.json)
exports an exact intake policy revision for destination review. A retired
CSV policy was installed under a new identity with the same definition
hash after the operator supplied the destination's expected version.
Real custody held a new upload and bound its ordinary check to the
restored policy.

[F484](docs/qualification/evidence/F484-portable-partner-mapping.json)
exports a tenant partner mapping pinned to its original registration
event. The native CLI recreated it by ordinary enrollment in a separate
database using new IDs, a fresh credential and destination-reviewed
permissions. Cross-tenant, non-directory and revoked-authority exports
were refused.

[F486](docs/qualification/evidence/F486-portable-namespace-receipt.json)
exports the acting participant's historical namespace receipt. After
real recursive deletion the CLI preserved the exact original event,
result and archive checksum. Namespace reads now encode their saved
modification instant in UTC. The complete original CLI journey passed
in the non-UTC environment that exposed the mismatch.

[F489](docs/qualification/evidence/F489-portable-delivery-receipt.json)
exports the original receiver observation for an exact successful
delivery. Stock OpenSSH transferred and independently read the payload.
After the receiver stopped and its client key was removed, the CLI
exported the same observation and the original completion event.

[F490](docs/qualification/evidence/F490-portable-processing-rebind.json)
joins the saved workflow, intake and producer-policy exports in a real
PostgreSQL replay across two tenants. The destination required its own
approval and output release. The released JSON bytes match the original
workflow output exactly.

[F491](docs/qualification/evidence/F491-portable-schedule-rebind.json)
replays the exported schedule against that rebound workflow in the
second tenant. The destination refused the original workflow ID, then
preserved all three frozen clock rules with its own workflow and source
directory. The new schedule remained a draft with no next run.

[F492](docs/qualification/evidence/F492-portable-workflow-run-history.json)
exports ordered workflow run transitions in protected, revision-pinned
pages. The real PostgreSQL CLI replay exported four committed revisions.
The page pinned while the run was queued stayed byte-identical after
completion. A different actor and changed workflow hash were refused.

[F493](docs/qualification/evidence/F493-portable-openpgp-public-key.json)
exports public OpenPGP key revisions for reviewed enrollment. Two
PostgreSQL databases replayed the signer and recipient keys under new
IDs. The destination verified signed intake, and stock GnuPG verified
the same stock signature with the decoded public export. The CLI now
returns an error when key registration or signature attachment is refused.

[F494](docs/qualification/evidence/F494-encrypted-portable-recovery-replay.json)
restores an encrypted SFTP workflow and exact file into a second clean
PostgreSQL database. Stock SFTP retrieved each ciphertext and stock
GnuPG authenticated and decrypted both to the original bytes. A
27-event destination audit links the restore, new run, readback and
receipt export. OpenSSL refused a changed audit signature.

[F495](docs/qualification/evidence/F495-portable-account-policy.json)
exports the original account policy and a separate enrollment template.
The real CLI replayed a revision recorded before revocation and
re-enrolled the actor with a fresh token in another database. The new
actor read its intended path. Reads outside that namespace, writes and
account exports by the new actor were refused.

[F497](docs/qualification/evidence/F497-portable-exchange-evidence.json)
preserves the recipient's authorized availability trace and the sender's
later cancellation trace. Both artifacts cite the original events and
retain unknown retrieval, persistence and business outcomes. The complete
real PostgreSQL artifact exchange CLI replay passed.

[F503](docs/qualification/evidence/F503-ftps-agent-stock-sftp.json)
replays explicit and implicit FTPS collection into a scoped HTTPS receive
view. Stock curl returns the original bytes. The CLI creates an agent-owned
copy with committed provenance, and the agent sends it to stock OpenSSH
after receiving separate workflow permissions. Source collection and onward
retries leave the producer and receiver untouched.

[F505](docs/qualification/evidence/F505-operator-connection-provisioning.json)
lets the operator provision and revoke an exact SFTP route for the agent.
Both FTPS source modes passed stock delivery without elevating the agent.
Route revocation stopped queued work before receiver contact. A seeded
schema 66 database retained its original connection and all forced-RLS
tables through migration 67. Native Linux replay remains due.

[F455](docs/qualification/evidence/F455-mixed-delivery-proposals.json) binds
each AI proposal alias to its registered SFTP or FTPS connection. The
responder suggests an order. freightctl checks the protocol and creates an
ordinary unapproved draft. Focused regressions pass. Native PostgreSQL and
private model qualification remain due.

[F456](docs/qualification/evidence/F456-exact-approved-context.json) verifies
the stored context against the approval hash before endpoint contact and
sends the canonical approved bytes. Race-enabled synthetic HTTP tests pass.

F442 implements direct DAV delivery schema3 through the existing custody,
durable intent,draft/approval,worker slot,lease/fence and reconciliation paths.
Exact pinned TLS1.3 and protected bearer/Basic references,private-stage contract,
exclusive PUT,exact stage readback,strong ETag and non-overwriting conditional
MOVE precede final integrity observation. Publishing commits before any stage
byte;later failure remains ambiguous with no automatic resend/cleanup. Read-only
reconciliation cannot invent upload/MOVE replies,fsync or business acceptance.
Independent dispatch policy still requires the named reviewer;browser/API/CLI
review binds exact redacted metadata. Receiving bytes grants no sending right.

Source schema66 preserves65 previous migrations,all78 metadata/77 forced-RLS
tables and every historical profile. The retained local schema35 database is
untouched. This first direct profile refuses registered workflow bindings and
recipient encryption;those integrations remain owed.

[F442](docs/qualification/evidence/F442-direct-dav-delivery.json) binds actual
request,CLI ambiguity,browser profile and schema reds followed by focused greens.
Nine affected delivery contracts,the separate store/CLI guards,fixed Go/browser
hashes,frontend checks,tagged compile/vet,architecture and workflow lint pass.
Native stock-server/CLI/independent approval/SQL/exclusive stage/stale ETag/final
collision proofs and a separate real-PostgreSQL/TLS lost-MOVE-reply/read-only
recovery proof are prepared and compiled only. Native execution,served browser,
restore/recovery and actual final-source qualification remain owed.

The earlier recorded push is `d5d8b7a4d98d86eb02e45f6fa343cf22862f98d2` in
[F441](docs/qualification/evidence/F441-native-push.json):six owner-only commits,
enabled Gitleaks,no leaks,and18 original attempt1 workflows. Original Windows
checks and both exact native bearer/Basic source steps now succeed at that
candidate;this does not qualify later schema66 source. Independent rclone
application discovery,receive/local-collection browser and x86 FTPS receiver
failures remain preserved. Receiver SIGSYS54 classes retain all isolation.
[F443](docs/qualification/evidence/F443-native-terminal.json) records all18
original workflows/41 terminal jobs:35success,sixfailed. All16 named security
steps and both stock DAV source/binary acquisition bundles pass. Original
Windows unit and bearer/Basic source steps succeed after F436/F438 corrections.
F442/schema66 is excluded from those runtime results. The S007 checkpoint
was pushed fast-forward to f29cb0d and is now resumed under S008. F440 and earlier
evidence remain historical;no original run is cancelled,rerun or substituted.

Detailed original failures,owner decisions and remaining work live in
[remaining.json](docs/qualification/remaining.json),
[artifact-exchange.json](docs/qualification/artifact-exchange.json) and their
safe manifests. Raw private logs,credentials and runtime state remain outside
Git. Local inference and heavy runtimes stay off;local resource allowances stay
unchanged. F026 is manual/owner-deferred. Trust Control,inference endpoint,
provider/licensed peers,multi-host/reference estate,owner license text and
independent adoption prerequisites remain externally owed. Final broad suites,
all deferred original failures and every mandatory baseline/AX gate remain due.
