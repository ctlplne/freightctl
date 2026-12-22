# FTPS receiving development profile

`serve-ftps` receives uploads and serves authenticated downloads through the same PostgreSQL, namespace, permissions, immutable revisions and intake policy used by the other transfer interfaces. Explicit mode starts with a plaintext greeting and requires `AUTH TLS` before login. `--ftps-implicit` negotiates TLS before the greeting. Both control and data connections require TLS1.3.

This is an implementation under qualification. Native ARM application/database/storage journeys pass with the Python TLS client stand-in. The macOS system curl8.7.1/LibreSSL3.3.6 pairing does not resume its TLS1.3 control session for data and is refused. Homebrew curl 8.23.0 on OpenSSL 4.1.1 (`/opt/homebrew/opt/curl/bin`, first on `PATH`) does resume it, and passes `TestFTPSStockCurlExplicitImplicitAndActiveCustody` (explicit and implicit) locally. Homebrew lftp 4.9.3 is built on OpenSSL, not the qualified lftp 4.9.2/GnuTLS profile, so `scripts/lftp-probe.py` refuses it by design. The dedicated native Linux ARM/x86 stock-curl jobs pass atbef49ed in F059. The original full native replay at563751e passes on both architectures:223 engine pass records with one unchanged privileged-port20 skip, followed by569 PostgreSQL integration pass records with zero failures/skips each (F060). These component results do not close a full parity row. Windows D103, production networking and the complete FTPS parity rows remain open.

## Start a loopback server

Follow [development setup](development.md) to initialize PostgreSQL and create a scoped account/token. Use an enrolled production certificate when that environment exists. An explicit local test certificate can be generated with:

```sh
sh scripts/go.sh run ./cmd/freightctl dev-cert --cert .private/ftps.crt --key .private/ftps.key
sh scripts/go.sh run ./cmd/freightctl serve-ftps \
  --listen 127.0.0.1:28449 \
  --dsn-file .private/pg-runtime.dsn \
  --storage .private/custody \
  --cert .private/ftps.crt --key .private/ftps.key
```

Use a separate port and `--ftps-implicit` for implicit TLS. The server refuses wildcard/control addresses; passive sockets bind to that same approved loopback IP before listening. By default passive ports are ephemeral; `--ftps-passive-ports FIRST-LAST` (at most 64, 1024–65535) fixes them for a firewall, `--ftps-passive-exposed` names the first port clients are told when NAT or the [gateway](gateway.md#ftps-through-the-gateway) maps them, and `--ftps-public-host` the IPv4 address PASV replies carry. Behind the gateway, `--ftps-active-relay` sends active-mode (PORT/EPRT) callbacks through the link so the edge dials the client back ([active-mode FTPS through the gateway](gateway.md#active-mode-ftps-through-the-gateway)). Behind the gateway or another forwarder, `--ftps-proxy-from` names the forwarders (such as `10.0.0.5/32`) whose connections begin with a PROXY protocol v2 header naming the real client; it is required from them, never read from anyone else, and the named client is the address every rule (plain FTP networks included) judges. Active callbacks are disabled unless `--ftps-active` is set. They can connect only to the control peer's numeric IP and ports1024–65535; DNS, another peer and privileged service ports are refused. This callback serves the authenticated protocol operation. It is not the proactive FTPS delivery connector required by sending parity rows.

The FTP username is `<tenant UUID>/<partner UUID>`. Its password is the existing64-character scoped bearer token. The token selects the actor, permissions, namespace root and authority revision through the runtime database role; a username cannot select an actor or grant permissions. Store client credentials in an owner-only configuration reference. Do not put token values in command arguments, logs, source or screenshots. A curl configuration for an OpenSSL build that supports TLS1.3 FTPS session reuse has this shape:

```text
user = "<tenant UUID>/<partner UUID>:<scoped token value>"
cacert = "/absolute/path/to/trusted-ca.pem"
ssl-reqd
tls-max = "1.3"
noproxy = "*"
connect-timeout = 3
max-time = 10
silent
show-error
```

Keep that file mode0600 in an ignored private directory, then use `curl -q --config /absolute/private/client.conf --upload-file /absolute/input.bin ftp://127.0.0.1:28449/input.bin`. Use `ftps://` for an implicit listener. `-q` prevents a global curl configuration from changing this test. Certificate verification stays enabled. The server's TLS1.3 floor applies even when a client cannot set its own minimum-version option. A TLS1.2-only client is refused.

## Acceptance, permissions and interruption

An upload stages a separate object. Successful close hashes and synchronizes its bytes, records the immutable file and namespace/intake transition in PostgreSQL, and only then permits the final success reply. If an intake policy holds that revision, the bytes are accepted into custody and remain unavailable for retrieval until the ordinary checks and release complete. A226 response does not prove scanning, publication, recipient processing or business acceptance.

Detected aborts, TLS failures, data TCP EOF without TLS completion, control loss, quota errors and revoked authority fail the writer before cleanup close. An interrupted overwrite leaves the old accepted revision in place. A clean TLS close without a sender length/manifest contract describes the received stream; it cannot independently prove the sender intended no additional bytes. Losing the final response leaves an uncertain client outcome: inspect authorized file/audit state before retrying. FTP does not supply an exactly-once business contract.

Each data connection must resume the authenticated control session's TLS ticket. Matching an IP address alone is insufficient when clients share a router. Another control session's ticket, an unauthenticated ticket and a new full data handshake are refused. Closing the control session cancels its custody work, closes its data sockets and permanently disables its ticket binding. Current credential revision, path and file permissions are still checked by custody; a TLS ticket grants no file authority.

`TYPE I` preserves opaque bytes. Ordinary `TYPE A` listings and text transfers use the engine's text conversion; signatures and file digests bind the resulting stored immutable bytes. Use binary mode for signed, encrypted or byte-sensitive payloads. REST and APPE can operate on an already accepted file revision. Durable resumption of an interrupted unaccepted upload through governed upload tickets is still required; the reserved `.freightctl` control namespace is unavailable in this adapter.

Listings are paged from PostgreSQL and bounded by `--ftps-list-limit`. The server takes 64 control connections (`--ftps-max-connections`, 1–1024) and 32 files open for upload (`--ftps-max-writers`, 1–1024) at once. Nobody can take them all: one address may hold a quarter of the connections, one account a quarter of the sessions and of the open uploads, and one tenant half of each; a share is never less than four. One upload too many is answered `450` with the reason, which means "try again in a moment"; one session too many is refused at sign-in with the reason. AS3 messages are held in memory until they are verified, but only the part that has arrived; together they may hold as much as eight of the largest, and one that needs more is answered `450`. A connection may last an hour (`--ftps-session-limit`, at most 24 hours), which is also the longest one file may take, and may be silent for 30 seconds (`--ftps-idle-limit`). Waiting for the answer to a transfer is not silence: that time counts from the last answer, however long the transfer or its storing took. Data sockets have the same deadlines. SITE, recursive host operations, symlinks, arbitrary ownership changes, compression and unimplemented metadata operations are unavailable. These operational limits do not qualify the scale or large-file gates.

## AS3 route folders

`serve-ftps --request-file <file>` can turn folders into [AS3 receiving](as3.md) points. An upload directly into such a folder is held in memory, verified as a signed and encrypted AS3 message while it closes, and filed with its record and signed receipt. A refused message answers `550` with its reason and leaves nothing behind. Inside the folder, nothing else can be written, renamed or removed over FTPS. Plain FTP sessions cannot use AS3 folders.

## Plain FTP compatibility (`ftp-plain-compat-v1`)

Some older partner systems can only speak plain FTP. Plain FTP is a postcard
rather than a sealed letter: anyone on the network path can read the password
and the file, and can change them in transit. Plain FTP also has no
end-of-file marker. The client closing the data connection *is* the end, so a
connection cut at the wrong moment can look like a finished, shorter file.
freightctl therefore keeps plain FTP off unless the operator asks for it in
two places, and then narrows what such a session can do. Behind the
[gateway](gateway.md#who-connected-proxy-protocol), every client arrives
from the link's address: never list the link's network as a plain-FTP
network; use `--ftps-proxy-from` so the network rule judges the client the
link names instead.

```sh
sh scripts/go.sh run ./cmd/freightctl serve-ftps \
  --listen 127.0.0.1:28449 \
  --dsn-file .private/pg-runtime.dsn \
  --storage .private/custody \
  --cert .private/ftps.crt --key .private/ftps.key \
  --plain-ftp-compat --plain-ftp-networks 127.0.0.1/32
```

- **Both flags, or neither.** `--plain-ftp-networks` without
  `--plain-ftp-compat`, the opt-in without networks, a network that matches
  every address (`0.0.0.0/0`, `::/0`), a non-canonical CIDR such as
  `127.0.0.1/8`, more than 16 networks, or `--ftps-implicit` (which has no
  unencrypted phase) all stop the server from starting.
- **Only listed client networks.** A client outside them still has to send
  `AUTH TLS` first and gets `534 TLS is required from this network`.
- **Only a folder-confined, transfer-only credential.** A login without TLS is
  accepted only for a credential whose namespace root is a folder, not `/`, and
  whose permissions are drawn from `read`, `list`, `write` and `manage_paths`.
  An administrator, or a credential that may also deliver, run workflows,
  manage keys or use AI, is refused (`530`) even with the right password. This
  is checked against the credential's current policy in the same database
  transaction that records the session. Create a dedicated credential for
  each partner that needs plain FTP and expect it to be exposed.
- **Visible warnings.** The `220` greeting says the session is unencrypted
  and that a dropped connection can look finished. Startup prints a warning
  naming the networks. Each plain login is recorded as a
  `ProtocolSessionStarted` event with `protocol: ftp-plain`,
  `tls_profile: none`, `compatibility_profile: ftp-plain-compat-v1` and the
  warning `credential_and_payload_unencrypted; end_of_file_is_connection_close`.
- **TLS stays available and cannot be mixed in late.** `AUTH TLS` on the same
  port gives the ordinary encrypted profile with its normal credential rules.
  `AUTH TLS` after a plain login is refused (`503`), because the credential
  rule was chosen for how the password arrived. `PBSZ` and `PROT P` without
  TLS are refused (`534`), and plain data stays plain.

The paths a plain session sees start at its credential's folder, as for any
scoped account. The same custody, intake policy, quotas, listing bounds and
deadlines apply as for FTPS. A plain upload still stages, hashes and records
the file before the `226` reply, but nothing can prove the bytes are the ones
the partner sent or that the partner meant to stop there. Ask such partners
for a size or digest manifest, or move them to FTPS or SFTP.

`TestPlainFTPCompatibilityIsOptInConfinedAndRecorded` (integration, real
PostgreSQL and custody) uses stock `curl` with its credential in an owner-only
config file. It shows plain uploads refused without the opt-in and from an
unlisted network, the warning greeting, `PBSZ`/`PROT P` refused, `AUTH TLS`
after login refused, and the root administrator, a delivering folder
credential and a whole-namespace transfer credential refused. It then uploads,
lists and downloads exact bytes with the confined credential, logs in over
`AUTH TLS` on the same listener with the root credential, and requires four
`ftp-plain` sessions and one `ftps-explicit` session in the event journal.
`TestOnlyPlainDataSocketsTreatConnectionCloseAsEndOfFile` keeps a bare TCP
close an error for every encrypted data socket.

## Reproduce qualification

`scripts/qualify-ftps.py --postgres-container-id <exact task-owned64-character ID>` requires a bounded512MiB/oneCPU PostgreSQL resource with initialized schema35. It creates a fresh test database, runs the real service/stock-curl/TLS-client integration cases and both public CLI listener modes, compares retained metadata and roles before/after, removes only its test database and restores the initial running state. All raw data, credentials and diagnostics remain in ignored owner-only evidence. The public CI summary validates the original native outputs and actual downloaded bytes before publishing only counts and hashes.

On this Mac, `--native-client-only` explicitly exercises the native TLS1.3 client stand-in and leaves both stock-client qualification flags false. It is not a substitute for the stock-client gate. Its15 cases include wrong tokens, wrong partner/tenant identities, and the12 earlier transfer/interruption cases. The service tests try an existing other partner and tenant with the first identity's token; both must return530 before closing. The CLI fixture also tests nonexistent other identities. A failed login cannot authorize a file command.

The full GitHub profile now requires stock curl **and lftp**, actual PostgreSQL/storage, and both public listener modes on real native Linux ARM/x86. `install-ftps-clients.sh` only runs inside GitHub Actions on Ubuntu24.04; it installs the signed Ubuntu package `lftp=4.9.2-2ubuntu1.1` and records the actual package architecture and GnuTLS version. This GPL stock test client runs as a separate process and is not linked into freightctl or included in a release. Refresh that exact pin through a reviewed change if the repository no longer supplies it; missing installation fails the gate.

`lftp-probe.py` uses an owner-only command file, a fresh `LFTP_HOME`, no user rc, bounded output/retries/time, verified fixture CA/hostname and TLS1.3 only. It compares opaque NUL/CRLF bytes after EPSV, PASV, active upload/download and rename, and exercises listing/create/delete. Its command arguments contain only the protected file reference. The public reporter independently compares all four CLI download files in each mode; a reported success or synthetic record cannot replace those bytes. Fourteen refusal contracts check the reporting boundary. Failed CI output exposes only fixed test names and error categories; raw client diagnostics and credentials stay private. At `b99c8d2`, the dedicated native ARM/x86 lftp/curl jobs pass nine test records and41 commands each; both public CLI modes and all four downloaded byte streams per mode are independently verified. Full native regression replay is still running; the earlier563751e full suites passed569 PostgreSQL records each.

The client flags and TLS priority come from the [lftp manual](https://lftp.yar.ru/lftp-man.html), [Ubuntu's package record](https://packages.ubuntu.com/en/noble-updates/lftp), and [Ubuntu's GnuTLS documentation](https://ubuntu.com/server/docs/explanation/crypto/gnutls/). The pinned engine's full tests and bounded active-address fuzzing stay separate. Long native/FTPS workflows finish the running candidate while the newest pending candidate waits; a later push must not cancel the original qualification replay. No model, scanner or owner-deferred aggregate runs.

Remaining work includes proactive FTPS sending/collection against independent servers, more stock/enterprise clients, token/key/certificate rotation and revocation during active work, selected intake/quarantine journeys, fair admission and sustained load, upload-ticket recovery, IPv6 and firewall/gateway profiles, production certificates/listener configuration, Windows custody, large files, crash/power-loss tests and complete customer journeys. The pinned engine's cryptographic and source boundary is documented in [0016](architecture/0016-ftps-channel-binding.md) and [its source notice](../third_party/ftpserverlib/FREIGHTCTL.md).

The [F061 governance profile](qualification/evidence/F061-ftps-governance.json) coordinates a TLS client stand-in with actual scoped account and intake services. An open writer loses authority after rotation/revocation, cannot replace the old revision or commit an extra file record, and cannot authenticate again with its obsolete token. A fresh rotated token completes a separate transfer. Selected CSV uploads receive custody acceptance while held; valid parsing still needs separate digest/report-bound release, invalid data stays rejected/unavailable, and policy revocation blocks later retrieval. These new cases pass in the final guarded-source native local ARM replay; native stock replay and public CLI/API/browser governance mutation journeys remain open. The full GitHub profile now requires15 native pass records, while local stand-in mode requires all nine.

The [F062 operator journey](qualification/evidence/F062-ftps-cli-governance.json) drives account creation/rotation/revocation and intake register/run/release/revoke through the public CLI while the FTPS peer transfers or waits. Fresh protected credentials and scopes isolate each scenario. Saved-key retries must recover the same committed result; exact expected refusals keep their original exit code and fixed error category. The public summary checks original receipts, namespace views, check/file/policy bindings and ordered peer streams.

Inspect the authorized namespace with `namespace-stat --path /inbox/file.csv` or page it with `namespace-list --path /inbox --path-limit 50`, adding the ordinary `--dsn-file`, `--token-file`, `--tenant` and `--partner` references. Feed the returned `next` into `--path-after`. These read-only commands use the same virtual root, permissions and PostgreSQL role as transfers, with a ten-second context and pages of1–100 entries. Held/rejected files do not acquire a namespace entry merely because an upload received custody acceptance. A stat response is metadata, not proof of downstream business processing.
