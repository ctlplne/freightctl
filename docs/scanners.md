# Local scanner integration

This integration keeps a required scan between signature verification and CSV parsing. It streams the exact accepted revision to a configured local `clamd` Unix socket. A clean response can let the check pass; a separate ordinary release decision still controls publication. A missing, expired, changed or malformed scanner produces a failed check and leaves the bytes held.

F023 now exercises a genuine ClamAV1.5.4 standard database under a hard4GiB/oneCPU kernel cap, with actual application/CLI/HTTPS/PostgreSQL/storage and stock curl. Selected clean, harmless EICAR, archive-limit, encryption-alert and outage cases pass. This is a narrow assisted Linux/amd64 profile emulated on arm64 macOS; general malware detection coverage and native production deployment remain unqualified. F013 retains its original synthetic protocol/absent-socket scope. Local inference remains off. See [runtime qualification and limits](scanner-runtime-qualification.md).

## Enroll a reference

Use `scanner-register --request-file REQUEST --idempotency-key KEY` with the ordinary tenant, partner, database and protected token selectors. Enrollment requires `admin`, `scanner_manage` and the root mount. It validates protected local configuration without starting or contacting the engine. Existing credentials receive no automatic grant upgrade. Current new development administrators receive twenty-one grants.

The request has `expected_version: 0` for a new scanner, plus this `definition`:

| Field | Meaning |
| --- | --- |
| `schema_version` | `1` |
| `kind` | `clamd-instream-v1` |
| `socket_reference` | Absolute private Unix socket path, at most 100 bytes. No TCP or DNS endpoint. |
| `configuration_reference` | Absolute protected regular file, at most 32 KiB. |
| `configuration_sha256` | SHA-256 of those exact configuration bytes. |
| `expected_version` | Exact VERSION reply: engine, database serial and build date. Select it from an authorized engine, never from the synthetic test values. |
| `valid_until` | Future expiry within 72 hours of both database time and signature build time. The profile requires `TZ=UTC` because clamd's date has no time zone. Enrollment canonicalizes expiry to UTC microseconds before hashing. |
| `max_bytes` | 1 byte–1 GiB, additionally constrained by intake and custody quotas. |
| `timeout_seconds` | 1–60 seconds. The enclosing check deadline can expire sooner. |
| `max_result_age_seconds` | 60–3600 seconds. Proof also expires with the profile. |

`scanner-status --scanner-id ID --version VERSION` returns sanitized metadata. HTTP uses `GET /v1/tenants/{tenant}/partners/{partner}/scanners/{scanner}/{version}`. Neither response contains socket/configuration paths. HTTP cannot enroll host paths. To revoke, use `scanner-revoke --scanner-id ID --version VERSION --definition-hash HASH --expected-revision REVISION --idempotency-key KEY`, or POST the ordinary revision/hash decision to the resource's `/revoke` route. Revocation is permanent for that version.

Add `"scanner": {"id": "ID", "version": 1, "hash": "DEFINITION_HASH"}` to a new intake policy. Use actual enrollment output. Policies without this field retain their original canonical meaning and scope. Installing a scanner does not retrospectively certify old files. A new database/configuration/version requires explicit new enrollment and policy selection; governed re-scan/rebind is still required work.

## Protected engine configuration

The deployment operator owns the engine and signature updates. freightctl never launches a process or loads a database. Keep socket parent, database and temporary directories private (`0700`), the configuration `0600`, and the socket `0600`. Enroll only the exact reviewed configuration. Unknown directives, duplicate keys, includes, TCP listening and executable hooks are refused by this profile.

Those modes describe Unix. The prepared Windows adapter uses actual owner-only
protected ACLs for configuration and directories,and a held socket file with the
exact native AF_UNIX reparse tag. It checks the socket's ACL and physical identity
before sending bytes and again before returning a verdict. It does not follow
arbitrary reparse points or alter an existing deployment's ACL. Windows native
protocol and real-engine qualification are still owed;Unix protocol stand-ins
and cross-compilation do not establish Windows malware-scanning support.

The accepted configuration subset requires `Foreground`, `ScanArchive`, `AlertExceedsMax`, `AlertEncrypted`, `OfficialDatabaseOnly`, `Bytecode` and `EnableVersionCommand` to be `yes`. It requires `ConcurrentDatabaseReload`, `EnableReloadCommand`, `EnableShutdownCommand` and `EnableStatsCommand` to be `no`, `SelfCheck 0`, and `BytecodeSecurity TrustSigned`. Socket reference and mode must match the definition. Other optional accepted scan switches are explicit configuration choices; the hash records them, without establishing their detection coverage.

| Engine bound | Accepted range |
| --- | --- |
| `MaxThreads` / `MaxQueue` | 1–2 / 2–8; queue at least twice threads. |
| `StreamMaxLength`, `MaxFileSize` | At least selected `max_bytes`, at most 1 GiB. |
| `MaxScanSize` | At least selected `max_bytes`, at most 2 GiB expanded bytes. |
| `MaxRecursion` / `MaxFiles` | 1–8 / 1–1024. |
| `MaxScanTime` | 1000 milliseconds through the configured adapter timeout. |
| `ReadTimeout`, `CommandReadTimeout` | 1 second through the adapter timeout. |
| `SendBufTimeout` | 1 millisecond through the adapter timeout in milliseconds. |

These checks pin a local configuration file. They cannot prove that a hostile or misconfigured daemon loaded it, authenticate a full signature corpus, enforce the daemon's RSS, or establish safe expansion ratios and temporary-disk limits for every archive format. The socket process and operator remain a trust boundary. Engine version admission accepts patched 1.4 (at least 1.4.6) and 1.5 (at least 1.5.4); this is parsing policy, not a runtime-qualification claim for either branch or a future patch.

ClamAV documents a 3–4 GiB memory recommendation for the standard database. On 2026-10-29 the owner authorized genuine scanner qualification up to **4 GiB RAM and one CPU**, including the standard database. The selected F023 runtime now enforces those limits and passes its retained cases; broader operational qualification remains pending. Use a separate task-owned resource; this permission does not authorize inference or a shared Docker lifecycle change. An ICAP antivirus service uses its own adapter; see [ICAP antivirus service](#icap-antivirus-service-s-icap). See [ClamAV requirements](https://docs.clamav.net/), [protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html) and [pinned upstream configuration](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.4/etc/clamd.conf.sample).

## ICAP antivirus service (S-ICAP)

ICAP (RFC 3507) is how proxies and file gateways hand content to a separate antivirus server. It works like a mail room passing each parcel to a security desk across the hall and waiting for a stamp. The second scanner kind, `icap-respmod-v1`, sends the exact accepted revision to such a service over TLS 1.3. It reuses the same enrollment, policy selection, proof, release and revocation as clamd; only the wire protocol and identity pins differ.

| Field | Meaning |
| --- | --- |
| `kind` | `icap-respmod-v1` |
| `icap.address` | IP address or DNS name and port, such as `icap.corp.example:11344` or `127.0.0.1:1344`. A scanner usually stands inside your own network, which the operator's [network rules](networks.md) must allow; until then the check fails with `network_not_allowed` and the file stays held. A name that leads elsewhere reaches nobody who could answer: the service must hold a certificate for `icap.server_name` from the pinned CA. |
| `icap.server_name` | The DNS name the service certificate must carry. |
| `icap.service` | Service path and arguments, at most 512 bytes, such as `/virus_scan?allow204=on&force=on&sizelimit=off&mode=simple`. |
| `socket_reference` | Empty. |
| `configuration_reference` | A protected PEM file that holds only the CA certificates allowed to sign the service certificate. Private keys or other blocks are refused, and system roots are never used. |
| `configuration_sha256` | SHA-256 of that file. |
| `expected_version` | The service's ISTag without quotes, at most 32 characters. c-icap derives it from its engines' versions and signatures, so a signature update changes it and needs a new enrollment. |

`valid_until`, `max_bytes`, `timeout_seconds` and `max_result_age_seconds` keep their clamd bounds. The timeout covers the canary and the file together.

Each scan does this:

1. Read the CA file and require its pinned hash and certificates only.
2. Connect with TLS 1.3 to the pinned address. The certificate must chain to that CA and name `server_name`.
3. Send the harmless EICAR test file (the canary) as a RESPMOD. The service must answer 200 with a finding and the pinned ISTag. This catches a service that answers "no change" without reaching an engine. c-icap does exactly that for file types or sizes it skips, and when its engine is down while `PassOnError` is on. The binary stores the canary masked, so it never holds the contiguous test string that endpoint antivirus would quarantine.
4. Send the exact bytes as one RESPMOD in 32 KiB chunks, with `Allow: 204`, no preview and `Connection: close`. The adapter hashes the bytes while sending. It writes the final zero-length chunk only when the length, EOF and SHA-256 match the accepted revision.
5. Accept a reply only after the final chunk is written. An earlier answer can only describe part of the file, so it counts as unavailable. Timing cannot order a reply that is already on its way, so the verdict rules below also never treat an unexplained change as clean.
   - 204 with the exact quoted ISTag and no finding header means `clean`.
   - 200 with `X-Infection-Found` (`Threat=`) or `X-Violations-Found` means `detected`. Only the name's hash enters evidence.
   - 200 without either header means `blocked`: the service changed the content without naming a reason.
   - A 5xx reply, another ISTag, a malformed or folded-first header, a duplicate header, a header block over 16 KiB, or a timeout means unavailable or malformed. None of these can become clean.
6. Re-read the CA file, then record the backend, ISTag, CA hash, reply-header hash, byte count and SHA-256 in the proof.

Migration 096 makes PostgreSQL enforce the same pairing. A new profile must have the shape of its kind: no endpoint in a clamd profile, no socket in an ICAP profile. A passing verdict's backend must equal its profile's kind. Its version must equal what that profile pins: the parsed VERSION reply for clamd, `{"service_tag": ISTag}` for ICAP. Projection source checks compare the backend with the profile kind too. Existing clamd profiles and proofs keep their meaning.

### Operating c-icap

Set the service arguments in the enrolled path. Each one closes a way c-icap would answer without scanning the whole file:

- `force=on` scans every file type, not only those in `virus_scan.ScanFileTypes`.
- `sizelimit=off` scans bodies above `virus_scan.MaxObjectSize`.
- `mode=simple` answers only after the whole file is scanned. Without it, c-icap starts streaming a 200 reply for bodies over 2 MiB (`StartSendPercentDataAfter`) before the engine finishes. That reply has no finding header even for an infected file. freightctl refuses it, as F698 shows, so the file stays held as unavailable instead of clean.

The intake policy's `timeout_seconds` covers both the scan and the parse. Between 32 KiB chunks the scan rechecks the caller's authority and the scan slot in PostgreSQL. So on a busy host a multi-megabyte file can outlast the 30-second default; it then fails as unavailable and stays held. Raise the policy timeout, up to 60 seconds, for large files. Keep `virus_scan.PassOnError` off, which is the default. With it on, an engine error that starts after a successful canary becomes an ordinary 204, which no client can tell apart from clean. Listen only on `TlsPort` with TLS 1.0-1.2 disabled (`tls-options=SSL_OP_NO_TLSv1|SSL_OP_NO_TLSv1_1|SSL_OP_NO_TLSv1_2`). Protect the CA file `0600` and enroll its exact hash.

The ICAP service, its engine and its signatures are a trust boundary. freightctl proves the service identity, the exact bytes sent, the reply it got and that the engine detected the canary immediately before. It cannot prove that the engine examined every byte or that its signatures cover a given threat. freightctl does not present a TLS client certificate, so restrict who can reach the service with the network or c-icap's own `client_ca`.

### Proof (F698)

`TestICAPScannerStockCICAPClamdVerdictsIdentityAndOutage` in `internal/checks` (tags `integration icappeer`, Linux or macOS) uses real PostgreSQL and custody with independent stock software:

- c-icap 0.6.5 and c-icap-modules 0.5.7, built from upstream tags by `scripts/install-cicap-nonroot.sh` with pinned SHA-256.
- Stock ClamAV `clamd` behind c-icap's `clamd_mod`.
- Stock OpenSSL for the CA and service certificate.
- One harmless test signature for the EICAR file. This proves the protocol and verdict path, not malware coverage.

It covers these cases:

- **clean**: c-icap logs the canary (200) then the file (204), and the check passes with the exact proof. The bytes still wait for a separate release.
- **detected**: EICAR is rejected as `scanner_detected`.
- **large**: EICAR in the last bytes of a 5.4 MB file is detected; the same file without it passes.
- **streaming-reply-refused**: without `mode=simple`, both the clean and the infected large files fail as `scanner_unavailable`.
- **unpinned-service**: a stranger CA fails the handshake, and c-icap logs no request.
- **other-istag**: only the canary is sent.
- **proof-kind-bound-in-sql**: forged proofs with a clamd backend, another ISTag or a clamd-shaped version are refused, while the exact ICAP proof is accepted.
- **engine-outage**: clamd stops and c-icap answers 500, so the file stays held; after a restart a new check passes.

Run it with `FREIGHTCTL_TEST_CICAP_PREFIX=.cache/freightctl-c-icap-0.6.5-nonroot`, the PostgreSQL references, and `clamd` and `openssl` on `PATH`.

Not yet covered:

- Other ICAP products, such as commercial antivirus gateways.
- Official or commercial signature sets through ICAP.
- Preview, REQMOD and DLP services.
- Client-certificate authentication.
- Windows hosts.
- A production deployment of the service.

## Exact bytes and publication

One `IDSESSION` sends VERSION, INSTREAM, VERSION, END. The two exact version replies bind engine and signature version around the stream. Chunks are at most 32 KiB; the adapter verifies accepted length, EOF and SHA-256 before finishing the stream. A clean result must be the exact correlated `stream: OK` reply. Missing IDs, extra replies, errors, early success, control characters, oversized records, version drift and trailing bytes fail closed. Detection names enter evidence only as hashes. Limit/encrypted heuristic detections are `blocked`; other detections are `detected`. Both reject before CSV parsing. F023 additionally observes these classifications with the genuine standard database on its selected harmless test cases.

Two PostgreSQL scan admission slots operate across application processes, separately from delivery/encryption slots. The existing check worker owns its normal 70-second lease, three-attempt limit and authority fence. Scope and ownership are rechecked during bounded reads. No unbounded in-process scan queue is added. Kernel filesystem operations that never return still need host/storage recovery; cancellation cannot interrupt such an operation.

The report binds source digest/length, exact profile hash, engine/database/configuration, response hash and timestamps. Proof expires at the earlier of profile expiry and scan start plus its configured maximum age. Release rechecks current authority, actual bytes, approved report, profile and configuration hash. It uses the recorded fresh scan snapshot without contacting the daemon again. Later socket outage alone does not invalidate an already valid snapshot; expiry, profile revocation or changed/unsafe/missing local configuration does. D058 added the local configuration check after the SQL availability gate for every new and bounded open-reader read. Restoring the exact protected configuration can restore availability while the original proof and authority remain current; it does not rescan or create a new proof. SQL checks the selected proof before publication, and each ordinary bounded read checks current availability. Revocation cannot retrieve bytes already sent.

## Verification and remaining work

`python3 scripts/qualify-scanner-controls.py --pgp-fixture-reference .private/EXISTING_FIXTURE` runs serial checks with one Go execution thread, using a fresh two-row synthetic public-key fixture. It runs all-package unit/race, real PostgreSQL consumers, scanner/CSV fuzzing, stock-client regressions and the real outage journey. It continues independent gates after failures and preserves a failed overall status. A stale fixture cannot turn green: its unchanged one-hour signature policy still rejects it. F013 retains an earlier red consumer run whose fixture refresh timed out with Docker reporting Created/PID zero. Later full core runs use an explicitly selected bounded native GnuPG peer; that does not diagnose the historical Docker failure. F011/F012 retain their original source scope. `scripts/qualify-foundation.py` includes scanner parsing and outage gates in the full suite. Those F013 controls retain their original scope; F023 is a separate genuine runtime journey.

F013 records exact source and output hashes, first failures and scope. F023 adds selected standard-database clean/EICAR/archive/timeout cases and a real kernel-capped runtime with a128MiB temporary filesystem. Broader formats/malformed inputs, expansion-ratio and parser-cost coverage, feed update/redistribution lifecycle, independent detection corpus, ICAP/DLP, re-scan/rebind, delegated review, hardened production isolation and native deployment platforms remain open. Full J02 and the S-SCAN baseline row remain unqualified.

F026 adds selected genuine profile re-enrollment and [governed checked revisions](file-rechecks.md) to the combined signed/encrypted journey. Enrolling version 2 does not silently revoke version 1 or update an old policy. The operator explicitly revokes the earlier profile, selects the replacement in a new policy, reviews the exact re-check intent and creates a held child. Fresh verification and scanning still precede a separate release. A previously detected signed marker remains rejected after re-scan. These cases keep the same engine/database/configuration and qualify no feed update, general detection corpus, delegated exception, production healthcheck or native deployment platform. See [the combined sequence](signed-scanned-exchange.md).
