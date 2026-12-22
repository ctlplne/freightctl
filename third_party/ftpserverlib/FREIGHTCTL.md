# Pinned FTP protocol engine

This directory is the MIT-licensed `github.com/fclairamb/ftpserverlib` v0.32.7 source at commit `a4adf0322c6c4f72e027f5106eeb918d5086f58f`. The original `license.txt` applies to this dependency. `UPSTREAM.json` records every copied file's original SHA256, its local SHA256, the added tests and the permitted patch scope. Core uses a local Go-module replacement; it never patches the Go module cache.

The local changes provide an explicit passive listen IP before the socket opens, refusal-only command policy, active-socket lifetime control, numeric PORT/EPRT parsing without DNS, RFC2428 delimiter/family handling, consistent PROT case handling, and an idle timer that never ends a session whose transfer is still being answered. Upstream refusal checks remain: malformed families are rejected at parsing, while valid-family cross-peer requests still reach the peer-refusal check. The tests also generate a fresh TLS key at runtime; the original reusable private key is not included. New native socket and parser tests exercise these changes. The application keeps wildcard passive binding and port multiplexing unavailable through its adapter.

The engine is a documented protocol-library cryptographic boundary: it internally uses Go TLS, while `internal/crypto` loads the server identity and requires per-control-session TLS1.3 resumption on data channels. `internal/ftpsd` supplies the only filesystem driver. It maps operations to scoped PostgreSQL/custody services; it never supplies an OS filesystem or relaxes transport policy.

Run the focused patch tests with `GOMAXPROCS=1 GOMEMLIMIT=192MiB sh scripts/go.sh -C third_party/ftpserverlib test -race -run TestFreightctl ./...`. Full upstream protocol/race tests run on isolated native GitHub runners; their platform skips remain visible and do not qualify product behavior. The actual application, database, storage, stock clients and malicious-client cases have separate gates. `scripts/check-ftp-engine.py` checks local bytes and the patch inventory; hashes prove source identity, not protocol correctness or security.

The passive-wrapper failure regression now checks that both exact listeners
created for two PASV attempts are closed after the wrapper returns an error.
The second attempt still has to acquire the same configured port. This avoids
mistaking a new process's later bind to that port for a socket kept open by
the FTP engine. The local test driver observes the listeners; production
listener code and the pinned upstream source identity are unchanged.

The optional `ClientContextExtensionTransferType` exposes the engine’s accepted TYPE state to file-open callbacks. Upload tickets require binary bytes; the adapter does not infer state from a command-policy hook that runs before execution. No transfer parsing, TLS or authentication rule is changed by this getter. Native ticket journeys exercise ASCII refusal, exact REST, interrupted checkpoints and verified completion.

A driver error may implement `ReplyCoder` to choose its own 4xx or 5xx reply for a transfer. freightctl's AS3 receiving uses it so that a temporary refusal (key material unreadable, storage not ready) answers 451 and the partner retries, while a refused message keeps 550. A code outside 400-599 falls back to the engine's default. `TestFreightctlDriverErrorChoosesItsReplyCode` covers both.

The optional `MainDriverExtensionActiveDialer` lets the driver open an active-mode data connection itself instead of the engine's direct dial. freightctl uses it to ask the gateway's link to have the edge dial the client back, because behind a DMZ gateway only the edge can reach the client. The engine still applies the active wrapper and TLS to the connection the driver returns, and a refusal fails the transfer without a direct dial. `TestFreightctlActiveDialerReplacesTheDirectDial` covers both paths.
