# HTTPS API route index

Everything freightctl does over HTTPS goes through one server, and
[api/openapi.json](api/openapi.json) lists every route it serves: all 367 of
them at this writing, counting the tus HEAD and OPTIONS methods. Think of it as the building directory by the front door. It names every
door, who may open it and where the detailed floor plan is kept. It is not
typed up by hand: the server keeps a ledger of each route as it registers it,
and a test regenerates the directory from that ledger and fails if the
committed file differs by one byte.

Every route now names its detailed contract (`x-freightctl-contract`): 49
files under [api/](api/) describe each request and response body, header,
parameter and refusal. A family's routes come from one Go list that both
the server registers and its contract test compares, and each body schema
is generated from the Go type the server really decodes or answers with.
So an undocumented route, a renamed field or a changed answer fails a test
instead of drifting. Where a body used to be an untyped map, it became a
named type that writes the same bytes, and a test proves the bytes are
unchanged.

## How to read it

Each operation carries:

- **`x-freightctl-pattern`**: the exact Go `ServeMux` pattern the server
  registered, for example `POST /v1/tenants/{tenant}/partners/{partner}/shares`.
- **`security`**: who may call it.
  - `credential`: the 64-hex-digit account credential as `Authorization:
    Bearer`. When it is present it always wins; a cookie is never used
    instead.
  - `browserSession`: the `__Host-freightctl-session` cookie, valid only for
    its own tenant and partner. Any method other than GET and HEAD also needs
    `X-CSRF-Token` and a same-origin request.
  - `metricsToken`: the operator's metrics token, for `GET /metrics`.
  - an empty list: public. That means the browser page and its assets,
    `/healthz`, `/readyz`, the two [share-link](shares.md) recipient routes,
    the three [guest-package](packages.md) recipient routes, the
    [guest invitation](guests.md) redemption route, the three
    [secure form](forms.md) submitter routes, the three
    [guest sign-up](guest-sign-up.md) routes and the two
    [partner branding](branding.md) reads, which show only the partner's
    sign. A link secret or claim is the only authority for the others.
- **`x-freightctl-contract`**: the detailed contract (`docs/api/*.openapi.json`)
  that publishes the request and response schemas. Every route has one.
  Most contracts are bound to the Go types by their own tests, which
  regenerate the schemas from the types and fail on any difference; the
  index test checks every contract's routes. Protocol routes (OpenID
  Connect, SAML, RFC 8693, WebDAV, MCP, Prometheus) cite their standard for
  what the standard defines.
- **Refusals** are JSON `{"error":"code"}`. The code names the next step.

The WebDAV view is registered for any method: reads and governed writes on
the same custody paths. It takes a bearer credential only, never a cookie.
The index lists it once, as `GET`, marked `x-freightctl-any-method`.

## What is proven for every route

`TestEveryRouteRefusesStrangersOverHTTPS` walks the server's own ledger
over real HTTPS against real PostgreSQL. It tries every door three ways:

1. **No key.** Every non-public route answers `401`. The exceptions are the
   two routes that hand out and end browser sessions, which reject a
   malformed request first (`400`). MCP and tus requests are sent with valid
   framing, so the credential check is what answers.
2. **A real key in someone else's lock.** The real administrator credential
   is sent for another tenant, and then for another partner. No route
   answers with success or a server error. Many answer `400`, because they
   check the request's shape before looking up the credential. That is safe:
   a shape refusal names no data. The one `503` is
   `audit_signing_unconfigured`, a deployment setting the fixture leaves off.
3. **The master key with nothing in hand.** With an empty JSON body and no
   `Idempotency-Key`, no command (POST, PUT or PATCH) succeeds, and nothing
   answers with a server error. Reads may answer `200`, and MCP's `tools/list`
   is a read.

`TestRouteIndexMatchesServedRoutes` then fails if a route is added, renamed or
removed without the index changing in the same commit. It also fails if any
detailed contract describes a route the server does not serve. A planted
unauthenticated route was caught by both tests.

## Changing a route

After adding or changing a route, regenerate the index and review the diff:

```bash
FREIGHTCTL_UPDATE_ROUTE_INDEX=1 sh scripts/go.sh test ./internal/api -run TestRouteIndexMatchesServedRoutes -count=1
```

## Checked by an outside referee

freightctl's own tests compare each contract with the Go types and the
served routes, which is like the author marking their own homework.
`scripts/validate-api-contracts.py` also hands every file in `docs/api/`
to the python-openapi project's stock validator. That validator checks
each one is a correct OpenAPI 3.1 document: every `$ref` resolves, every
path parameter is declared, and every schema is valid JSON Schema. The
tool and its whole dependency closure are pinned by version and wheel hash
in `scripts/api-contract-validator.requirements.txt`, and the core CI job
runs it:

```sh
python3 -m venv .cache/freightctl-openapi-venv
.cache/freightctl-openapi-venv/bin/pip install --require-hashes --no-deps \
  --only-binary=:all: -r scripts/api-contract-validator.requirements.txt
.cache/freightctl-openapi-venv/bin/python scripts/validate-api-contracts.py
```

It prints `OK` or `FAIL` per contract and exits non-zero on any failure.
Its first run found that the notifications contract pointed its refusal
at a missing `Error` schema and described retention refusals the
notifications routes never send. Both were fixed.

Contracts are generated from the Go types the server uses, so they
cannot drift without a test failing. Two shapes contain themselves (a
routing `Condition` holds conditions, and a routing `ProgramNode` holds
nodes), which the generator cannot follow. Those two are written by hand
in [api/workflows.openapi.json](api/workflows.openapi.json) (and copied into
[api/workflow-collections.openapi.json](api/workflow-collections.openapi.json), whose routing uses them), and
`TestWorkflowContractMatchesTypesAndRoutes` and
`TestCollectionContractMatchesTypesAndRoutes` check that their property
names are exactly the Go fields.

## Checked against real answers

A contract can match the Go types and still be wrong about what the server
sends: a type can encode differently from its shape, and a hand-written
schema can fall behind. So every JSON answer the HTTPS integration suite
receives through its two shared request helpers is validated against the
response schema its route's contract publishes for that status, refusals
included (`checkResponseContract` in `internal/api/contract_runtime_test.go`,
which follows references across contract files). Set
`FREIGHTCTL_CONTRACT_CHECK_REPORT=FILE` to have the suite write how many
answers and operations it validated.

Its first runs found real faults (D195, D196). The schema generator had
described every `json.RawMessage` field (a JSON value already encoded) and
every `[]byte` field (a base64 string) as an array of byte values, in 14
contracts. Several hand-written contracts had also fallen behind the
server: they listed only seven of the eleven Attention sections, closed a
schema then extended it with `allOf` (which no answer can satisfy), did not
allow the retention policy read's `null`, gave refusal statuses no body, and
omitted WebDAV's JSON answers. All are fixed, and the Attention section list
is now tied to the server's by a test.

### Times are answered in UTC

Every instant an answer gives is in UTC and ends in `Z`
(`"2026-12-19T21:04:00.123456Z"`), whatever time zone the server runs in.
The same runtime check fails any answer that carries an offset instead,
naming each field. It exists because one did (D198). PostgreSQL hands times
back in the server process's own zone. Upload sessions, accounts, the
inactivity rule, Attention digests and migration waves passed them on
as-is, so on a server set to India Standard Time a wave recorded at
21:04 UTC was answered as `02:34+05:30`. The browser, which labels times
UTC, showed "02:34 UTC". Those reads now convert to UTC, and the browser
converts any instant it shows instead of reading the digits off the
string.

### Refusals any route can give

A refusal answers `{"error": "<code>"}` with a stable code a client can act
on. A route's own codes are named in its contract, as prose or in an
`x-freightctl-refusals` list (`code`, `status`, `when`). These come from
shared layers, so any route may give them:

| Code | Status | Means | What to do |
| --- | --- | --- | --- |
| `unauthorized` | 401 | No credential, or one that is unknown, expired, revoked or stopped | Sign in again, or use a current credential |
| `permission_denied` | 403 | The account lacks the permission or folder authority this needs | Ask an account manager |
| `csrf_required` | 403 | A browser-session command arrived without the session's `X-CSRF-Token` | Send the token from the session answer |
| `browser_origin_denied` | 403 | A browser-session request came from another origin | Use the workspace's own address |
| `not_found` | 404 | Nothing by that ID or path that this account may see; other accounts' things answer the same | Check the ID or path |
| `idempotency_conflict` | 409 | The `Idempotency-Key` was used before for a different request | Use a new key for a new request |
| `restore_not_acknowledged` | 409 | The database was restored from a backup and `restore-hold` has not run, so no delivery may start | The operator runs `freightctl restore-hold` ([going back](upgrades.md#going-back)) |
| `revision_conflict` | 409 | The resource changed since the revision the request named | Read it again and retry with the current revision |
| `operation_state_conflict` | 409 | The resource's state does not allow this now (held, released, revoked, finished) | Read its state first |
| `path_exists` | 409 | Something already has that path or name | Choose another, or replace it where replacing is allowed |
| `storage_identity_mismatch` | 409 | The storage opened is not the one this database belongs to | Operator: check the storage path and restore pairing |
| `file_bytes_deleted` | 410 | Retention deleted the bytes; only the record remains | Nothing to read; the history stays |
| `evidence_bound_exceeded` | 413 | The answer would exceed its bound | Ask for less |
| `integrity_mismatch` | 422 | The bytes do not match the declared length or SHA-256 | Send the exact bytes again |
| `storage_reopened_retry` | 503 | Storage was reopened while answering; nothing was done | Retry the same request |
| `commit_outcome_unknown_retry_same_key` | 503 | The database lost the commit's outcome | Retry with the same `Idempotency-Key`: a finished command replays |
| `database_isolation_unavailable` | 503 | PostgreSQL's per-tenant row security could not be confirmed; nothing was done | Operator: check the database |
| `capacity_busy` | 503 | The server is full, or one address or tenant holds its whole share; nothing was done ([how many at once](#how-many-requests-at-once)) | Wait the seconds in `Retry-After`, then repeat the same request |
| `accounts_busy` | 503 | Somebody was changing this partner's accounts or approvals for longer than the 2 seconds a request waits for that; nothing was done | Repeat the same request |
| `operation_unavailable` | 503 | An unexpected failure; nothing is reported as done | Retry later and check readiness |
| `browser_session_configuration_invalid` | 503 | The server's browser session settings are invalid | Operator: fix the configuration |
| `metrics_configuration_invalid` | 503 | The server's metrics token setting is invalid | Operator: fix the configuration |
| `request_limit_configuration_invalid` | 503 | The server's limit of requests at once is invalid | Operator: fix the configuration |
| `storage_full` | 507 | The storage volume is full | Operator: free space |
| `storage_check_too_long` | 503 | A partner's files could not all be compared in the 75 seconds a web request has | Run `freightctl reconcile`, which may take longer |
| `database_storage_full` | 507 | PostgreSQL's data volume is full, so nothing was recorded or acknowledged | Operator: free space or add storage; retry the same request |
| `database_unavailable` | 503 | PostgreSQL could not be reached or the connection to it dropped, so nothing after that was recorded or acknowledged | Retry once it is reachable; operator: check `/readyz` and the database |
| `storage_quota_reached` | 507 | The server's storage quota, which all tenants share, is reached | Operator: remove files under retention or raise the quota |
| `tenant_storage_quota_reached` | 507 | The tenant holds as much of the storage as one tenant may; others are not affected | Delete files, or ask the operator for a larger part ([storage](storage-full.md#one-tenant-may-not-take-it-all)) |
| `partner_storage_quota_reached` | 507 | This partner holds as much of the tenant's storage as the tenant lets it; the tenant's other partners are not affected | Delete files, or ask the tenant's administrator for more ([storage](storage-full.md#a-limit-for-a-single-partner)) |

The browser turns each of these codes into a sentence saying what happened
and what to do next (`web/src/shared-refusals.ts`), so nobody has to look a
code up; `web/tests/shared-refusals.test.mjs` fails when this table gains a
code without one.

The HTTPS suite fails any refusal whose code is neither named in its route's
contract nor in this table (`checkResponseContract`), and
`TestEveryRefusalCodeIsDocumented` fails for any code the server can send
that is named nowhere.

### How many requests at once

Think of a post office. Everybody inside has a place to stand, and there are
many places. Only the few people at a counter are being served. Whoever
still has to fill in a form, or is reading the answer, steps aside, and the
counter is free for the next person. `serve` works the same way:

- A request has a **place** from its first header to the last byte of its
  answer. There are 256 (`serve --max-requests`, 16 to 8192). One address
  may hold a quarter of them (an IPv6 address counts by its /64 network)
  and one tenant half, so neither a single machine nor one busy tenant can
  fill the room.
  Behind the gateway, `--proxy-from` lets `serve` count each client by its
  own address ([who connected](gateway.md#who-connected-proxy-protocol)).
- It has a **turn** only while the server works for it. There are 8, as many
  as `serve` has PostgreSQL connections. A request gives its turn back while
  its body is still arriving and as soon as its answer starts to go out,
  because those take as long as the client's line does. A file being
  downloaded takes a turn again for each part it reads.

So slow lines, and clients who stop half way on purpose, cost places and
never turns. A request waits up to 5 seconds for its turn. When none comes,
or there is no place for it, the answer is `503 capacity_busy` with
`Retry-After: 1`, and nothing was done. People without an account (share
links, packages, forms, guest sign-up) have at most 6 of the 8 turns, so
they cannot keep signed-in accounts waiting. `/healthz`, `/readyz` and
`/metrics` need neither, so a busy server is not taken for a dead one and
restarted.

Other servers can be slow too. While a directory, an identity provider or a
mail relay is being asked, the request steps aside and somebody else has the
turn. Requests that keep a PostgreSQL connection while they wait for somebody
else (a delivery, a collection, a connection probe, a scan, a model) have at
most 3 turns between them, and so do requests that read whole files
(completing an upload, a copy, a storage check). Beyond that they wait up to
5 seconds and then get `capacity_busy`, while everything else is served.

Behind a reverse proxy or the freightctl gateway every request comes from
that one address, which may hold a quarter of the places, so raise
`--max-requests` there. A flood from many addresses can still fill all
places; stopping that is a job for the network in front of the server.

### Every keyed command is replayed

A command that changes something carries an `Idempotency-Key`. Sending it
again with the same key must give back the first answer, never do the work
twice. Think of a cloakroom ticket: handing the same ticket in again returns
the same coat, never a second one. So after every successful POST, PUT,
PATCH or DELETE with a key that the HTTPS suite sends through its two shared
helpers, the helper sends the identical request once more
(`replayCommand` in `internal/api/idempotency_replay_test.go`). The replay
must answer the same status and the same body. The allowed differences
are documented ones:

- A create answers `201` the first time and `200` on a replay, since
  nothing new was made. The replay says `"replayed": true`, or, for an exact
  receipt such as an integrity report, repeats the very same bytes.
- A secret kept only as its fingerprint (`link_secret`, `passcode`) is
  shown in the first answer and never again.
- WebDAV checks its conditional headers against the current state first,
  so a retry after success answers `412` (or `405` for MKCOL), or `200`
  with `namespace_state: "not-asserted-original-receipt"`. A lost WebDAV
  answer is recovered through the read-only namespace receipt endpoint
  ([protocols/webdav-read-profile.md](protocols/webdav-read-profile.md)).
- Two kinds of request are not replayed. A sign-in or MFA confirmation
  carrying a one-time code spends the code once ([mfa.md](mfa.md)). The
  deletion ledger's key is a prefix for one key per file, and each run
  reports what it found ([retention.md](retention.md)).

Its first runs replayed about 500 commands over some 70 operations and
found one fault. A replay of an account made from a template dropped its
home folder and group, and named the retry's template rather than the
original's. A template receipt written with the account now answers it
(migration 171). The suite's report (`FREIGHTCTL_CONTRACT_CHECK_REPORT`) counts the replays
and the operations they covered.

## Not yet done

- A side-by-side comparison with a licensed MOVEit Transfer REST API.
