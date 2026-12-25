# RADIUS sign-in with a challenge code

People can sign in to the freightctl browser workspace through a RADIUS
server, including the second step most RADIUS MFA uses: "enter the 6-digit
code from your authenticator app". The server can be FreeRADIUS or any RADIUS
server that speaks RadSec (RADIUS over TLS, RFC 6614).

Think of a front desk that phones the security office. freightctl never
stores or judges the password or the code. It passes them to the office over
a locked line, relays any question the office asks back to the person, and
on "accept" hands out a short-lived account. That account opens only what the
office's group labels (RADIUS `Class` attributes) were delegated, the same way
as with [OIDC](oidc-sign-in.md) and [LDAP](ldap-sign-in.md) sign-in.

## In the browser

When `serve` has `--radius-config`, the sign-in page shows a **Password and
code sign-in** form under **Or sign in with your organization**. The page
first asks `GET /v1/sign-in/methods` (public, never cached, four yes/no
answers and no names or addresses) and shows the form only when this server
has a RADIUS server.

1. Type the username and password and choose **Sign in with password and
   code**. The button stays off until both meet the input rules below.
2. If the server asks a question, the form shows the server's own words (for
   example "Enter the 6-digit code from your authenticator app") and a
   **Code** field. The one-time challenge token stays in the page's memory
   only. **Start again** forgets it.
3. **Send the code** finishes the sign-in. A refused code starts again from
   the password, because the server used up that token whatever the outcome.

The password and code travel only in request bodies, never in an address,
and the fields are emptied after every attempt. Each attempt clears the last
refusal message, so a success never shows an old refusal. Success sets the
same Strict session cookie a credential file sets.

## Why RadSec only

Classic RADIUS over UDP hides the password with MD5 and a shared secret and
signs replies the same way. MD5 is broken, and the BlastRADIUS attack
(CVE-2024-3596) forges an Accept from a Reject on the wire. freightctl
therefore only speaks RADIUS inside TLS 1.3:

- the server certificate must chain to `ca_file` alone (never system roots)
  and name `server_name`;
- freightctl presents its own client certificate, so the server knows which
  client is asking;
- the RADIUS shared secret is the fixed `radsec` that RFC 6614 sets, because
  TLS carries the real protection. The MD5 fields are still filled in and
  checked as the protocol requires.

Every reply must also carry exactly one valid `Message-Authenticator`
(HMAC-MD5, RFC 3579), as the BlastRADIUS fixes advise, and a valid Response
Authenticator. A reply that fails either check, answers another request
identifier or uses another packet code is treated as "server unavailable",
never as an answer.

## What happens

1. **Password step.** `POST /v1/radius/sign-in` takes
   `{"username":"ana","password":"…"}`.
2. **Same origin only.** The request must carry this site's `Origin`, so a
   page on another site cannot log a victim into the attacker's account
   (login CSRF). Bodies are JSON and at most 4 KiB.
3. **Input check.** These are refused before the server is contacted:
   usernames that do not match `[A-Za-z0-9][A-Za-z0-9._@-]{0,127}`, and
   passwords or codes that are empty, over 128 bytes or contain NUL.
4. **Guessing limit.** After 5 rejected attempts within 15 minutes, that
   username gets 429 for the rest of the window. Other usernames are not
   affected, and the server's own lockout still applies.
5. **Access-Request.** freightctl sends `User-Name`, the hidden
   `User-Password`, `NAS-Identifier` and a `Message-Authenticator` placed
   first, over a pooled RadSec connection.
6. **The server's answer:**
   - **Access-Reject**: 401 `radius_credentials_invalid`. A wrong password,
     an unknown user and a wrong code all look the same.
   - **Access-Challenge**: 200 with `{"challenge","prompt","expires_at"}`
     and no cookie. Nothing is signed in yet. `challenge` is a fresh 64-hex
     token; freightctl keeps only its digest, the username and the server's
     opaque `State`. `prompt` is the server's `Reply-Message` reduced to
     printable ASCII (at most 256 characters), so a server cannot inject
     markup.
   - **Access-Accept**: the `Class` attributes are the person's groups.
7. **Code step.** `POST /v1/radius/sign-in/challenge` takes
   `{"challenge":"<token>","response":"123456"}`. The token is consumed
   whatever the outcome, so it can never be replayed. It lives 2 minutes.
   freightctl sends the code with the server's `State`. After the password,
   the server may ask at most two questions; a third ends the attempt.
8. **Delegation.** Roles map exact `Class` values to permissions under one
   root, and the manager credential runs the account commands. This is the
   same code as OIDC and LDAP.
   - `Class` values must be 1-253 printable, space-free ASCII bytes, and at
     most 64 of them.
   - The account belongs to the exact RADIUS username at this server.
   - Every account expires `account_lifetime_seconds` after its latest
     sign-in.
   - A later sign-in with the same `Class` values renews the account and
     keeps its authority revision. A changed delegation rotates it. Either
     way, earlier sessions end. See
     [signing in again keeps what you approved](sign-in-renewal.md).
9. **Session.** The response sets the Strict browser session cookie and
   returns the identity and CSRF token, the same as a credential login.

The request and response bodies are in [api/sign-in.openapi.json](api/sign-in.openapi.json).

## Connections

RadSec connections are meant to be long-lived. freightctl keeps at most four
(one per work slot) and reuses them. This matters in practice: stock
FreeRADIUS keeps a client's closed socket until its idle timeout (30 s) and
caps each client at 16 connections, so opening a new connection per step
would let a burst of junk sign-ins lock everyone out for half a minute.

If a pooled connection was dropped by the server (restart, idle timeout), the
exchange fails before any reply byte arrives. Only then is that one request
sent once more on a fresh connection. A failure after a reply began is final.

## Removing access

| What happens | Effect |
|---|---|
| The server stops sending the `Class` | The next sign-in is refused (`radius_no_delegated_role`). The open session ends, because the account is rotated to a credential nobody holds. |
| An operator revokes the account | Sign-in stays refused (`account_revoked`), even after the `Class` comes back. |
| The person stops signing in | The account expires on its own. What they handed out ends with it, or some days later if the partner's [link rule](link-grace.md) says so. Revoke the account to end it at once. |

## Delegation bound

The manager credential must hold `admin` and `accounts_manage` at `/`. It
must also hold every permission that any role delegates. A role that grants
more is refused with `permission_denied`, and no account is created.

## Configuration

Pass the configuration to `serve` with `--radius-config`. The parser is
strict, so remove the comments before use.

```json
{
  "schema_version": 1,
  "tenant": "<tenant uuid>",
  "partner": "<partner uuid>",
  "address": "192.0.2.10:2083",                     // IP literal and port; no DNS lookup
  "server_name": "radius.example.com",              // must be in the server certificate
  "ca_file": "/path/to/radius-ca.pem",              // the only trust anchor
  "client_certificate_file": "/path/to/freightctl-client.pem",
  "client_key_reference": "/path/to/.private/freightctl-client.key",
  "nas_identifier": "freightctl",                   // default
  "manager_token_reference": "/path/to/.private/radius-manager-token",
  "account_lifetime_seconds": 900,                  // default; 10 to 86400
  "roles": [
    {"group": "freightctl-operators", "permissions": ["list", "read", "write"], "namespace_root": "/"}
  ]
}
```

On the server, register freightctl as a TLS client with secret `radsec`,
require client certificates and `Message-Authenticator`, and send the groups
as `Class` attributes on Access-Accept. The FreeRADIUS policy used in the
proof (password with `pap`, then an Access-Challenge whose `State` is kept
single-use in the `cache` module, then `totp`) is in
`internal/api/radius_peer_integration_test.go`.

## Refusals

| Status | Code | Meaning and next step |
|---|---|---|
| 404 | `radius_not_configured` | `serve` was started without `--radius-config`. |
| 403 | `browser_origin_denied` | The request did not come from this site. |
| 400 | `invalid_radius_sign_in_request` | The body, username, password, code or token shape is not acceptable. |
| 401 | `radius_credentials_invalid` | The server rejected the password or code, or asked too many questions. |
| 401 | `radius_challenge_unknown` | The challenge token is unknown, used or expired. Start again. |
| 429 | `radius_sign_in_throttled` | Too many rejected attempts for this username. Wait 15 minutes. |
| 503 | `radius_sign_in_busy` | Four sign-ins are already talking to the server, or 1000 challenges are open. Retry. |
| 502 | `radius_server_unavailable` | Connection, TLS (floor, trust or client certificate), or a reply that failed its checks. Check the server, its CA and freightctl's client certificate. |
| 403 | `radius_no_delegated_role` | No role matches the person's `Class` values, or they name different roots. |
| 403 | `permission_denied` | A role delegates more than the manager holds. |
| 403 | `account_revoked` | An operator revoked this person's account. |

## Proof

`TestRADIUSSignInStockFreeRADIUSRadSecWithTOTPChallenge` (build tags
`integration radiuspeer`) runs a task-owned stock FreeRADIUS 3.2 `radiusd`
on loopback with two RadSec listeners: TLS 1.3 only and TLS 1.2 only.
Certificates come from stock OpenSSL, and the test uses real PostgreSQL. It
checks:

- the password alone earns only the server's question, and the code then
  gives a session with exactly the delegated permissions;
- a challenge token cannot be answered twice;
- a wrong password, an unknown user, another user's password and a wrong code
  give identical 401s;
- odd usernames, empty passwords and empty codes are refused before contact;
- missing or foreign origins are refused;
- repeated guessing gives 429;
- over-delegation is refused;
- the TLS 1.2-only listener, a server certificate from another CA and a client
  certificate the server does not trust are all refused. Two controls keep
  these honest: stock `openssl s_client` completes a TLS 1.2 handshake with
  that listener, and a correctly configured client gets the question right
  after;
- a stopped server gives 502, and sign-in recovers after it restarts;
- removing the `Class` refuses sign-in and ends the open session;
- operator revocation outlasts restoring the `Class`;
- the account expires on its own;
- a burst of 20 more attempts never meets the server's connection cap.

`TestRADIUSSignInNativeBrowserAsksForTheCode` (build tags
`integration radiuspeer sharebrowser`) walks a real Chromium-family browser
through the same stock FreeRADIUS from the embedded sign-in page. The script
plays the authenticator app: it computes each TOTP code from the seed
(HMAC-SHA1, 30 seconds, 6 digits) without freightctl's code. The page shows
the form and nothing else. A wrong password is refused in words. The right
password brings the server's question; a wrong code is refused and the form
starts again. The right code opens the workspace with no stale refusal, a
reload keeps it and **Sign out** ends it. A person the server accepts
without a delegated `Class` is refused in words. No password appears in an
address, axe finds no WCAG 2.2 AA violation, and PostgreSQL records exactly
one session, opened and then revoked.

## Limits

- One RADIUS server, tenant and partner per `serve`; no failover list.
- RadSec only: no RADIUS over UDP or DTLS, and no EAP methods.
- Challenge tokens and failure counts are kept in memory per process, so a
  restart or a second `serve` behind a load balancer loses open challenges.
- Browser and API sign-in only: SFTP, FTPS and other protocol logins still use
  account credentials.
- Stock FreeRADIUS's `rlm_totp` accepts each code only once. A second
  sign-in inside the same 30-second step needs a code the server has not
  seen yet, so the person waits for the next code.
