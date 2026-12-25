# SAML sign-in

People can sign in to the freightctl browser workspace through a SAML 2.0
identity provider (IdP) such as Keycloak, Entra ID, Okta, ADFS or Shibboleth.
freightctl implements the Web Browser SSO profile as a service provider (SP):
an HTTP-Redirect `AuthnRequest` goes out, and an HTTP-POST `Response` comes
back.

Think of a sealed letter of introduction that the person carries themselves.
freightctl writes "please introduce the bearer, reference `_abc`" and keeps the
reference in a tamper-proof cookie in that person's browser. The IdP writes a
letter back and seals it with a seal freightctl already knows. The letter
names the person and their groups, quotes the reference, and says it is for
freightctl only and only for the next few minutes. freightctl never talks to
the IdP directly. It trusts only three things: the seal, the reference it gave
this very browser, and the clock.

## In the browser

When `serve` has `--saml-config`, the sign-in page shows **Sign in with
single sign-on (SAML)** under **Or sign in with your organization**. The page
first asks `GET /v1/sign-in/methods` (public, never cached, four yes/no
answers and no names or addresses) and shows the button only when this
server has a SAML IdP. The button is a plain link to `/v1/saml/start`: the
browser carries the request to the IdP, signs in there, and the IdP's page
posts the signed response back, which ends in the same Strict session
cookie a credential file gives.

## What happens

1. **Start.** `GET /v1/saml/start` makes a fresh request ID (256 random bits)
   and sends the browser to the IdP's SSO URL. The `AuthnRequest` is
   DEFLATE-compressed and unsigned. It carries the request ID, this SP's
   entity ID, and the ACS URL with the HTTP-POST binding. The request ID and a
   10-minute expiry are sealed with AES-256-GCM into the
   `__Host-freightctl-saml` cookie, bound to the tenant, partner and SP entity.
   The cookie is Secure, HttpOnly, host-only, path `/` and **SameSite=None**.
   The IdP returns the browser with a cross-site form POST, and a Lax cookie
   would not ride along with it. The cookie only matters together with an
   IdP-signed answer to its exact request ID. freightctl stores nothing per
   attempt.
2. **Assertion consumer (ACS).** `POST /v1/saml/acs` clears the attempt cookie
   first, whatever the outcome, so one attempt finishes at most once. Then it
   checks the request and the response in this order:
   1. **The form.** The body is a single urlencoded form of at most 512 KiB,
      with exactly one `SAMLResponse` and at most one `RelayState`.
      `RelayState` is ignored, because freightctl never sends one.
   2. **The parse.** The decoded XML is at most 256 KiB, and these are refused:
      - any `<!` construct: a DTD, an entity, a comment or a CDATA section;
      - any root other than a SAML 2.0 `Response`;
      - a non-success status;
      - an `EncryptedAssertion`;
      - more than one assertion.
   3. **The signature.** The assertion itself must carry exactly one enveloped
      XML signature, verified against the **pinned** IdP certificate at the
      current time (via `goxmldsig`, behind `internal/crypto`). Only these
      algorithms are accepted:
      - RSA-SHA256/512 and ECDSA-SHA256/512 signatures;
      - SHA-256/512 digests.

      SHA-1 is refused. A signature on the Response envelope alone is not
      enough, because the envelope is not trusted.
   4. **Read only signed bytes.** Every claim is read from the bytes the
      signature covers, never from the envelope or from elements beside the
      assertion. This defeats *signature wrapping*: an attacker leaves a
      genuine signed assertion in place and adds a forged one for a careless
      reader to pick up. An unknown `Condition` makes the assertion invalid.
   5. **The profile rules.** These come from SAML profiles 4.1.4.3:
      - the assertion `Issuer` is exactly `idp_entity_id`, and an envelope
        `Issuer`, if present, matches it;
      - the envelope `Destination`, the bearer `Recipient` and the ACS URL are
        the same;
      - **both** `InResponseTo` values equal the request ID sealed in *this
        browser's* cookie. This blocks unsolicited (IdP-initiated) responses,
        login CSRF and replay into another browser;
      - every `AudienceRestriction` names `sp_entity_id`, so an assertion the
        IdP issued to another SP is refused;
      - the bearer confirmation and the `Conditions` window are in date, with
        60 s of skew allowed;
      - `IssueInstant` falls within the attempt window;
      - an `AuthnStatement` is present;
      - the `NameID` is non-empty and not transient, because a transient ID
        changes at every sign-in and cannot name a stable account.
3. **Delegation.** The `groups` attribute (configurable) is matched exactly
   against the configured roles, the same as in OIDC sign-in:
   - matching roles give the union of their permissions under one namespace
     root;
   - roles with different roots are refused;
   - no matching role is refused.
4. **Account.** A *manager* credential runs ordinary account commands. They
   are idempotent per attempt.
   - **Account identity.** The account ID is a stable digest of the IdP entity
     ID, NameID, tenant and partner.
   - **First and later sign-ins.** The first sign-in creates the account.
     A later sign-in with the same groups renews it: a new credential under
     the same authority revision, so approvals and other records bound to
     that authority carry over. A sign-in whose groups changed what the
     person may do updates and rotates instead. Either way, earlier sessions
     end. See [signing in again keeps what you approved](sign-in-renewal.md).
   - **Expiry.** The account expires `account_lifetime_seconds` after the
     latest sign-in.
   - **Session.** freightctl then sets the same Strict browser session cookie
     a credential login sets, and redirects to `/`.

`GET /v1/saml/metadata` returns this SP's metadata for the IdP administrator:
the entity ID, one HTTP-POST ACS, `AuthnRequestsSigned="false"` and
`WantAssertionsSigned="true"`.

## Removing access

- **Removed from the IdP group.** The next sign-in is refused
  (`saml_no_delegated_role`). That refusal also rotates the account to a
  credential nobody holds, so any open session ends at its next request.
- **Re-added to the group.** The next sign-in restores the same account.
- **Never signs in again.** The account expires on its own. What the person
  handed out ends with it, or some days later if the partner's [link
  rule](link-grace.md) says so. Revoke the account to end it at once.
- **Revoked by an operator.** The account stays revoked, and sign-in returns
  `account_revoked`.

## Delegation bound

The manager credential must be an account administrator (`admin` and
`accounts_manage` at `/`). It must also hold every permission any role
delegates. A role that grants more than the manager holds is refused at
sign-in, and no account is created.

## Configuration

Pass the configuration to `serve` with `--saml-config`. The example below is
JSON with comments. Remove the comments before use, because the parser is
strict and refuses unknown fields.

```json
{
  "schema_version": 1,
  "tenant": "<tenant uuid>",
  "partner": "<partner uuid>",
  "idp_entity_id": "https://idp.example.com/realms/corp",          // exact assertion Issuer
  "idp_sso_url": "https://idp.example.com/realms/corp/protocol/saml", // https; Redirect binding
  "idp_certificate_file": "/path/to/idp-signing.pem",               // one PEM certificate
  "idp_certificate_sha256": "<64 hex: SHA-256 of the certificate DER>",
  "sp_entity_id": "https://files.example.com/saml",
  "acs_url": "https://files.example.com/v1/saml/acs",               // path must be /v1/saml/acs
  "manager_token_reference": "/path/to/.private/saml-manager-token",
  "cookie_key_reference": "/path/to/.private/saml-cookie-key",      // at least 32 bytes
  "groups_attribute": "groups",                                     // default "groups"
  "email_attribute": "email",                                       // default "email"; account label only
  "account_lifetime_seconds": 900,                                  // 10 to 86400
  "require_authn_context": ["https://refeds.org/profile/mfa"],      // optional; see below
  "roles": [
    {"group": "freightctl-operators", "permissions": ["list", "read", "write"], "namespace_root": "/"}
  ]
}
```

- **The certificate pin.** The IdP's signing certificate is pinned twice: by
  the file, and by the SHA-256 of its DER bytes. Replacing the file alone does
  not change whom freightctl trusts; `serve` refuses to start instead.
  Compute the pin with:

  ```bash
  openssl x509 -in idp-signing.pem -outform DER | shasum -a 256
  ```

- **Rotating the IdP signing key.** Update both the file and the pin, then
  restart `serve`.
- **Certificate validity.** The pinned certificate's validity window is
  enforced. An expired IdP certificate stops sign-in until it is rotated.
- **IdP client settings.** Configure the IdP's SP entry (Keycloak calls it a
  "client") with:
  - this `sp_entity_id`;
  - this ACS URL for the POST binding;
  - signed assertions with RSA-SHA256 or stronger;
  - a persistent or username NameID;
  - a group membership attribute named like `groups_attribute`, with plain
    group names.

## Requiring the IdP's extra step (MFA)

`require_authn_context` lists 1 to 8 authentication context class URIs
(no spaces, no XML markup, no duplicates). Every sign-in then needs an
extra step at the IdP, such as a code from an authenticator app.

**ELI5:** the front desk asks the passport office for a passport stamped
"checked twice". It then reads the stamp on the passport itself. A passport
stamped only "checked once" is turned away, even if someone tore the
request off the envelope on its way to the office.

- **Asking.** The `AuthnRequest` carries `<samlp:RequestedAuthnContext
  Comparison="exact">` with the listed classes. Keycloak, for example,
  steps up to the level its client maps the class to, and refuses a class
  it does not know as an invalid request.
- **Checking.** freightctl does not trust that it asked. The `AuthnRequest`
  is unsigned, so anyone in the browser's path could strip the request.
  Every `AuthnStatement` in the signed assertion must name one of the
  listed classes in its `AuthnContextClassRef`. Otherwise sign-in is
  refused with `403 saml_mfa_required`, before any account is created,
  changed or disabled. The `saml_sign_in` log line records the accepted
  class, and `saml_sign_in_refused` with that reason the classes the
  assertion named instead.
- **Classes are the IdP's names.** In Keycloak, use the step-up browser
  flow, with "Condition - Level of Authentication" sub-flows (level 2 adding
  **OTP Form**), and give the SAML client an ACR-to-level map such as
  `{"urn:example:loa:silver":1,"urn:example:loa:gold":2}`. Keycloak then
  states the class that matches the level reached.

Without `require_authn_context`, freightctl asks for nothing and accepts any
class.

## Refusals

| Status | Code | Meaning and next step |
|---|---|---|
| 404 | `saml_not_configured` | `serve` was started without `--saml-config`. |
| 400 | `invalid_saml_request` | The ACS form is not exactly one bounded `SAMLResponse` (and optional `RelayState`), or start carried a body or query. |
| 400 | `saml_state_invalid` | The attempt cookie is missing, expired, already used or sealed for another deployment. Start again from `/v1/saml/start`. |
| 403 | `saml_mfa_required` | `require_authn_context` is set and an authentication statement names no listed class: the IdP did not confirm the extra step. Complete it at the IdP, or fix the IdP's flow or the list. |
| 401 | `saml_response_rejected` | The response failed parsing, the pinned-certificate signature, or a profile rule (issuer, audience, recipient, destination, request ID, time window, NameID). Check the pin, the IdP client settings and clocks. |
| 403 | `saml_no_delegated_role` | None of the person's groups map to a role, or the groups name different roots. |
| 403 | `permission_denied` | A role delegates more than the manager credential holds. |
| 403 | `account_revoked` | An operator revoked this person's account. |

**In a person's browser.** When the ACS post request is a top-level page
navigation (the browser sends `Sec-Fetch-Mode: navigate` and
`Sec-Fetch-Dest: document`), a refusal answers `303` to
`/#sign-in-refused=<code>` instead of the JSON, and sets no session cookie.
Like a note on the door saying why it stayed shut, the code rides in the
fragment, which never reaches a server; the sign-in page says what happened
in words and removes the code from the address bar. API clients and scripts
keep the JSON refusal above.

## Proof

`TestSAMLSignInThroughStockKeycloak` (build tags `integration samlpeer`) runs
the stock Keycloak 26.8.2 image, pinned by digest, as the IdP. It runs in a
task-owned container capped at 1 GiB and 1 CPU, with a realm holding two users,
two groups and two SAML clients. It uses real PostgreSQL. The pin is read from
Keycloak's own SAML descriptor, and group changes go through Keycloak's admin
REST API. The test checks:

- the SP metadata, and the attempt cookie's attributes;
- a successful sign-in carries exactly the delegated permissions on the
  stable SAML account, and the ACS clears the attempt cookie;
- a captured response replayed without an attempt cookie, or with another
  browser's attempt, is refused;
- an assertion edited after signing is refused, whether the NameID or the
  group value was changed, even when it answers this browser's own request;
- a genuine assertion Keycloak issued to **another SP**, in answer to this
  browser's request ID and posted to this ACS, is refused by audience;
- over-delegation is refused;
- removing the person from the group refuses sign-in and ends the open
  session, and re-adding them restores the same account;
- a pin that does not match the file stops startup, and a deployment pinned
  to another certificate refuses Keycloak's genuine assertions;
- malformed, duplicate-field, extra-field and oversized ACS forms are refused,
  and every route answers 404 when SAML is not configured.

`internal/crypto` unit tests cover the signature boundary:

- forged, wrapped and nested-signature responses;
- SHA-1, expired certificates and another IdP's key;
- encrypted assertions, failed statuses, unknown conditions and comments;
- DTDs, oversized responses and weak or ambiguous pins.

`internal/saml` unit tests cover strict configuration, the `AuthnRequest`, the
sealed attempt, and every profile rule.

`TestSAMLSignInNativeBrowserFollowsTheProviderButton` (build tags
`integration samlpeer sharebrowser`) walks a real Chromium-family browser
from the embedded sign-in page through the same Keycloak: the Redirect
binding out, Keycloak's own login page, and its auto-submitting POST binding
back to the ACS. The browser reaches freightctl as `localhost` and Keycloak
as `127.0.0.1`, two different sites, so the POST back crosses sites as it
does with a real IdP. The page shows the SAML button and nothing else. A person in
no group comes back to the sign-in page with the reason in words and a clean
address bar. An operator lands in the workspace, stays signed in across a
reload and is signed out by **Sign out**. Only freightctl and Keycloak are
contacted, no password appears in an address, axe finds no WCAG 2.2 AA
violation, and PostgreSQL records exactly one session, opened and then
revoked.

`TestSAMLStepUpThroughStockKeycloakNativeBrowser` (build tags
`integration samlpeer sharebrowser`) runs the same Keycloak with its
documented step-up flow. Level 1 is the password, and level 2 adds the code
from an authenticator app (RFC 6238). The SAML client maps a silver and a
gold class to the two levels. freightctl requires gold:

- **The request.** freightctl's `AuthnRequest` carries exactly the gold
  class.
- **The ordinary sign-in.** Keycloak asks Ana for the password and then
  the code, which the script computes from the realm's secret. The signed
  assertion names gold, and freightctl opens the workspace.
- **The stripped request.** In a fresh browser, the script starts the
  sign-in itself (trusting only freightctl's certificate) and strips the
  `RequestedAuthnContext` before going on to Keycloak. Keycloak stops at
  the password and signs a silver assertion. freightctl refuses it with
  the reason in words on a clean sign-in page.

Only freightctl and Keycloak are contacted, and neither the password nor
the code appears in an address. axe finds no violation. PostgreSQL records
exactly one browser session, the gold one.

## Limits

- One tenant, partner and IdP per `serve`.
- No IdP-initiated sign-in. It is refused by design, because it cannot be
  bound to a browser.
- No encrypted assertions. Use TLS to the ACS. An IdP that encrypts must turn
  encryption off for this SP.
- No signed `AuthnRequest`, and no SAML single logout (SLO).
- No SCIM or other pre-provisioning: accounts appear at first sign-in.
- Only Keycloak's step-up flow ran here; other IdPs' class URIs (such as
  REFEDS MFA) are configuration.
