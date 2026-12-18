# Partner branding

Branding is the sign on a partner's door. A partner's account manager
chooses the name shown at the top of its pages, a colour for their buttons,
a short welcome line and, if they like, a small logo. Share links, guest
packages, invitations, sign-up forms, secure forms and the signed-in
workspace then show that sign, so a recipient can see whose door they are
at. A sign grants nothing. It is shown to anyone who holds a link into the
partner, because that is what a sign is for, so put nothing private on it.

## What a sign holds

| Part | Rule |
| --- | --- |
| Display name | 1 to 64 characters of plain text, shown at the top of link pages and in the workspace header |
| Accent colour | `#rrggbb` in lower case. White button text on it must reach the WCAG 2.2 AA contrast of **4.5 to 1**; a lighter colour is refused (`branding_contrast_too_low`) |
| Welcome message | optional, up to 500 characters, several lines allowed |
| Logo | optional PNG of at most 64 KiB and 16 to 512 pixels on each side |

Text that could read differently from what it is is refused: control
characters (a newline only in the message), bidirectional overrides and
isolates, the byte-order mark, and text not in Unicode NFC form.

## How a logo is kept

freightctl never stores the file you upload. It checks the PNG signature
and the picture's size before decoding any pixel, decodes it, and draws it
again as a plain PNG. Only that redrawing is stored: no text chunk, no
trailing bytes and nothing another program could read as a different
format. Think of tracing a picture onto the sign by hand, so no note hidden
on the back comes with it. The API and the CLI trace logos the same way
(`internal/branding`).

The logo is served from freightctl's own address only, as `image/png`
with `X-Content-Type-Options: nosniff`, `Content-Security-Policy:
default-src 'none'; sandbox` and an `ETag` of its SHA-256. Its address
carries that digest, so a new logo is a new address.

## Changing it safely

Each change names the revision it replaces (`expected_revision`, 0 when none
is set). If someone else changed the branding in between, or a reply was
lost and you retry, the change is refused with `revision_conflict`; reading
the branding shows whether your change landed. To keep the logo, send
`keep_logo`; to remove it, send neither a logo nor `keep_logo`.

Every revision is an immutable `PartnerBrandingChanged` event holding the
name, colour, message and the logo's SHA-256, never the picture. Migration
151 adds `partner_branding` under forced row-level security: anyone in the
partner's scope may read it, only an account manager (`admin` and
`accounts_manage` at the partner root) may write it, every change needs its
exact event, and the row cannot be deleted.

## Where to do it

**Browser.** The **Accounts** tab has **Partner branding**: the name, a
colour picker that shows the contrast and a sample button, the message and
the logo, with the current logo and **Remove the logo**. The accent takes
over primary buttons through CSS custom properties set from script, which
the page's `style-src 'self'` policy permits.

**The partner's sign-in page.** The plain sign-in page cannot know which
partner you belong to until you type its IDs, so it cannot show a sign.
**Partner branding** therefore shows a **Sign-in link for this partner**
(`https://<server>/#sign-in=<tenant>/<partner>`) with **Copy sign-in link**.
Opening it shows the ordinary sign-in form with both workspace IDs filled in
and the partner's sign above it, in its accent. The two IDs are not
secrets and the link grants nothing: the part after `#` never reaches the
server, the sign comes from the same public branding route link pages use,
and each person still signs in with their own credential file. A partner
with no branding gets the same form with the IDs filled in and no sign.

**HTTPS API** (see `docs/api/branding.openapi.json`):

| Route | Who |
| --- | --- |
| `GET /v1/tenants/{tenant}/partners/{partner}/branding` | any signed-in account |
| `POST /v1/tenants/{tenant}/partners/{partner}/branding` | account manager; body `{"expected_revision","display_name","accent","message","logo_png_base64","keep_logo"}` |
| `GET /v1/shared/{tenant}/{partner}/branding` | any link page, no session: name, accent, message and logo digest |
| `GET /v1/shared/{tenant}/{partner}/branding/logo` | any link page, no session: the traced PNG |

**CLI**:

```bash
freightctl branding-set -request-file branding.json -logo-file logo.png
```

`branding.json` holds `{"expected_revision","display_name","accent","message","keep_logo"}`.
`branding-status` prints the current branding.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_branding` | 400 | fix the name, colour format, message, or use a PNG of at most 64 KiB and 16 to 512 pixels |
| `branding_contrast_too_low` | 400 | choose a darker colour |
| `permission_denied` | 403 | ask an account manager |
| `branding_not_set` | 404 | the partner has no branding (link pages then show none) |
| `revision_conflict` | 409 | read the current branding and change it again |

## Evidence and limits

- `TestPartnerBrandingRevisionsReadersAndDatabaseRefusals` (real
  PostgreSQL): invalid input and low contrast, a reader refused, revisions,
  keeping and removing the logo, public reads, another tenant seeing
  nothing, and raw SQL forgeries refused.
- `TestPartnerBrandingOverHTTPSNormalizesLogosAndServesThemSafely`: a PNG
  hiding a text chunk is stored as plain pixels; a GIF, too few or too many
  pixels, over 64 KiB, bad base64 and unknown fields are refused; a
  near-limit logo fits; the public logo carries its safety headers, ETag and
  304.
- `TestBrandingCLISetsTracesKeepsAndRefuses`: the CLI stores exactly the
  picture the API would.
- The `sharebrowser` tag runs
  `TestPartnerBrandingNativeBrowserSetsShowsAndRemovesTheSign` in a real
  sandboxed Chromium-family browser: a pale colour is refused in the page,
  the manager's branding reaches the workspace and a stranger's sign-up page
  (logo loaded, buttons in the accent), the partner's sign-in link opens
  the sign-in form with both IDs filled in, the sign and an accent-coloured
  **Connect**, and its credential signs in; removing the logo takes it
  off, and four axe checks pass.
- `web/tests/branding.test.mjs` checks that a sign-in link carries exactly
  the two lower-case workspace IDs and nothing else.

Not yet done: a dark-mode accent, logos in other formats, branding the
directory (OIDC, SAML, LDAP, RADIUS) sign-in buttons per partner, and runs
on native Linux and Windows browsers (owed by CI).
