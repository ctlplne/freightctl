# Emergency access

Sometimes every administrator of a partner is locked out at once: the only
account manager lost their phone and every recovery code, the identity
provider they sign in through is down, or their credential expired. Nobody
inside freightctl can let them back in, because every way back in needs an
administrator. Emergency access is the building's fire key in a sealed box:
whoever breaks the seal gets in, the broken seal is plain for everyone to
see, and the key stops working by itself.

## Who can open it

Only someone who holds the **database administrator reference**, the same
protected file `freightctl init` and `freightctl restore-hold` use. That is
host-level authority: anyone holding it can already change the database
directly, so emergency access gives them nothing new, but it gives them a
narrow, recorded way to do the one thing they need instead of editing
tables by hand.

## Open it

```bash
freightctl emergency-access -admin-dsn-file .private/pg-admin.dsn \
  -tenant "$tenant" -partner "$partner" \
  -token-file .private/emergency.token \
  -reason "INC-2041 sole manager lost MFA" -lifetime 1h
```

It:

- writes a new credential to `-token-file`, a path you name (there is no
  default), as an owner-only file, and refuses a file that already exists;
- opens an account at the partner's root labeled `Emergency access:` and
  the reason, which may **only repair access**: manage accounts (reset a
  second factor, rotate, re-enable or create a manager) and read the audit
  history, with `read` and `list` to see what it repairs. It moves no
  files, sends nothing and approves nothing. Give `-permissions` only if the
  emergency truly needs more, and name each one;
- makes the account expire after `-lifetime`: at least a minute, at most 24
  hours, an hour by default;
- records an `EmergencyAccessGranted` event in the partner's audit history
  with the reason, the permissions, the expiry and that it was opened
  through the database administrator reference;
- prints the account ID, label, permissions and expiry (never the
  credential), and a warning on standard error.

The reason must be 1 to 110 bytes of printable text (fewer letters if they
are accented), such as a ticket reference; it becomes part of the account's label and of the audit record,
so write something a colleague will understand, and nothing secret. A
partner that does not exist is refused; emergency access never creates one.
A refused request leaves no credential file behind.

## Who notices

- Every account manager sees the account under **Attention → expiring
  credentials** (`credential_expiry`), labeled with the reason, until it
  expires.
- The accounts list shows it with its label and expiry.
- The audit history and the [signed audit export](development.md#signed-audit-snapshots) carry
  the `EmergencyAccessGranted` event and everything the account does.

## Use it, then close it

Sign in with the emergency credential (for example in the browser with the
credential file) and restore ordinary access: [reset the locked
manager's two-step sign-in](mfa.md#lost-the-phone-and-every-recovery-code),
rotate or re-enable their account, or create a new manager. Then revoke the
emergency account like any other account, or let it expire; an expired
credential is refused like any expired one. Afterwards, read its actions in
the audit history and keep the incident's reason with your records.

## Limits

- It does not bypass PostgreSQL's row security for the running server or
  widen what the server's runtime role may do.
- It does not replace having two account managers: two people who can
  reset each other make emergency access a rare event.
- Proof: `TestEmergencyAccessOpensATimeLimitedAuditedWayBackIn` (tag
  `integration`, real PostgreSQL) checks the refusals (no reason, a line
  break, too long a reason, a lifetime out of bounds, an unknown permission
  or partner) leave no credential, the owner-only file, the exact
  permissions, the accounts list, Attention, the audit event, that an
  existing file is never overwritten, and that an expired credential is
  refused.
