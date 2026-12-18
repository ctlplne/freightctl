# Signing in again keeps what you approved

When a person signs in through an identity provider (OIDC, SAML, LDAP or
RADIUS), or an agent exchanges its provider's access token, freightctl hands
the account a fresh credential. Before renewal existed, every fresh credential
counted as a security reset. So an approval a reviewer gave on Monday stopped
counting when they signed in again on Tuesday, with exactly the same groups.

Renewal fixes that. Think of a staff badge reprinted every morning with the
same doors on it: yesterday's signatures are still theirs. If the doors on the
badge change, the old signatures stop counting.

## The stamp

Every account carries an *authority revision*, a number that changes when what
the account may do changes. Records fall into two groups:

- **Records that copy the stamp** stop applying when it moves on. They carry
  over a renewal:
  - approvals (onboarding approvals, outbound dispatch approvals, processing
    reviews);
  - schedules the account owns;
  - exchange endpoints it receives through;
  - offers waiting for it.
- **Records that borrow the exact credential** end whenever the credential is
  replaced, renewal included, as they always have:
  - browser sessions;
  - share links and file packages;
  - guest invitations;
  - secure forms.

## What each sign-in does

| Situation | What freightctl does | Stamp | Earlier browser sessions |
|---|---|---|---|
| First sign-in | Creates a renewable account. | Starts at 1. | None yet. |
| Same label, permissions and root as last time | **Renews**: a new credential, with an expiry of now plus the configured lifetime (at most a day ahead). | Stays. | Recorded as ended. |
| The groups now give other permissions or another root | Updates the policy and rotates the credential. | Moves. | Ended. |
| No delegated group any more | Refuses the sign-in and rotates the account to a credential nobody holds. | Moves. | Ended. |
| Back in the group later | Renews from the stamp the removal left. | Stays at that value, so records from before the removal stay ended. | Recorded as ended. |
| An operator revokes the account | Refuses every later sign-in (`account_revoked`). | Moves. | Ended. |

**What counts as "the same".** Renewal compares the label, permissions and
root that the delegation produces, not group names:
- A new group that adds no permission still renews.
- A changed display name changes the account label, so that sign-in rotates.

## Accounts created before renewal

An account created by an older build cannot renew yet. At its next sign-in:
- **That sign-in rotates once more** and switches renewal on in the same step.
  A rotation always moves the stamp, so no record from before the switch can
  survive it.
- **Later unchanged sign-ins renew.**

The switch only goes one way.

## What the database enforces

The rules hold even for code that bypasses the application:

- **A renewal** (`renew` account operation) may change only two things: the
  credential proof, and an expiry at most a day ahead. Three conditions apply:
  - the account is renewable and not revoked;
  - the label, permissions and root are unchanged;
  - the stamp is unchanged.
- **Switching renewal on.** Only a rotation can do it, and that rotation must
  move the stamp. A row written directly by the database owner meets the same
  trigger.
- **Switching renewal off** is refused.
- **Ending sessions.** A renewal records each active browser session that holds
  another credential as revoked. Each one gets its own `BrowserSessionChanged`
  event, which names the renewal. The session guard admits that manager
  revocation only for a recorded renewal of the session's own stamp.
- **The eight-session bound.** Each account may hold at most eight active
  browser sessions. The ended sessions no longer count toward that bound, so
  repeated sign-ins never lock a person out.

## Limits

- **One device at a time.** Each sign-in replaces the account's one credential.
  Signing in on a second device therefore ends the session on the first, as it
  always has.
- **Links a person creates last only as long as their sign-in.** Share links,
  packages, guest invitations and secure forms act as their creator's exact
  credential each time they are used. So they stop at whichever comes first:
  - the creator's next sign-in;
  - the creator's account expiry, `account_lifetime_seconds` after their last
    sign-in (15 minutes by default, at most a day).
- **Guests depend on their inviter's account.** Guests a person invited can
  sign in only while that person's account is unexpired, and again once the
  person signs in.
- **The link lifetime policy is not decided.** Letting links outlive their
  creator's sign-in needs a policy: how long may a link keep working for
  someone the identity provider has stopped vouching for? freightctl cannot
  tell a person who left from one who has not signed in yet.
- **Agents.** See [agent sign-in](agent-token-exchange.md) for token exchange
  specifics. Each agent replica needs its own client, because each exchange
  replaces the previous credential.

## Proof

- **OIDC (stock Dex and OpenLDAP).** The journey runs these steps in order:
  1. An operator registers an exchange endpoint for a person who signed in, and
     an offer waits there.
  2. The person signs in again. Her stamp is unchanged and her earlier session
     ends.
  3. From the new session she finds the offer and retrieves its exact bytes.
  4. She signs in eleven times inside one session lifetime, and each sign-in is
     admitted.
  5. Removing and re-adding her group moves the stamp, and the old endpoint
     gives the ordinary opaque 404.
- **SAML (stock Keycloak), LDAP (stock OpenLDAP) and RADIUS (stock
  FreeRADIUS).** Each journey shows that a second sign-in keeps the stamp and
  ends the earlier session.
- **Database.** A store test covers the one-way switch, sessions ended by
  renewal and the live eight-session bound. It also checks that direct row
  writes to switch renewal on or off are refused.
- **Red checks.** The OIDC journey fails in each of two runs:
  - with rotation in place of renewal, the stamp moves from 1 to 3;
  - without ending sessions on renewal, the ninth sign-in is refused (413).
