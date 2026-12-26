# SSH keys for SFTP

Register a public key to sign in with an SFTP client. You can manage your own keys.
A workspace account manager can help a partner without asking for their account
credential or opening a shell on the server.

An SSH key pair works like a lock and the one key that fits it. Give freightctl the
lock, which is the public half. Keep the private half on the machine that signs in.
During sign-in, the client proves it holds the private key by signing a challenge.

## Make a pair

Run this on the computer that will sign in.

```sh
ssh-keygen -t ed25519 -f freightctl-key
```

Keep `freightctl-key` private. Register only `freightctl-key.pub`. OpenSSH writes
a single line. PuTTYgen's **Save public key** writes a block in SSH2 format
(RFC 4716). The server accepts both formats, up to 16 KiB. Use Ed25519, ECDSA
P-256 or RSA with 3072 to 8192 bits. Leave out any authorization options.
The account's permissions determine what the client can do.

## Register a key

In **Sign-in security** open **SFTP access**. To help a partner, open
**Accounts**, select their account and find **SSH keys**. Choose the public
file or paste it. Give the key a recognizable name, such as the computer's
name, and press **Add key**. Keep the name within 128 UTF-8 bytes. The
browser detects a private key file before sending it.

With the CLI, use the account's credential and the runtime database reference.
A manager can add `--account-id` with the partner account's UUID to the
enrollment and list commands.

```sh
freightctl ssh-key-enroll --tenant "$tenant" --partner "$partner" --token-file .private/partner.token \
  --ssh-public-file freightctl-key.pub --ssh-key-label "Backup server"
freightctl ssh-key-list --tenant "$tenant" --partner "$partner" --token-file .private/partner.token
```

Without a label the CLI uses the comment from the public key or the file name.
Use the returned SFTP username and the server address your operator supplied.

```sh
sftp -i freightctl-key USER@SERVER
```

Compare the host fingerprint shown by `sftp` with the one your operator obtained
from `serve-sftp` through a trusted channel. Stop if the two differ.

## Replace or remove a key

For a planned change, add the replacement, test it in a new SFTP connection,
then remove the old key. For a lost device, remove the old key immediately.
Match the fingerprint before pressing **Remove** or passing the old `key_id` as
`$key` in this command.

```sh
freightctl ssh-key-revoke --tenant "$tenant" --partner "$partner" --token-file .private/partner.token --ssh-key-id "$key"
```

Removal stops new sign-ins and stops open sessions on their next authorized
operation. Files already downloaded stay with their recipients. That public
key cannot be registered again in this workspace. Make a new pair.

## Recover a lost reply

The [HTTPS contract](api/ssh-keys.openapi.json) uses the following paths under
`/v1/tenants/{tenant}/partners/{partner}`.

| Request | What it does |
| --- | --- |
| `GET /ssh-keys` | Lists active registrations. A manager can add `?account_id={account}`. |
| `POST /ssh-keys` | Adds one `public_key` and `label`. A manager may include `account_id`. |
| `POST /ssh-keys/{key}/remove` | Removes the registration by UUID. Send an empty body. |

Send a fresh `Idempotency-Key` header with each change. Use 1 to 128 ASCII
letters, digits, dots, underscores, colons or hyphens. The browser supplies
this value. If the connection breaks, retry the same request with the same
value. PostgreSQL saves the receipt, the key change and its audit event in
one transaction. A retry returns the original receipt with `replayed: true`.
A different action, public key, account or label under the same request ID
returns HTTP 409 `idempotency_conflict`.

A receipt describes a past change. Use the list to see which keys still work.
Replaying an old enrollment after removal cannot restore access. The CLI accepts
`--idempotency-key` for the same behavior and returns `key` and `replayed`.
Without that option the original commands retain their top-level `key_id`,
`actor_id`, `fingerprint`, `changed_event_id` and `revoked` fields.

## Access rules and limits

- A key belongs to one account per workspace. Each account can have 50 active keys.
- Managing another account's keys requires the workspace root, `admin`,
  `accounts_manage` and every permission on that account except `operate`,
  which any such manager may grant.
- Revoking the account disables its keys. Rotating an account credential leaves
  its keys in place. An identity provider account still needs a live sign-in.
  For unattended transfers, use a dedicated account with only the required rights.
- The audit history records the actor and fingerprint for each addition or removal.
  **Last used** records a verified session's activity at most once an hour.
  Offering a public key alone does not count. A busy database can delay the timestamp.
- If the server reports `ssh_private_key`, replace that key pair. The private
  half has left your machine. Remove the corresponding registration wherever it is used.

Migrations 215 and 216 enforce the key and receipt rules. The local tests cover
OpenSSH, Chromium, PostgreSQL rollback and concurrent retries. The SSH2 sample
comes from `ssh-keygen -e -m RFC4716`. A native PuTTY client still needs testing.
