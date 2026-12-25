# SMB delivery

Many partners, especially Windows shops, take files on a network share: a
folder on a Windows file server, a NAS or a Samba server, reached over SMB.
An SMB delivery writes one accepted file as one file into a folder of a
share that the receiver's operator runs, in the folder the operator agreed
with you.

Think of a shared office in-tray behind glass. You may not drop a letter
straight into the tray, because someone might read half of it while you are
still writing. So you write it at a side desk under a sticky note that says
"not ready" (the hidden partial name), read it back to check every word,
and only then slide it into the tray under its real name. The slide fails
if a letter with that name is already in the tray, even with different
capital letters; you never push someone else's letter out. Everything you
say through the glass is in a sealed envelope that only you and the office
can open (SMB 3.1.1 encryption), and the office proves who it is by
answering in that seal.

To send every file of a kind there, or one every night, put the same `smb`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `smb.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## The definition

A delivery request names the server, the share, the account, the folder and
the receiver's written promise. It never contains the password.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "smb": {
    "destination": {
      "address": "files.partner.example:445",
      "server_name": "files.partner.example",
      "share": "inbound",
      "domain": "PARTNER",
      "user": "freightctl-acme",
      "password_reference": "/etc/freightctl/partner-smb-password",
      "password_sha256": "<sha256 of that password file>"
    },
    "folder": "acme/invoices",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "visibility": "hidden-partial-then-rename",
      "overwrite": "rename-no-replace",
      "duplicates": "file-names-delivery-id",
      "receipt": "full-readback"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

- `address` is the server's IP address or DNS name, and its port (normally
  445). The operator's [network rules](networks.md) decide whether it may be
  reached.
- `server_name` is the server's DNS name, lower case. NTLM sign-in names
  the service `cifs/<server_name>`, so a server that checks the name it is
  called by sees its own name.
- `domain` is the account's domain or workgroup; leave it empty (`""`) for a
  local account.
- `user` is the bare account name, without `DOMAIN\` or `@realm`.
- The password file holds the password bytes exactly, with no trailing
  newline. It is read for each attempt, compared to its pin, and dropped
  when the attempt ends. A changed file blocks the delivery
  (`smb_trust_reference_changed`) instead of signing in with other bytes.
- `folder` is relative to the share: `""` for the share's root, or up to 16
  names joined by `/`.

The final file is `<folder>/<delivery id>-<filename>`, so each delivery names
a file of its own. While it is written, the bytes live at
`<folder>/.freightctl-<delivery id>.partial`.

The definition is checked twice, in Go and again in PostgreSQL. Both refuse:

- a host name of one label such as `localhost`, a port of 0 or with a leading
  zero, and an IP address as `server_name`;
- the `IPC$` share, and share names outside `A-Z a-z 0-9 . _ $ -`;
- a `user` with a domain in it, and a `domain` with spaces;
- folder and file names that Windows would not store unchanged: empty, `.`
  or `..`; containing `\ / : * ? " < > |` or a control character; starting
  with a space; ending with a dot or a space; longer than 255 UTF-16 units;
  or a DOS device name such as `CON`, `nul.txt` or `COM1`;
- a relative or unclean password reference, and an unpinned password;
- any weaker receiver contract;
- any directory, SSH, FTPS, WebDAV, AS2, JetStream, AS1, AS3, S3, Azure Blob,
  Cloud Storage, workflow or encryption field.

## How freightctl talks to the server

The SMB engine is a pinned copy of `github.com/cloudsoda/go-smb2` in
`third_party/go-smb2`, behind `internal/crypto/smb.go`. The copy adds one
call, `RenameNoReplace`; see [the engine notes](../third_party/go-smb2/FREIGHTCTL.md).

- **Dialect.** SMB 3.1.1 only. A server that offers anything older gets no
  sign-in and the delivery retries (`smb_receiver_unavailable`), so an
  operator sees it.
- **Sign-in.** NTLMv2 with message signing required. SMB 3.1.1's
  pre-authentication integrity hash binds the negotiation to the session,
  so a man in the middle cannot talk both sides down.
- **Encryption.** A guard sits between the engine and the socket and reads
  the 4-byte length and the 4-byte protocol marker of every frame in both
  directions. SMB1 and compressed frames are always refused. Once sign-in
  has finished, every frame must be an encrypted transform frame; a plain
  frame is refused before it is sent or delivered, and the connection is
  closed. A server that signs but does not encrypt therefore never sees the
  share name, a path or a byte of the file (`smb_encryption_refused`).
- **Engine statuses.** The server's NTSTATUS decides what a refusal means.

| Server answer | Meaning | Outcome |
|---|---|---|
| `LOGON_FAILURE`, `PASSWORD_EXPIRED`, `ACCOUNT_DISABLED`, `ACCOUNT_LOCKED_OUT`, `ACCOUNT_RESTRICTION` | the account cannot sign in | blocked `smb_credentials_refused` |
| `ACCESS_DENIED`, `NETWORK_ACCESS_DENIED`, `SHARING_VIOLATION` | the account may not do this here | blocked `smb_access_denied` |
| `BAD_NETWORK_NAME`, or a folder that is not there | the share or folder is missing | blocked `smb_share_or_folder_missing` |
| `DISK_FULL`, `QUOTA_EXCEEDED`, `INSUFFICIENT_RESOURCES` | the server is out of room | retry `smb_receiver_busy` |
| anything else, or a broken connection | | retry `smb_receiver_unavailable` |

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the password file and compare it to its pin. | Blocked: `smb_trust_reference_changed` |
| 2. Sign in | SMB 3.1.1, NTLMv2, signing, then encryption from here on; mount the share. | As in the table above; `smb_encryption_refused` |
| 3. Look first | Ask for the final name. If a file is there, it was renamed into place by an earlier attempt whose record was lost (a database restored from a backup taken before the rename) only if it reads back as exactly this delivery's bytes and this delivery's partial name is gone. Anything else, in any letter case, belongs to someone else. | Own file: succeeded, `reconciled: true`, nothing written; anything else: blocked `smb_file_occupied` |
| 4. Write hidden | Remove this delivery's own partial file if an earlier attempt left one, create the partial name exclusively, write the file in 1 MiB pieces, flush it to disk, close it, then read every byte back and compare the size and SHA-256. | Retry: `smb_upload_incomplete`. Nothing is visible under the final name. |
| 5. Promise | Commit `publishing` in PostgreSQL **before** the rename. | — |
| 6. Rename | Rename the partial file to the final name with `ReplaceIfExists = 0`. The server refuses if any file has that name. | Ambiguous: `smb_rename_refused_file_exists` or `smb_rename_outcome_uncertain` |
| 7. Confirm | Open the final name and hash every byte. | Ambiguous: `smb_readback_uncertain` |

Once step 5 has committed, every failure is **ambiguous**. freightctl never
renames or writes again on its own, because the file may already be
visible.

Why a rename: on SMB, a file that is being written is visible under its
name from the first byte. A consumer polling the folder could pick up half a
file. The partial name starts with a dot and carries no final extension, so
the usual "pick up `*.csv`" rules skip it, and the rename makes the whole
file appear at once.

Why no replace: Samba, Windows and NAS servers all honor
`ReplaceIfExists = 0` atomically in the rename itself. Upstream go-smb2
always asked to replace, which would let a delivery overwrite a file that
appeared between step 3 and step 6. The pinned copy asks not to.

## Recovering a lost rename

`Reconcile` only reads: it asks whether this delivery's partial file still
exists, then reads every byte at the final name. No write, removal or rename
can be reached from it.

- If the partial file is gone and the final name holds exactly the accepted
  bytes, the delivery becomes `succeeded`. The receipt records
  `reconciled: true` and `rename_acknowledged: false`, because a read cannot
  know whether the rename answer arrived.
- If the partial file is still there, this delivery never renamed it: the
  rename removes the partial name in the same step. Whatever is at the
  final name came from someone else, even the exact same bytes, and the
  delivery stays `ambiguous`.
- Otherwise the delivery stays `ambiguous` and the observation is journaled.

An ambiguous delivery whose rename never happened keeps its verified bytes
under the hidden partial name. The receiver's operator can see them there.

## What the receipt claims

```json
{"code": "smb_file_integrity_observed", "protocol": "smb",
 "server_name": "files.partner.example", "share": "inbound",
 "path": "acme/invoices/<id>-invoices.csv", "size_bytes": 20971520,
 "sha256": "<accepted sha256>", "dialect": "3.1.1", "encrypted": true,
 "rename_acknowledged": true, "readback_matched": true,
 "reconciled": false, "business_acceptance": "unknown"}
```

The receipt means the server stored exactly these bytes at this path, over
an encrypted SMB 3.1.1 session. It does not mean anyone processed them or
the business accepted them. PostgreSQL refuses a success receipt that:

- names another server, share, path, size or set of bytes;
- claims another dialect or no encryption;
- has no read-back;
- claims business acceptance;
- claims a rename acknowledgement on a reconciled result, or lacks one on a
  direct result.

## Review

When outbound dispatch needs an independent reviewer, the preview shows:

- the exact final path, share, folder and account;
- the server name and domain;
- a hash of the password reference.

It never shows the password or a reference path. The browser view shows the
same. It states that the bytes are written under a hidden partial name and
read back, that the rename is refused if anything already has the name in
any letter case, that every frame after sign-in is encrypted, and that a
lost rename reply stops automatic resend. PostgreSQL recomputes the expected
effect and refuses a review that differs from the delivery.

## Receiver setup

Give freightctl one account and one folder:

- require SMB 3.1.1 and encryption for the share (Windows:
  `Set-SmbShare -EncryptData $true`; Samba: `server smb encrypt = required`
  and `server min protocol = SMB3_11`);
- grant the account create, write, read and delete on the agreed folder
  only. Delete is needed for one thing: removing this delivery's own partial
  file left by a broken attempt. freightctl never deletes any other name;
- make sure consumers ignore names starting with `.freightctl-` and ending
  in `.partial`;
- rotate the password by writing the new password file and updating its
  pin, which is a reviewed definition change.

SMB permissions belong to the server, not to freightctl. The folder is the
agreed naming, enforced by freightctl's own checks; the server's access
control list is what enforces it for everyone else.

## Proof

`TestSMBDeliveryStockSambaEncryptedHiddenPartialNoReplaceRenameAndLostAnswer`
(tags `integration smbpeer`) runs against real PostgreSQL and stock Samba
4.21.9 from Alpine 3.22.6's own package (`scripts/peers/samba`, base image
pinned by digest). The container is task-owned and capped at 512 MiB and one
CPU. It runs three stock `smbd` instances on one disk:

- the receiver: SMB 3.1.1 only, signing mandatory, encryption required;
- a server that signs but never encrypts;
- a server that offers at most SMB 3.0.2.

The receiver's operator uses Samba's own `smbclient`, as a second account,
to put competing files, and reads what arrived from the server's disk. A
fault proxy understands only SMB's 4-byte framing; every frame after sign-in
is encrypted, so it finds the rename by its exact length.

The journey covers:

1. a small file, an empty file and a file at the share root, each read back
   byte for byte by the operator, with no partial file left;
2. a 20 MiB upload cut inside the second 1 MiB write (only a short hidden
   partial file exists), then a retry that replaces it and succeeds;
3. a lost rename reply after Samba renamed, kept ambiguous, never retried,
   then reconciled read-only without any write; and a second one whose
   renamed file someone replaces before reconciliation (stays ambiguous);
4. a rename request that never arrives: the bytes stay hidden and
   Reconcile claims nothing;
5. an occupied name and a name that differs only in letter case (blocked,
   untouched);
6. a file put at the name between the probe and the rename: Samba refuses
   the no-replace rename and the other file is untouched;
7. the same bytes put at the name by someone else (never claimed, because
   the partial file proves no rename happened);
8. the file swapped after the rename for same-length bytes (ambiguous);
9. a receiver outage (retry, nothing written), then delivery once it is
   back; a missing folder, a missing share and a read-only share (blocked);
10. a wrong password and a changed password file (blocked), a server that
    will not encrypt (blocked, no file appears) and an SMB 3.0.2 server
    (retry);
11. unsafe definitions and invented receipts refused by PostgreSQL, and
    forged success receipts refused on the ambiguous-to-succeeded path (an
    honest shape passes).

Unit tests cover:

- file, folder and destination validation;
- the frame guard, including split writes, a plain frame hidden after an
  encrypted one in the same write, SMB1 and compressed frames, and plain
  frames in either direction after sign-in;
- the mapping of every status;
- refusals before connecting: bad inputs, no authority check, a changed or
  missing password file;
- the engine's `RenameNoReplace` asking the server not to replace.

## Limits

- Delivery only. This is not a storage backend for user folders and not an
  inbound collector from SMB shares.
- NTLMv2 password accounts only: no Kerberos, no machine accounts, no
  certificate sign-in. NTLM does not authenticate the server by itself;
  SMB 3.1.1 signing and encryption keyed from the password do, so anyone
  who holds the password could pose as the server.
- Direct connections only: no DFS referrals, no NetBIOS, no QUIC transport.
- No alternate data streams, ACLs, timestamps or attributes are set.
- No recipient encryption with OpenPGP.
- Proven against stock Samba only, not Windows Server or a NAS.
