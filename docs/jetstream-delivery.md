# JetStream delivery

Some partners take files from a message queue instead of a folder. A
JetStream delivery publishes one accepted file as one message to a NATS
JetStream stream that the receiver's operator runs.

Think of a registered-mail counter. You hand over one sealed envelope with a
tracking number written on it: the delivery id. The counter stamps a receipt
with a shelf number: the stream sequence. If the receipt slip blows away
before you catch it, you do not post a second envelope. You go back and ask
what is on the shelf under that tracking number.

To send every file of a kind there, or one every night, put the same `jetstream`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `nats-jetstream.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## The definition

A delivery request names the server, how to trust it, how to log in, and the
receiver's written promise. It never contains the password itself.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "jetstream": {
    "destination": {
      "address": "nats.partner.example:4222",
      "server_name": "nats.partner.example",
      "ca_reference": "/etc/freightctl/partner-nats-ca.pem",
      "ca_sha256": "<sha256 of that CA file>",
      "user": "freightctl",
      "password_reference": "/etc/freightctl/partner-nats.password",
      "password_sha256": "<sha256 of that password file>"
    },
    "stream": "FILES",
    "subject": "files.acme.invoices",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "acknowledgement": "jetstream-puback",
      "duplicates": "nats-msg-id-window",
      "receipt": "stream-last-by-subject"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

The message goes to the subject plus the delivery id, for example
`files.acme.invoices.<delivery id>`. Each delivery therefore has a subject of
its own. Every part of the definition is checked twice, in Go and again in
PostgreSQL. Both refuse:

- wildcards (`*`, `>`) or empty tokens in the subject;
- an address that is no IP address or DNS name with a port (the operator's
  [network rules](networks.md) decide whether it may be reached);
- relative or `..` references;
- an unpinned CA or password;
- any weaker receiver contract;
- a directory, SSH, FTPS, WebDAV, AS2, workflow or encryption field mixed in.

Files are limited to 8 MiB, and to the receiver's own `max_payload`.

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Read | Read the accepted file and compare its SHA-256. | Blocked |
| 2. Trust | Read the CA and password files and compare each to its pin. | Blocked: `jetstream_trust_reference_changed` |
| 3. Connect | Read the server's plaintext `INFO`. It must require TLS and support headers. Upgrade to TLS 1.3, trusting only the pinned CA, and only then send the login. | Retry, or blocked when the credentials are refused |
| 4. Look first | Ask the stream for the last message on this delivery's subject. Something already there means someone else used it. | Blocked: `jetstream_subject_occupied` |
| 5. Promise | Commit `publishing` in PostgreSQL **before** any byte of the message leaves. | — |
| 6. Publish | `HPUB` with `Nats-Msg-Id` = delivery id, `Nats-Expected-Stream`, and SHA-256, size and filename headers. | Ambiguous |
| 7. Confirm | Require an acknowledgement from the named stream. Read the subject back and compare the sequence, message id, headers and every byte. | Ambiguous |

Once step 5 has committed, every failure is **ambiguous**. freightctl never
sends again on its own, because the message may already be stored.

## Recovering a lost acknowledgement

`Reconcile` only reads. It asks the stream for the last message on the
delivery's subject:

- If that message has this delivery's message id and exactly the accepted
  bytes, the delivery becomes `succeeded`. The receipt records
  `reconciled: true` and says no acknowledgement was seen.
- If the subject is empty or holds anything else, the delivery stays
  `ambiguous`. The observation is journaled.

The stream's duplicate window is a second guard. Inside the window, a publish
that reuses the delivery's message id is recognized as a duplicate and not
stored, even with different bytes. The journey shows this on the stock server.

## What the receipt claims

```json
{"code": "jetstream_stream_receipt_observed", "protocol": "nats-jetstream",
 "stream": "FILES", "subject": "files.acme.invoices.<id>", "message_id": "<id>",
 "sequence": 1, "size_bytes": 48000, "sha256": "<accepted sha256>",
 "publish_acknowledged": true, "duplicate_acknowledged": false,
 "readback_matched": true, "reconciled": false,
 "business_acceptance": "unknown", "consumer_processing": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the NATS server
presented to the publishing connection stops being valid. It feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A read-only reconciliation published nothing, so its receipt has none.

The receipt means the stream stored exactly these bytes. It does not mean a
consumer read them or the business accepted them. PostgreSQL refuses a
success receipt that:

- names another stream, subject, message id or set of bytes;
- has no read-back;
- claims business acceptance or consumer processing;
- claims an acknowledgement on a reconciled result;
- gives the certificate expiry in any shape but a UTC time to the second.

## Review

When outbound dispatch needs an independent reviewer, the preview shows the
exact subject, stream, server name, CA pin, and hashes of the CA and password
references. It never shows a password or a reference path. The browser view
shows the same, and states that a missing acknowledgement stops automatic
resend. PostgreSQL recomputes the expected effect and refuses a review that
differs from the delivery.

## Proof

`TestJetStreamDeliveryIndependentApprovalLostAcknowledgementAndReadOnlyReconcile`
(tags `integration jetstreampeer`) runs against real PostgreSQL and the stock
`nats-server` image, pinned by digest. The receiver's own operator account
creates the stream, and every delivery goes through independent review. The
journey covers:

1. an acknowledged publish whose bytes the receiver operator reads back;
2. a lost acknowledgement (a fault proxy drops the reply after the server
   stored the message), kept ambiguous, a refused repeat, and a read-only
   reconcile;
3. an occupied subject;
4. a changed CA file and a swapped password file;
5. ten unsafe definitions and six invented receipts refused by PostgreSQL;
6. six forged success receipts refused on the ambiguous-to-succeeded path
   (an honest shape passes), and a substituted message that keeps the
   delivery ambiguous.

Ten mutations were killed, one for each guard.

## Limits

- Publishing only. There is no JetStream consumer or inbound intake, and no
  IBM MQ, JMS, Kafka, AMQP or SQS adapter.
- One file per message, up to 8 MiB.
- User and password login only: no NKEY, JWT or mutual TLS.
- No recipient encryption with OpenPGP.
- The duplicate window is the receiver's configuration.
- The login JSON keeps a string copy of the password until garbage
  collection.
