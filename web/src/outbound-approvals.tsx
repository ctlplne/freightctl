import { canTryAgain, deliveryProgressWords, maxDeliveryAttempts } from "./delivery-attempts";
import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { uuid, type Session } from "./types";
import { ApprovalConfirm, approvalPost } from "./onboarding-approvals";
import { BulkHeldDeliveries } from "./delivery-bulk";
import {
  asDispatchPolicy,
  asDispatchPolicyResult,
  asDeliveryChanged,
  asDeliveryPage,
  asDispatchView,
  deliveryStates,
  cancellableDelivery,
  queueableDelivery,
  retryableAS2Delivery,
  releasableDelivery,
  asDispatchPreview,
  asDispatchPage,
  asDispatchReview,
  asDispatchResult,
  type DeliveryPage,
  type DispatchPolicy,
  type DispatchView,
  type DispatchPreview,
  type DispatchSelection,
  type DispatchSummary,
  type DispatchReview,
  type DispatchDefinition,
  asPeSITAcknowledgements,
  type PeSITAcknowledgement,
  type DispatchEffect,
} from "./outbound-approvals-types";
export function PeSITAcknowledgements({
  acks,
}: {
  acks: PeSITAcknowledgement[];
}) {
  if (!acks.length)
    return (
      <p>
        No end-to-end acknowledgement from the partner yet. The delivery counts
        only the partner&apos;s confirmed end of transfer.
      </p>
    );
  return (
    <>
      <p>
        Partner messages about this transfer (their own words, shown as text;
        they do not change the delivery):
      </p>
      <ul>
        {acks.map((a) => (
          <li key={a.text_sha256 + a.created}>
            From <code>{a.requester_id}</code> about <code>{a.file_name}</code>{" "}
            (transfer {a.transfer_id}
            {a.file_type === 0 ? ", acknowledgement of reception" : ""}
            {a.created ? `, stamped ${a.created}` : ""}): <q>{a.text}</q>
            {a.text_truncated ? " (truncated)" : ""}
          </li>
        ))}
      </ul>
    </>
  );
}
/** Where a delivery goes and how: all that its receiver decides, not the file. */
export function ReceiverDetails({ e }: { e: DispatchEffect }) {
  return (
    <>
      <p>
        {e.protocol === "msgraph-drive"
          ? "OneDrive or SharePoint through Microsoft Graph over HTTPS with TLS 1.3, application certificate"
          : e.protocol === "pesit"
            ? "PeSIT version E (hors SIT) over TLS 1.3, confirmed by the partner's end-of-transfer acknowledgement with the exact counts"
            : e.protocol === "oftp2"
              ? "OFTP2 (RFC 5024) over TLS 1.3, answered by a signed end-to-end response (EERP)"
              : e.protocol === "as4"
                ? "AS4 (ebMS 3.0 one-way push) over HTTPS with TLS 1.3, signed message and signed receipt"
                : e.protocol === "smb"
                  ? "SMB 3.1.1 with signing and encryption required, NTLMv2 account"
                  : e.protocol === "gcs"
                    ? "Google Cloud Storage over HTTPS with TLS 1.3, service account"
                    : e.protocol === "azure-blob"
                      ? "Azure Blob Storage over HTTPS with TLS 1.3, shared access signature"
                      : e.protocol === "s3"
                        ? "S3-compatible object storage over HTTPS with TLS 1.3, access key"
                        : e.protocol === "as3-ftps"
                          ? "AS3 over FTPS with TLS 1.3"
                          : e.protocol === "as1-smtps"
                            ? "AS1 email over SMTP with implicit TLS 1.3"
                            : e.protocol === "nats-jetstream"
                              ? "NATS JetStream over TLS 1.3"
                              : e.protocol === "as2"
                                ? "AS2 over HTTPS"
                                : e.protocol === "webdav"
                                  ? "WebDAV"
                                  : e.protocol === "ftps"
                                    ? "FTPS"
                                    : "SFTP"}{" "}
        <code>{e.user ? `${e.user}@${e.address}` : e.address}</code>.{" "}
        {e.graph_drive
          ? `Exact item path in drive ${e.graph_drive.drive_id}`
          : e.pesit
            ? "Exact transfer (file name, transfer number, creation stamp)"
            : e.oftp2
              ? "Exact virtual file (dataset, date, time)"
              : e.as4
                ? "Exact AS4 message id"
                : e.smb
                  ? `Exact file path on share ${e.smb.share}`
                  : e.gcs
                    ? `Exact object name in bucket ${e.gcs.bucket}`
                    : e.azure_blob
                      ? `Exact blob name in container ${e.azure_blob.container}`
                      : e.s3
                        ? `Exact object key in bucket ${e.s3.bucket}`
                        : e.as3
                          ? "Exact upload path"
                          : e.as1
                            ? "Exact recipient mailbox"
                            : e.jetstream
                              ? "Exact subject"
                              : e.as2
                                ? "Exact POST path"
                                : e.ftps || e.dav
                                  ? "Exact final path"
                                  : "Exact reserved final path"}{" "}
        <code>{e.final_path}</code>.
      </p>
      {e.pesit ? (
        <p>
          From requester <code>{e.pesit.requester_id}</code> to PeSIT server{" "}
          <code>{e.pesit.server_id}</code>, file{" "}
          <code>{e.pesit.file_name}</code> (type{" "}
          <code>{e.pesit.file_type}</code>), transfer number{" "}
          <code>{e.pesit.transfer_id}</code> created{" "}
          <code>{e.pesit.created}</code>. Sent as binary records of at most{" "}
          {e.pesit.record_length} bytes, exactly these octets. TLS 1.3 server
          name <code>{e.pesit.server_name}</code>, CA SHA-256{" "}
          <code>{e.pesit.ca_sha256}</code>. Password reference SHA-256{" "}
          <code>{e.pesit.password_reference_sha256}</code>. Receiver contract
          SHA-256 <code>{e.pesit.receiver_contract.document_sha256}</code>: the
          partner confirms the byte and record counts, and a resend under the
          same name leaves one copy of the same bytes.
        </p>
      ) : null}
      {e.oftp2 ? (
        <p>
          From station <code>{e.oftp2.station_code}</code> to partner station{" "}
          <code>{e.oftp2.partner_code}</code>, dataset{" "}
          <code>{e.oftp2.dataset}</code> dated <code>{e.oftp2.date}</code> at{" "}
          <code>{e.oftp2.time}</code>
          {e.oftp2.description ? (
            <>
              , described as <code>{e.oftp2.description}</code>
            </>
          ) : null}
          . Sent unstructured, as exactly these octets. TLS 1.3 server name{" "}
          <code>{e.oftp2.server_name}</code>, CA SHA-256{" "}
          <code>{e.oftp2.ca_sha256}</code>. Station password reference SHA-256{" "}
          <code>{e.oftp2.station_password_reference_sha256}</code>. EERP signer
          certificate SHA-256 <code>{e.oftp2.eerp_certificate_sha256}</code>,
          cipher suite{" "}
          <code>{String(e.oftp2.cipher_suite).padStart(2, "0")}</code> (
          {e.oftp2.cipher_suite >= 5 ? "SHA-512" : "SHA-256"}). Receiver
          contract SHA-256{" "}
          <code>{e.oftp2.receiver_contract.document_sha256}</code>
          {e.oftp2.receiver_contract.payload ===
          "cms-zlib-decompressed-exact-octets"
            ? ", sent ZLIB-compressed in a CMS envelope that the receiver promises to decompress to exactly the accepted octets"
            : ""}
          {e.oftp2.receiver_contract.signed_by_certificate_sha256 ? (
            <>
              , each file signed (CMS) with the certificate SHA-256{" "}
              <code>
                {e.oftp2.receiver_contract.signed_by_certificate_sha256}
              </code>{" "}
              that the receiver verifies
            </>
          ) : null}
          {e.oftp2.receiver_contract.routed_destination_code ? (
            <>
              , addressed to the final station{" "}
              <code>{e.oftp2.receiver_contract.routed_destination_code}</code>,
              which the partner routes it to as a clearing centre and whose
              signed EERP comes back through the partner
            </>
          ) : null}
          {e.oftp2.receiver_contract.record_format === "T"
            ? ", sent as a text file (T)"
            : e.oftp2.receiver_contract.record_format
              ? `, sent record by record as ${e.oftp2.receiver_contract.record_format === "F" ? "fixed" : "variable"} records (${e.oftp2.receiver_contract.record_format}) of ${e.oftp2.receiver_contract.record_format === "F" ? "exactly" : "at most"} ${e.oftp2.receiver_contract.record_length} octets that the receiver keeps as records`
              : ""}
          {e.oftp2.receiver_contract.authenticated_by_certificate_sha256 ? (
            <>
              , both stations proving their keys first (OFTP2 secure
              authentication): this one with the certificate SHA-256{" "}
              <code>
                {e.oftp2.receiver_contract.authenticated_by_certificate_sha256}
              </code>
              , the partner with its EERP certificate
            </>
          ) : null}
          {e.oftp2.receiver_contract.encrypted_to_certificate_sha256 ? (
            <>
              , then encrypted once (CMS EnvelopedData, AES-256) to the partner
              certificate SHA-256{" "}
              <code>
                {e.oftp2.receiver_contract.encrypted_to_certificate_sha256}
              </code>{" "}
              and kept, so every attempt sends the same sealed octets
            </>
          ) : null}
          .
        </p>
      ) : null}
      {e.as4 ? (
        <p>
          From <code>{e.as4.from_party_id}</code> as{" "}
          <code>{e.as4.from_role}</code> to <code>{e.as4.to_party_id}</code> as{" "}
          <code>{e.as4.to_role}</code>, agreement <code>{e.as4.agreement}</code>
          , service <code>{e.as4.service}</code> (type{" "}
          <code>{e.as4.service_type}</code>), action <code>{e.as4.action}</code>
          . The file is the only attachment, labelled{" "}
          <code>{e.as4.payload_mime_type}</code>
          {e.as4.receiver_contract.payload === "gzip-decompressed-exact-bytes"
            ? ", sent compressed as one gzip member that the receiver promises to decompress to exactly the accepted bytes"
            : ", sent as its exact bytes"}
          {e.as4.receiver_contract.encrypted_to_certificate_sha256 ? (
            <>
              , signed and then encrypted (AES-128-GCM under RSA-OAEP) to the
              partner certificate SHA-256{" "}
              <code>
                {e.as4.receiver_contract.encrypted_to_certificate_sha256}
              </code>
            </>
          ) : null}
          .{" "}
          {e.as4.mpc !== undefined ? (
            <>
              Nothing is sent: the message waits on channel{" "}
              <code>{e.as4.mpc}</code> until the partner pulls it with a request
              signed by the certificate with SHA-256{" "}
              <code>{e.as4.puller_certificate_sha256}</code>.
            </>
          ) : (
            <>
              Endpoint{" "}
              <code>{`https://${e.as4.server_name}${e.as4.path}`}</code>, CA
              SHA-256 <code>{e.as4.ca_sha256}</code>.
            </>
          )}{" "}
          Signer certificate SHA-256{" "}
          <code>{e.as4.signer_certificate_sha256}</code>, receipt signer
          certificate SHA-256 <code>{e.as4.receiver_certificate_sha256}</code>
          {e.as4.receiver_contract.receipt === "signed-nrr-callback"
            ? "; the partner posts that signed receipt back later to this station's AS4 receipt counter, and the delivery waits until it arrives"
            : ""}
          . Receiver contract SHA-256{" "}
          <code>{e.as4.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.smb ? (
        <p>
          The file stays inside the agreed folder{" "}
          <code>{e.smb.folder === "" ? "(share root)" : e.smb.folder}</code> and
          its name carries this delivery, so another delivery never writes to
          it. Server name <code>{e.smb.server_name}</code>, domain{" "}
          <code>{e.smb.domain === "" ? "(none)" : e.smb.domain}</code>, password
          reference SHA-256 <code>{e.smb.password_reference_sha256}</code>.
          Receiver contract SHA-256{" "}
          <code>{e.smb.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.gcs ? (
        <p>
          The object name stays inside the agreed prefix{" "}
          <code>{e.gcs.prefix}</code> and names this delivery, so another
          delivery never writes to it. Service account{" "}
          <code>{e.gcs.service_account}</code>, TLS 1.3 hostname{" "}
          <code>{e.gcs.server_name}</code>, CA SHA-256{" "}
          <code>{e.gcs.ca_sha256}</code>, CA reference SHA-256{" "}
          <code>{e.gcs.ca_reference_sha256}</code>, key reference SHA-256{" "}
          <code>{e.gcs.key_reference_sha256}</code>. Receiver contract SHA-256{" "}
          <code>{e.gcs.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.graph_drive ? (
        <p>
          The item path stays inside the agreed folder{" "}
          <code>{e.graph_drive.folder}</code> and names this delivery, so
          another delivery never writes to it. Tenant{" "}
          <code>{e.graph_drive.tenant_id}</code>, application{" "}
          <code>{e.graph_drive.client_id}</code> signing in with the exact
          certificate credential SHA-256{" "}
          <code>{e.graph_drive.credential_sha256}</code> (reference SHA-256{" "}
          <code>{e.graph_drive.credential_reference_sha256}</code>). TLS 1.3
          hostnames <code>{e.graph_drive.token_server_name}</code> at{" "}
          <code>{e.graph_drive.token_address}</code>,{" "}
          <code>{e.graph_drive.server_name}</code> at <code>{e.address}</code>{" "}
          and <code>{e.graph_drive.content_server_name}</code> at{" "}
          <code>{e.graph_drive.content_address}</code>, CA SHA-256{" "}
          <code>{e.graph_drive.ca_sha256}</code>, CA reference SHA-256{" "}
          <code>{e.graph_drive.ca_reference_sha256}</code>. Receiver contract
          SHA-256 <code>{e.graph_drive.receiver_contract.document_sha256}</code>
          .
        </p>
      ) : null}
      {e.azure_blob ? (
        <p>
          The blob name stays inside the agreed prefix{" "}
          <code>{e.azure_blob.prefix}</code> and names this delivery, so another
          delivery never writes to it. Storage account{" "}
          <code>{e.azure_blob.account}</code>, TLS 1.3 hostname{" "}
          <code>{e.azure_blob.server_name}</code>, CA SHA-256{" "}
          <code>{e.azure_blob.ca_sha256}</code>, CA reference SHA-256{" "}
          <code>{e.azure_blob.ca_reference_sha256}</code>, SAS reference SHA-256{" "}
          <code>{e.azure_blob.sas_reference_sha256}</code>. Receiver contract
          SHA-256 <code>{e.azure_blob.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.s3 ? (
        <p>
          The key stays inside the granted prefix <code>{e.s3.prefix}</code> and
          names this delivery, so another delivery never writes to it. Region{" "}
          <code>{e.s3.region}</code>, TLS 1.3 hostname{" "}
          <code>{e.s3.server_name}</code>, CA SHA-256{" "}
          <code>{e.s3.ca_sha256}</code>, CA reference SHA-256{" "}
          <code>{e.s3.ca_reference_sha256}</code>, secret key reference SHA-256{" "}
          <code>{e.s3.secret_key_reference_sha256}</code>. Receiver contract
          SHA-256 <code>{e.s3.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.jetstream ? (
        <p>
          Stream <code>{e.jetstream.stream}</code>; message id is the delivery
          id, so a repeated publish inside the stream&apos;s duplicate window is
          recognized, not stored twice. TLS 1.3 hostname{" "}
          <code>{e.jetstream.server_name}</code>, CA SHA-256{" "}
          <code>{e.jetstream.ca_sha256}</code>, CA reference SHA-256{" "}
          <code>{e.jetstream.ca_reference_sha256}</code>, password reference
          SHA-256 <code>{e.jetstream.password_reference_sha256}</code>. Receiver
          contract SHA-256{" "}
          <code>{e.jetstream.receiver_contract.document_sha256}</code>.
        </p>
      ) : null}
      {e.as3 ? (
        <>
          <p>
            From AS3 name <code>{e.as3.from}</code> to AS3 name{" "}
            <code>{e.as3.to}</code>, Message-ID <code>{e.as3.message_id}</code>.{" "}
            {e.as3.mode} TLS 1.3 hostname <code>{e.as3.server_name}</code>, CA
            SHA-256 <code>{e.as3.ca_sha256}</code>, CA reference SHA-256{" "}
            <code>{e.as3.ca_reference_sha256}</code>, password reference SHA-256{" "}
            <code>{e.as3.password_reference_sha256}</code>.
          </p>
          <p>
            Signed by certificate SHA-256{" "}
            <code>{e.as3.signer_certificate_sha256}</code>, encrypted (
            <code>{e.as3.envelope_profile}</code>) to certificate SHA-256{" "}
            <code>{e.as3.recipient_certificate_sha256}</code>. Signed entity
            SHA-256 <code>{e.as3.signed_entity_sha256}</code>.
          </p>
          <p>
            The partner&apos;s server saying 226 does not finish this delivery.
            Once the upload starts it is never resent automatically, and it
            succeeds only when a receipt signed by certificate SHA-256{" "}
            <code>{e.as3.receipt_signer_certificate_sha256}</code> is collected
            from <code>{e.as3.receipt_path}</code> (the folder the
            partner&apos;s route <code>{e.as3.partner_route}</code> names) and
            quotes exactly the signed entity hash. Receiver contract SHA-256{" "}
            <code>{e.as3.receiver_contract.document_sha256}</code>.
          </p>
        </>
      ) : null}
      {e.as1 ? (
        <>
          <p>
            From <code>{e.as1.from}</code> to <code>{e.as1.to}</code>,
            Message-ID <code>{e.as1.message_id}</code>. TLS 1.3 hostname{" "}
            <code>{e.as1.server_name}</code>, CA SHA-256{" "}
            <code>{e.as1.ca_sha256}</code>, CA reference SHA-256{" "}
            <code>{e.as1.ca_reference_sha256}</code>.
          </p>
          <p>
            Signed by certificate SHA-256{" "}
            <code>{e.as1.signer_certificate_sha256}</code>, encrypted (
            <code>{e.as1.envelope_profile}</code>) to certificate SHA-256{" "}
            <code>{e.as1.recipient_certificate_sha256}</code>. Signed entity
            SHA-256 <code>{e.as1.signed_entity_sha256}</code>.
          </p>
          <p>
            The partner&apos;s mail server saying 250 does not finish this
            delivery. It stays ambiguous, is never resent automatically, and
            succeeds only when a receipt signed by certificate SHA-256{" "}
            <code>{e.as1.receipt_signer_certificate_sha256}</code> arrives in{" "}
            <code>{e.as1.receipt_directory}</code> and quotes exactly the signed
            entity hash. Receiver contract SHA-256{" "}
            <code>{e.as1.receiver_contract.document_sha256}</code>.
          </p>
        </>
      ) : null}
      {e.s3 ||
      e.graph_drive ||
      e.azure_blob ||
      e.gcs ||
      e.smb ||
      e.as4 ||
      e.oftp2 ? null : e.as2 ? (
        <>
          <p>
            Sender <code>{e.as2.as2_from}</code>, recipient{" "}
            <code>{e.as2.as2_to}</code>. TLS 1.3 hostname{" "}
            <code>{e.as2.server_name}</code>, CA SHA-256{" "}
            <code>{e.as2.ca_sha256}</code>, CA reference SHA-256{" "}
            <code>{e.as2.ca_reference_sha256}</code>.
          </p>
          <p>
            Preparation <code>{e.as2.message.prepared_id}</code>, definition
            SHA-256 <code>{e.as2.message.preparation_sha256}</code>. Message-ID{" "}
            <code>{e.as2.message.message_id}</code>, Date{" "}
            <code>{e.as2.message.date}</code>.
          </p>
          <p>
            Encrypted envelope {e.as2.message.envelope_size_bytes} bytes,
            SHA-256 <code>{e.as2.message.envelope_sha256}</code>. Signed MIME
            SHA-256 <code>{e.as2.message.signed_entity_sha256}</code>.
          </p>
          <p>
            Signing certificate SHA-256{" "}
            <code>{e.as2.signer_certificate_sha256}</code>, encryption
            certificate SHA-256{" "}
            <code>{e.as2.recipient_certificate_sha256}</code>. Receipt signing
            certificate SHA-256{" "}
            <code>{e.as2.receipt_signer_certificate_sha256}</code>, receipt
            certificate reference SHA-256{" "}
            <code>{e.as2.receipt_signer_reference_sha256}</code>.
          </p>
          {e.as2.receipt_delivery_option && (
            <p>
              Signed receipt callback URL{" "}
              <code>{e.as2.receipt_delivery_option}</code>.
            </p>
          )}
          {e.as2.message.envelope_profile && (
            <p>
              CMS EnvelopedData with AES-256-CBC and RSA-OAEP SHA-256. The
              original MIME data carries a SHA-256 signature.
            </p>
          )}
          {e.as2.receiver_contract && (
            <p>
              One operator-authorized replay is permitted after an unconfirmed
              reply. The receiver agrees to return the original signed receipt
              for an identical request before{" "}
              <code>{e.as2.receiver_contract.replay_until}</code>. Contract
              document SHA-256{" "}
              <code>{e.as2.receiver_contract.document_sha256}</code>.
            </p>
          )}
          {e.as2.receipt_signer_rollover && (
            <p>
              Successor receipt certificate SHA-256{" "}
              <code>
                {e.as2.receipt_signer_rollover.successor_certificate_sha256}
              </code>{" "}
              is accepted from{" "}
              <code>{e.as2.receipt_signer_rollover.accept_from}</code>. The
              original certificate stays eligible until{" "}
              <code>{e.as2.receipt_signer_rollover.previous_verify_until}</code>
              . Successor certificate reference SHA-256{" "}
              <code>
                {e.as2.receipt_signer_rollover.successor_reference_sha256}
              </code>
              .
            </p>
          )}
        </>
      ) : e.dav ? (
        <>
          <p>
            TLS 1.3 with approved certificate hostname{" "}
            <code>{e.dav.server_name}</code>; CA SHA-256{" "}
            <code>{e.dav.ca_sha256}</code>. Authentication is{" "}
            {e.dav.authentication}.
          </p>
          <p>
            CA reference fingerprint <code>{e.dav.ca_reference_sha256}</code>;
            credential reference fingerprint{" "}
            <code>
              {e.dav.token_reference_sha256 ?? e.dav.password_reference_sha256}
            </code>
            . Credential values and local paths are not shared.
          </p>
          <p>
            Private staging path <code>{e.dav.staging_path}</code>; exclusive
            PUT refuses an existing stage. Exact bytes and a strong stage ETag
            must verify before a conditional MOVE that refuses an existing final
            path. Receiver contract document SHA-256{" "}
            <code>{e.dav.receiver_contract.document_sha256}</code>. The receiver
            must hide staging from consumers and deduplicate business processing
            by delivery ID. This records an agreed contract; it does not verify
            those receiver promises.
          </p>
          <p>
            Exact readback does not acknowledge a receiver disk flush (fsync),
            power-loss persistence or business processing.
          </p>
        </>
      ) : e.ftps ? (
        <>
          <p>
            {e.ftps.mode === "explicit" ? "Explicit" : "Implicit"} TLS 1.3
            required; certificate hostname <code>{e.ftps.server_name}</code>.
            Approved certificate authority (CA) SHA-256{" "}
            <code>{e.ftps.ca_sha256}</code>.
          </p>
          <p>
            CA reference fingerprint <code>{e.ftps.ca_reference_sha256}</code>;
            credential reference fingerprint{" "}
            <code>{e.ftps.password_reference_sha256}</code>. These identify the
            approved references; password values and local paths are not shared.
            Certificate and credential checks run when sending starts.
          </p>
          <p>
            Private staging path <code>{e.ftps.staging_path}</code>; upload may
            replace bytes at this path. Receiver contract document SHA-256{" "}
            <code>{e.ftps.receiver_contract.document_sha256}</code>. The
            receiver must hide staged files from consumers and deduplicate
            business processing by delivery ID. This records the
            administrator&apos;s agreed contract; it does not verify those
            receiver promises.
          </p>
          <p>
            Rename may replace an existing final file. The required receipt
            verifies exact bytes read back; it does not acknowledge a receiver
            disk flush (fsync), power-loss persistence or business processing.
          </p>
        </>
      ) : (
        <p>
          Host identity <code>{e.host_fingerprint}</code>; client key{" "}
          <code>{e.key_fingerprint}</code>. Protected key-reference SHA-256{" "}
          <code>{e.key_reference_sha256}</code>. No private-key value or local
          key path is shared.
        </p>
      )}
    </>
  );
}
export function DispatchDetails({
  d,
}: {
  // The number of attempts is part of a consent; a delivery by itself has the
  // usual number.
  d: Pick<DispatchDefinition, "delivery_id" | "source" | "effect"> & { attempt_limit?: number };
}) {
  const e = d.effect;
  return (
    <>
      <p>
        Delivery <code>{d.delivery_id}</code>, accepted file{" "}
        <code>{d.source.id}</code>, {d.source.size_bytes} bytes; SHA-256{" "}
        <code>{d.source.sha256}</code>. Intake policy{" "}
        <code>{d.source.policy}</code>.
      </p>
      <ReceiverDetails e={e} />
      {e.as2 ? null : e.encryption ? (
        <p>
          Recipient encryption <code>{e.encryption.profile}</code>, key{" "}
          <code>{e.encryption.key.id}</code> version {e.encryption.key.version},
          fingerprint <code>{e.recipient_fingerprint}</code>. Ciphertext is
          created from these exact approved plaintext bytes and key.
        </p>
      ) : (
        <p>No recipient encryption is configured.</p>
      )}
      {e.workflow_binding && (
        <p>
          Workflow <code>{e.workflow_binding.workflow_id}</code> version{" "}
          {e.workflow_binding.workflow_version}, run{" "}
          <code>{e.workflow_binding.run_id}</code>, step{" "}
          <code>{e.workflow_binding.step_id}</code>; registered connection{" "}
          <code>{e.workflow_binding.connection_id}</code> version{" "}
          {e.workflow_binding.connection_version}. Workflow SHA-256{" "}
          <code>{e.workflow_binding.workflow_hash}</code>; connection SHA-256{" "}
          <code>{e.workflow_binding.connection_hash}</code>.
        </p>
      )}
      {e.oftp2 ? (
        <p>
          Approval permits offering this one virtual file to that partner
          station and sending these exact octets. It succeeds only when the
          partner returns an end-to-end response for exactly this dataset, date
          and time, carrying the hash of these octets and signed by the pinned
          EERP certificate. Holding the file (EFPA) is not success: until the
          signed response arrives the result stays ambiguous, and recovery
          offers the identical virtual file again, which the partner promises to
          refuse as a duplicate while handing over the response it owes. A
          negative or unverifiable response is not proof of anything and also
          stays ambiguous. Receiver processing and business acceptance remain
          unknown.
        </p>
      ) : e.as4 ? (
        <p>
          Approval permits signing one AS4 message with this message id and
          sending it, the exact bytes as its only attachment, to that endpoint.
          It succeeds only when the partner answers with a receipt signed by the
          pinned receipt certificate that repeats exactly what was signed,
          including the SHA-256 of these bytes. A lost or unverifiable answer
          keeps the result ambiguous; recovery resends the identical message,
          which the partner promises to recognise by its id and deliver once. An
          error answer is not proof of anything and also stays ambiguous.
          Receiver processing and business acceptance remain unknown.
        </p>
      ) : e.smb ? (
        <p>
          Approval permits writing the exact file under a hidden partial name in
          that folder, reading it back, then one rename to the final name that
          the server refuses if anything already has that name, in any letter
          case. Every frame after sign-in is encrypted; a server that will not
          encrypt, or offers less than SMB 3.1.1, gets no bytes. A broken upload
          rewrites the partial file. Success needs the full bytes at the final
          name read back and matching. A lost rename reply keeps the result
          ambiguous and stops automatic resend; recovery only reads, and claims
          nothing while the partial file is still there. Receiver processing and
          business acceptance remain unknown.
        </p>
      ) : e.gcs ? (
        <p>
          Approval permits one resumable upload of the exact file. Chunks stay
          invisible until the last request finalizes the upload; the service
          then checks the whole file against the MD5 and CRC32C declared at the
          start and refuses if anything already sits at the name. A broken
          upload starts a new upload and sends every chunk again. Success needs
          the object&apos;s metadata and the full bytes of exactly that
          generation read back and matching. A lost finalize reply keeps the
          result ambiguous and stops automatic resend; recovery only reads the
          name. Receiver processing and business acceptance remain unknown.
        </p>
      ) : e.graph_drive ? (
        <p>
          Approval permits one upload session for the exact file. Its bytes stay
          invisible until one final commit, which the drive refuses if anything
          already has the name. A broken upload opens a new session and sends
          every byte again. Success needs the item&apos;s size and QuickXorHash
          and its full bytes read back and matching. A lost commit reply keeps
          the result ambiguous and stops automatic resend; recovery only reads
          the name. Receiver processing and business acceptance remain unknown.
        </p>
      ) : e.azure_blob ? (
        <p>
          Approval permits one block upload of the exact file. Blocks stay
          invisible until the block list is committed. A broken upload stages
          every block again, because the service cannot report what a staged
          block holds. The commit is refused if anything already sits at the
          name. Success needs the committed blob&apos;s metadata and full bytes
          read back and matching; a writer that could replace staged blocks is
          caught there, not prevented. A lost commit reply keeps the result
          ambiguous and stops automatic resend; recovery only reads the name.
          Receiver processing and business acceptance remain unknown.
        </p>
      ) : e.s3 ? (
        <p>
          Approval permits one multipart upload of the exact file. Parts stay
          invisible until the upload completes, and a broken upload resumes by
          reusing only parts whose SHA-256 the service already holds. The
          completion is refused if anything already sits at the key. Success
          needs the stored object&apos;s metadata and full bytes read back and
          matching. A lost completion reply keeps the result ambiguous and stops
          automatic resend; recovery only reads the key. Receiver processing and
          business acceptance remain unknown.
        </p>
      ) : e.jetstream ? (
        <p>
          Approval permits one publish of the exact file as one message. A
          stream acknowledgement plus an exact read-back on the subject confirm
          it is stored. A missing acknowledgement keeps the result ambiguous and
          stops automatic resend; recovery only reads the subject back. Consumer
          processing and business acceptance remain unknown.
        </p>
      ) : e.as2 ? (
        <p>
          Approval permits a POST of the sealed envelope. A signed MDN confirms
          the peer reported the matching message and MIME digest. Missing or
          invalid replies keep the result ambiguous and stop automatic resend.
          Receiver persistence and business acceptance remain unknown.
        </p>
      ) : e.ftps || e.dav ? (
        <p>
          Up to {d.attempt_limit ?? maxDeliveryAttempts} connection attempts are
          allowed before a write intent is committed. Once upload may begin, a missing reply blocks automatic
          resend. Recovery only reads the exact final bytes and cannot invent
          the original upload or {e.dav ? "MOVE" : "rename"} reply.
        </p>
      ) : (
        <p>
          Approval permits this intent's existing bounded retry rules, up to{" "}
          {d.attempt_limit ?? maxDeliveryAttempts} attempts. Uncertain publication is reconciled by a bounded read;
          it is not blindly resent. Transport integrity does not establish
          downstream business acceptance.
        </p>
      )}
    </>
  );
}
export function OutboundDispatchApprovals({
  api,
  session,
  refresh,
  onError,
}: {
  api: Api;
  session: Session;
  refresh: number;
  onError: (e: unknown) => void;
}) {
  const actor = session.identity.actor_id,
    has = (p: string) => session.identity.permissions.includes(p),
    canGovern = has("admin") && has("accounts_manage"),
    canSend = has("read") && has("deliver"),
    canReview = has("inspect") && has("workflow_approve"),
    // Queuing and cancelling need what delivery-approve and
    // delivery-cancel need.
    canManage = canSend && has("admin") && has("connections_manage");
  const [policy, setPolicy] = useState<DispatchPolicy | null>(null),
    [mode, setMode] = useState<DispatchPolicy["mode"]>("independent"),
    [page, setPage] = useState<{ reviews: DispatchSummary[]; next?: string }>({
      reviews: [],
    }),
    [after, setAfter] = useState(""),
    [reload, setReload] = useState(0),
    [deliveryID, setDeliveryID] = useState(""),
    // The caller's own deliveries, a page at a time from deliveryAfter.
    [deliveries, setDeliveries] = useState<DeliveryPage | null>(null),
    [deliveryAfter, setDeliveryAfter] = useState(""),
    [deliveryState, setDeliveryState] = useState(""),
    [heldSelected, setHeldSelected] = useState<ReadonlySet<string>>(new Set()),
    [view, setView] = useState<DispatchView | null>(null),
    [acks, setAcks] = useState<PeSITAcknowledgement[] | null>(null),
    [reviewer, setReviewer] = useState(""),
    [selected, setSelected] = useState<DispatchReview | null>(null),
    [pending, setPending] = useState<
      | {
          kind: "policy";
          policy: DispatchPolicy;
          mode: DispatchPolicy["mode"];
          key: string;
        }
      | {
          kind: "proposal";
          selection: DispatchSelection;
          preview: DispatchPreview;
          key: string;
        }
      | {
          kind: "decision";
          review: DispatchReview;
          action: "approve" | "reject" | "withdraw";
          key: string;
        }
      | { kind: "cancel"; delivery: DispatchView; key: string }
      | { kind: "queue"; delivery: DispatchView; key: string }
      | { kind: "release"; delivery: DispatchView; key: string }
      | { kind: "retry"; delivery: DispatchView; key: string }
      | null
    >(null),
    [busy, setBusy] = useState(false),
    [failure, setFailure] = useState(""),
    [notice, setNotice] = useState("");
  const alive = useRef(true),
    viewHeading = useRef<HTMLHeadingElement>(null),
    reviewHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  useEffect(() => {
    if (view) viewHeading.current?.focus();
  }, [view]);
  useEffect(() => {
    if (selected) reviewHeading.current?.focus();
  }, [selected]);
  useEffect(() => {
    const c = new AbortController();
    api
      .request(
        `${api.prefix}/outbound-dispatch-policy`,
        { signal: c.signal },
        asDispatchPolicy,
      )
      .then((p) => {
        if (!c.signal.aborted) setPolicy(p);
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    api
      .request(
        `${api.prefix}/outbound-dispatch-reviews?limit=50&after=${after}`,
        { signal: c.signal },
        (v) => asDispatchPage(v, actor),
      )
      .then((p) => {
        if (!c.signal.aborted) setPage(p);
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    return () => c.abort();
  }, [api, actor, refresh, reload, after]);
  // Like the stubs in a chequebook: the deliveries this account made that
  // its current grant can still read, so nobody has to copy an ID from the
  // CLI. Queuing or cancelling one reloads the page.
  useEffect(() => {
    if (!canSend) return;
    const c = new AbortController(),
      limit = 20;
    api
      .request(
        `${api.prefix}/outbound-deliveries?limit=${limit}&after=${deliveryAfter}${deliveryState ? `&state=${deliveryState}` : ""}`,
        { signal: c.signal },
        (v) => asDeliveryPage(v, deliveryAfter, limit, deliveryState),
      )
      .then((p) => {
        if (c.signal.aborted) return;
        setDeliveries(p);
        // A new page starts with nothing selected.
        setHeldSelected(new Set());
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    return () => c.abort();
  }, [api, canSend, refresh, reload, deliveryAfter, deliveryState]);
  async function loadDelivery(id = deliveryID) {
    if (!uuid(id)) return;
    setBusy(true);
    try {
      const d = await api.request(
        `${api.prefix}/outbound-deliveries/${id}`,
        {},
        (v) => asDispatchView(v, id),
      );
      if (alive.current) setView(d);
      // A PeSIT partner may acknowledge the file end to end later; show
      // what it said, without letting it change the delivery.
      const a =
        d.effect.protocol === "pesit"
          ? await api.request(
              `${api.prefix}/outbound-deliveries/${id}/acknowledgements`,
              {},
              asPeSITAcknowledgements,
            )
          : null;
      if (alive.current) setAcks(a);
    } catch (e) {
      onError(e);
    } finally {
      if (alive.current) setBusy(false);
    }
  }
  async function preview() {
    if (!view || !uuid(reviewer) || reviewer === actor) return;
    setBusy(true);
    setFailure("");
    const x: DispatchSelection = {
      delivery_id: view.id,
      definition_hash: view.definition_hash,
      expected_revision: view.revision,
      reviewer_id: reviewer,
    };
    try {
      const p = await approvalPost(
        api,
        `${api.prefix}/outbound-dispatch-reviews/preview`,
        x,
        undefined,
        (v) =>
          asDispatchPreview(
            v,
            actor,
            session.identity.authority_revision,
            x,
            view,
          ),
      );
      if (alive.current)
        setPending({
          kind: "proposal",
          selection: x,
          preview: p,
          key: operationKey(),
        });
    } catch (e) {
      onError(e);
    } finally {
      if (alive.current) setBusy(false);
    }
  }
  async function loadReview(r: DispatchSummary) {
    setBusy(true);
    try {
      const p = await api.request(
        `${api.prefix}/outbound-dispatch-reviews/${r.id}`,
        {},
        (v) => asDispatchReview(v, actor, r),
      );
      if (alive.current) setSelected(p);
    } catch (e) {
      onError(e);
    } finally {
      if (alive.current) setBusy(false);
    }
  }
  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setFailure("");
    try {
      if (pending.kind === "policy") {
        const x = pending;
        const p = await approvalPost(
          api,
          `${api.prefix}/outbound-dispatch-policy`,
          { expected_revision: x.policy.revision, mode: x.mode },
          x.key,
          (v) =>
            asDispatchPolicyResult(v, { ...x.policy, mode: x.mode }, actor),
        );
        if (alive.current) {
          setPolicy(p);
          setView(null);
          setNotice(
            "Dispatch policy recorded. Old intents keep their original revision and may be blocked; inspect exact work before recovery.",
          );
        }
      } else if (pending.kind === "proposal") {
        const x = pending;
        const r = await approvalPost(
          api,
          `${api.prefix}/outbound-dispatch-reviews`,
          {
            selection: x.selection,
            definition_hash: x.preview.definition_hash,
          },
          x.key,
          (v) =>
            asDispatchResult(v, actor, {
              hash: x.preview.definition_hash,
              delivery: x.selection.delivery_id,
              state: "pending",
              revision: 1,
            }),
        );
        if (alive.current)
          setNotice(
            `Dispatch review ${r.id} is pending. The named reviewer must inspect and approve it before a sender can start.`,
          );
      } else if (
        pending.kind === "cancel" ||
        pending.kind === "queue" ||
        pending.kind === "release" ||
        pending.kind === "retry"
      ) {
        const d = pending.delivery,
          nextState = pending.kind === "cancel" ? "cancelled" : pending.kind === "retry" && d.state !== "blocked" ? "retry" : "queued",
          path =
            pending.kind === "queue"
              ? "approve"
              : pending.kind === "release"
                ? "release"
              : pending.kind === "retry"
                ? "retry"
                : "cancel";
        await approvalPost(
          api,
          `${api.prefix}/outbound-deliveries/${d.id}/${path}`,
          { definition_hash: d.definition_hash, expected_revision: d.revision },
          pending.key,
          (v) =>
            asDeliveryChanged(v, d.id, d.revision, nextState),
        );
        if (alive.current) {
          setNotice(
            pending.kind === "release"
              ? `Delivery ${d.id} is released and queued again. A worker sends it once its current dispatch approval checks pass.`
              : pending.kind === "retry" && canTryAgain(d)
                ? `Delivery ${d.id} is due now. The next worker that comes round tries it.`
              : pending.kind === "retry"
                ? `Delivery ${d.id} is queued for one contracted AS2 replay. The worker rechecks authority and the cutoff before sending the same sealed request.`
              : pending.kind === "queue"
                ? `Delivery ${d.id} is queued. A worker sends it once its current dispatch approval checks pass.`
                : `Delivery ${d.id} is cancelled. Nothing more will be sent for it; its source file stays in custody.`,
          );
          await loadDelivery();
        }
      } else {
        const x = pending,
          r = x.review;
        await approvalPost(
          api,
          `${api.prefix}/outbound-dispatch-reviews/${r.id}/${x.action}`,
          { definition_hash: r.definition_hash, expected_revision: r.revision },
          x.key,
          (v) =>
            asDispatchResult(v, actor, {
              hash: r.definition_hash,
              id: r.id,
              delivery: r.delivery_id,
              state:
                x.action === "approve"
                  ? "approved"
                  : x.action === "reject"
                    ? "rejected"
                    : "withdrawn",
              revision: r.revision + 1,
            }),
        );
        if (alive.current) {
          setSelected(null);
          setNotice(
            "Dispatch review decision recorded. Starting the delivery remains a separate action that rechecks current state and authority.",
          );
        }
      }
      if (alive.current) {
        setPending(null);
        setReload((n) => n + 1);
      }
    } catch (e) {
      if (alive.current)
        setFailure(
          pending.kind === "cancel" ||
            pending.kind === "queue" ||
            pending.kind === "release" ||
            pending.kind === "retry"
            ? "Not confirmed. Retry with the same key; if the delivery changed since you inspected it, inspect it again first."
            : "Dispatch decision not confirmed. Retry with the same key, or inspect current private history before starting again. Changed state, authority or policy requires fresh review.",
        );
      onError(e);
    } finally {
      if (alive.current) setBusy(false);
    }
  }
  return (
    <section className="panel" aria-label="Outbound dispatch approvals">
      <h2>Outbound dispatch approvals</h2>
      <p>
        This rule applies to every outbound delivery intent, including ordinary
        workflows, onboarding test/production sends and direct CLI sends.
        Release/configuration approval and approval of this exact file are
        separate controls. It does not govern incoming transfers or ordinary
        downloads.
      </p>
      <p>
        {policy
          ? `Dispatch policy revision ${policy.revision}: ${policy.mode === "independent" ? "a different named account must approve each exact intent before sending" : "existing author/workflow approval rules apply"}.`
          : "Loading dispatch policy…"}
      </p>
      {canGovern && policy && (
        <>
          <label>
            Policy for outbound dispatches
            <select
              value={mode}
              disabled={busy}
              onChange={(e) =>
                setMode(e.target.value as DispatchPolicy["mode"])
              }
            >
              <option value="independent">Independent named reviewer</option>
              <option value="author">Existing author approval</option>
            </select>
          </label>
          <button
            disabled={busy}
            onClick={() => {
              setFailure("");
              setPending({ kind: "policy", policy, mode, key: operationKey() });
            }}
          >
            Review dispatch policy change
          </button>
        </>
      )}
      <p>
        Changing policy does not rewrite queued work or undo prior effects.
        Stale intents remain recorded and blocked. Never treat an old approval
        receipt as permission for a new send. Ordinary bounded read-only receipt
        reconciliation remains available under current authority.
      </p>
      {notice && <p role="status">{notice}</p>}
      {canSend && (
        <section className="signature-box">
          <h3>Prepare an exact dispatch review</h3>
          <p>
            Pick one of your deliveries below, or use a delivery ID from its CLI
            result or workflow step. Inspect its saved file, destination, policy
            and attempt state before sharing metadata.
          </p>
          <label>
            Show deliveries{" "}
            <select
              value={deliveryState}
              onChange={(e) => {
                // A new filter starts again from the first page.
                setDeliveryAfter("");
                setDeliveryState(e.target.value);
              }}
            >
              <option value="">in every state</option>
              {deliveryStates.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          {deliveries === null ? (
            <p>Loading your deliveries…</p>
          ) : (
            <table>
              <caption>Your outbound deliveries</caption>
              <thead>
                <tr>
                  <th scope="col">Delivery</th>
                  <th scope="col">Sends to</th>
                  <th scope="col">State</th>
                  <th scope="col">Last change</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.deliveries.length === 0 && (
                  <tr>
                    <td colSpan={5}>
                      {deliveryAfter
                        ? "No more deliveries."
                        : deliveryState
                          ? `You have no ${deliveryState} deliveries your current permissions can read.`
                          : "You have no deliveries your current permissions can read."}
                    </td>
                  </tr>
                )}
                {deliveries.deliveries.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <code>{d.id}</code>
                      <br />
                      file <code>{d.source.id}</code>, {d.source.size_bytes}{" "}
                      bytes
                    </td>
                    <td>
                      {d.effect.protocol} <code>{d.effect.address}</code>
                      {d.effect.final_path && (
                        <>
                          {" "}
                          <code>{d.effect.final_path}</code>
                        </>
                      )}
                    </td>
                    <td>
                      {d.state}
                      {d.held_after_restore
                        ? " (held after a restore)"
                        : deliveryProgressWords(d) && ` (${deliveryProgressWords(d)})`}
                    </td>
                    <td>{d.changed_at}</td>
                    <td>
                      {d.held_after_restore && (
                        <label>
                          <input
                            type="checkbox"
                            disabled={busy}
                            aria-label={`Select held delivery ${d.id}`}
                            checked={heldSelected.has(d.id)}
                            onChange={(e) => {
                              const next = new Set(heldSelected);
                              if (e.target.checked) next.add(d.id);
                              else next.delete(d.id);
                              setHeldSelected(next);
                            }}
                          />{" "}
                          Select
                        </label>
                      )}{" "}
                      <button
                        disabled={busy}
                        aria-label={`Inspect delivery ${d.id}`}
                        onClick={() => {
                          setDeliveryID(d.id);
                          void loadDelivery(d.id);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {deliveries && (
            <BulkHeldDeliveries
              api={api}
              selected={deliveries.deliveries.filter((d) => heldSelected.has(d.id))}
              onClear={() => setHeldSelected(new Set())}
              onDone={(n) => {
                setNotice(n);
                setHeldSelected(new Set());
                setReload((r) => r + 1);
              }}
            />
          )}
          {deliveries?.blocked_by_access_change && (
            <p>
              Some unfinished deliveries were made under an earlier grant, or
              send a file you can no longer read. Your current permissions can
              neither read nor work them, so they are not listed; an
              administrator can restore your access or you can create them
              again.
            </p>
          )}
          {deliveryAfter && (
            <button disabled={busy} onClick={() => setDeliveryAfter("")}>
              First deliveries
            </button>
          )}
          {deliveries?.next && (
            <button
              disabled={busy}
              onClick={() => setDeliveryAfter(deliveries.next ?? "")}
            >
              Next deliveries
            </button>
          )}
          <label>
            Outbound delivery ID
            <input
              value={deliveryID}
              onChange={(e) => setDeliveryID(e.target.value)}
              disabled={busy}
            />
          </label>
          <button
            disabled={busy || !uuid(deliveryID)}
            onClick={() => void loadDelivery()}
          >
            Inspect outbound delivery
          </button>
          {view && (
            <>
              <h4 tabIndex={-1} ref={viewHeading}>
                Outbound delivery: {view.state}
              </h4>
              <DispatchDetails
                d={{
                  delivery_id: view.id,
                  source: view.source,
                  effect: view.effect,
                }}
              />
              {acks ? <PeSITAcknowledgements acks={acks} /> : null}
              <p>
                {deliveryProgressWords(view) && (
                  <>
                    <strong>{deliveryProgressWords(view)}.</strong>{" "}
                  </>
                )}
                Revision {view.revision}, attempts {view.attempts}; definition
                SHA-256 <code>{view.definition_hash}</code>. Frozen policy{" "}
                {view.policy.revision}/{view.policy.mode}; current policy{" "}
                {view.current_policy.revision}/{view.current_policy.mode}.{" "}
                {view.current_approval
                  ? "Current dispatch approval checks pass."
                  : "Sending remains blocked by current dispatch approval checks."}
              </p>
              {releasableDelivery(view) && (
                <p>
                  Held after a restore from backup: the restored records cannot
                  show whether this delivery reached its receiver before the
                  restore. Ask the receiver whether it already has this file,
                  then release it to send or cancel it.
                </p>
              )}
              {canManage && releasableDelivery(view) && (
                <button
                  disabled={busy || !!pending}
                  onClick={() =>
                    setPending({
                      kind: "release",
                      delivery: view,
                      key: operationKey(),
                    })
                  }
                >
                  Review releasing this delivery
                </button>
              )}
              {canManage && queueableDelivery(view) && (
                <button
                  disabled={busy || !!pending}
                  onClick={() =>
                    setPending({
                      kind: "queue",
                      delivery: view,
                      key: operationKey(),
                    })
                  }
                >
                  Review queuing this delivery
                </button>
              )}
              {canManage && canTryAgain(view) && (
                <button
                  disabled={busy || !!pending}
                  onClick={() =>
                    setPending({
                      kind: "retry",
                      delivery: view,
                      key: operationKey(),
                    })
                  }
                >
                  {view.state === "retry" ? "Review trying again now" : "Review a new round of attempts"}
                </button>
              )}
              {canManage && retryableAS2Delivery(view) && (
                <button
                  disabled={busy || !!pending}
                  onClick={() =>
                    setPending({
                      kind: "retry",
                      delivery: view,
                      key: operationKey(),
                    })
                  }
                >
                  Review contracted AS2 replay
                </button>
              )}
              {canManage && cancellableDelivery(view) && (
                <button
                  disabled={busy || !!pending}
                  onClick={() =>
                    setPending({
                      kind: "cancel",
                      delivery: view,
                      key: operationKey(),
                    })
                  }
                >
                  Review cancelling this delivery
                </button>
              )}
              {view.reviewable ? (
                <>
                  <label>
                    Dispatch reviewer account ID
                    <input
                      value={reviewer}
                      onChange={(e) => setReviewer(e.target.value)}
                      disabled={busy}
                    />
                  </label>
                  <button
                    disabled={busy || !uuid(reviewer) || reviewer === actor}
                    onClick={() => void preview()}
                  >
                    Preview dispatch review package
                  </button>
                </>
              ) : (
                <p>
                  This intent cannot receive a fresh dispatch review in its
                  current state. New review requires an untouched draft/queued
                  intent at the current policy revision. Inspect recorded
                  evidence and use the appropriate cancellation/recovery path;
                  do not resend uncertain work.
                </p>
              )}
            </>
          )}
        </section>
      )}
      <h3>Private dispatch review history</h3>
      <p>
        Only requests you authored or were explicitly assigned are listed. The
        package grants no source-file download or private
        workflow/delivery-record access.
      </p>
      {page.reviews.length === 0 && <p>No dispatch reviews on this page.</p>}
      <ul>
        {page.reviews.map((r) => (
          <li key={r.id}>
            <code>{r.id}</code> — {r.state}, delivery{" "}
            <code>{r.delivery_id}</code>.{" "}
            <button
              className="secondary"
              disabled={busy}
              onClick={() => void loadReview(r)}
            >
              Inspect dispatch review {r.id.slice(0, 8)}
            </button>
          </li>
        ))}
      </ul>
      <div className="actions">
        <button
          className="secondary"
          disabled={busy || !after}
          onClick={() => setAfter("")}
        >
          First dispatch review page
        </button>
        <button
          className="secondary"
          disabled={busy || !page.next}
          onClick={() => setAfter(page.next ?? "")}
        >
          Next dispatch review page
        </button>
        <button
          className="secondary"
          disabled={busy}
          onClick={() => setReload((n) => n + 1)}
        >
          Refresh dispatch review history
        </button>
      </div>
      {selected && (
        <section className="signature-box">
          <h4 tabIndex={-1} ref={reviewHeading}>
            Dispatch review: {selected.state}
          </h4>
          <DispatchDetails d={selected.definition} />
          <p>
            Author <code>{selected.author_id}</code>, assigned reviewer{" "}
            <code>{selected.reviewer_id}</code> at authority revision{" "}
            {selected.definition.reviewer_authority_revision}; policy revision{" "}
            {selected.definition.policy.revision}. Package SHA-256{" "}
            <code>{selected.definition_hash}</code>.
          </p>
          <div className="actions">
            {selected.state === "pending" &&
              selected.reviewer_id === actor &&
              canReview &&
              (["approve", "reject"] as const).map((action) => (
                <button
                  key={action}
                  disabled={busy}
                  onClick={() => {
                    setFailure("");
                    setPending({
                      kind: "decision",
                      review: selected,
                      action,
                      key: operationKey(),
                    });
                  }}
                >
                  {action === "approve"
                    ? "Review dispatch approval"
                    : "Review dispatch rejection"}
                </button>
              ))}
            {["pending", "approved"].includes(selected.state) &&
              ((selected.author_id === actor && canSend) ||
                (selected.reviewer_id === actor && canReview)) && (
                <button
                  className="secondary"
                  disabled={busy}
                  onClick={() => {
                    setFailure("");
                    setPending({
                      kind: "decision",
                      review: selected,
                      action: "withdraw",
                      key: operationKey(),
                    });
                  }}
                >
                  Review dispatch withdrawal
                </button>
              )}
          </div>
          <p>
            Either participant can withdraw pending/approved consent. A later
            credential change or expiry invalidates the old approval. An
            untouched intent can be reviewed again without changing its ID or
            bytes; attempted/uncertain work needs its separate recovery proof.
          </p>
        </section>
      )}
      {pending && (
        <ApprovalConfirm
          title={
            pending.kind === "policy"
              ? "Change outbound dispatch policy"
              : pending.kind === "proposal"
                ? "Share exact dispatch metadata"
                : pending.kind === "cancel"
                  ? "Cancel outbound delivery"
                  : pending.kind === "queue"
                    ? "Queue outbound delivery"
                    : pending.kind === "release"
                      ? "Release held outbound delivery"
                    : pending.kind === "retry" && canTryAgain(pending.delivery)
                      ? "Try outbound delivery again"
                    : pending.kind === "retry"
                      ? "Queue contracted AS2 replay"
                      : `Confirm dispatch ${pending.action}`
          }
          busy={busy}
          failure={failure}
          onConfirm={() => void confirm()}
          onCancel={() => setPending(null)}
        >
          {pending.kind === "policy" ? (
            <p>
              Change dispatch policy revision {pending.policy.revision} to{" "}
              {pending.policy.revision + 1}, using{" "}
              {pending.mode === "independent"
                ? "a different named account's approval for every outbound intent"
                : "existing author/workflow approval rules"}
              . Existing intents retain their old policy revision and fail
              current-policy checks. No files are sent or removed by this
              decision.
            </p>
          ) : pending.kind === "proposal" ? (
            <>
              <DispatchDetails d={pending.preview.definition} />
              <p>
                Share this metadata with{" "}
                <code>{pending.preview.definition.reviewer_id}</code>. Delivery
                definition{" "}
                <code>{pending.preview.definition.delivery_hash}</code>,
                snapshot revision {pending.preview.definition.delivery_revision}
                , policy revision {pending.preview.definition.policy.revision},
                package SHA-256 <code>{pending.preview.definition_hash}</code>.
                No receiver contact or file access is granted.
              </p>
            </>
          ) : pending.kind === "queue" ? (
            <>
              <DispatchDetails
                d={{
                  delivery_id: pending.delivery.id,
                  source: pending.delivery.source,
                  effect: pending.delivery.effect,
                }}
              />
              <p>
                Queue delivery <code>{pending.delivery.id}</code> at revision{" "}
                {pending.delivery.revision} (definition SHA-256{" "}
                <code>{pending.delivery.definition_hash}</code>). Like handing
                a sealed parcel to the depot: nothing is sent by this step. A
                worker sends it later, and only once its current dispatch
                approval checks pass; under independent approval, the named
                reviewer must approve it first.
              </p>
            </>
          ) : pending.kind === "release" ? (
            <>
              <DispatchDetails
                d={{
                  delivery_id: pending.delivery.id,
                  source: pending.delivery.source,
                  effect: pending.delivery.effect,
                }}
              />
              <p>
                Release delivery <code>{pending.delivery.id}</code> at revision{" "}
                {pending.delivery.revision} (definition SHA-256{" "}
                <code>{pending.delivery.definition_hash}</code>), held after a
                restore from backup. Release it only once the receiver has
                confirmed it does not already have this file: releasing puts it
                back in the queue, and a worker then sends it, once its current
                dispatch approval checks pass. If the receiver already has it,
                cancel instead.
              </p>
            </>
          ) : pending.kind === "retry" && canTryAgain(pending.delivery) ? (
            <>
              <DispatchDetails
                d={{
                  delivery_id: pending.delivery.id,
                  source: pending.delivery.source,
                  effect: pending.delivery.effect,
                }}
              />
              <p>
                Delivery <code>{pending.delivery.id}</code> at revision{" "}
                {pending.delivery.revision} was tried {pending.delivery.attempts}{" "}
                {pending.delivery.attempts === 1 ? "time" : "times"} and{" "}
                {deliveryProgressWords(pending.delivery)}. Trying again sends
                nothing by itself: the delivery is due at once
                {pending.delivery.state === "blocked" ? " and has a new round of attempts" : ""}
                , and the next worker that comes round tries it. No earlier
                attempt got as far as publishing, so the partner cannot get the
                file twice.
              </p>
            </>
          ) : pending.kind === "retry" ? (
            <>
              <DispatchDetails
                d={{
                  delivery_id: pending.delivery.id,
                  source: pending.delivery.source,
                  effect: pending.delivery.effect,
                }}
              />
              <p>
                Queue one replay of delivery <code>{pending.delivery.id}</code>
                at revision {pending.delivery.revision} (definition SHA-256{" "}
                <code>{pending.delivery.definition_hash}</code>). Its last AS2
                reply is uncertain: the receiver may already hold the file.
                The bound receiver contract says the exact duplicate request
                returns its original signed receipt, through{" "}
                <code>{pending.delivery.effect.as2?.receiver_contract?.replay_until}</code>.
                This decision sends nothing now. The server checks the contract,
                receipt state, cutoff, current approval and authority; the worker
                checks again before sending the same sealed request.
              </p>
            </>
          ) : pending.kind === "cancel" ? (
            <>
              <DispatchDetails
                d={{
                  delivery_id: pending.delivery.id,
                  source: pending.delivery.source,
                  effect: pending.delivery.effect,
                }}
              />
              <p>
                Cancel delivery <code>{pending.delivery.id}</code> at revision{" "}
                {pending.delivery.revision} (definition SHA-256{" "}
                <code>{pending.delivery.definition_hash}</code>), now{" "}
                {pending.delivery.state}.{" "}
                {pending.delivery.state === "ambiguous"
                  ? "Its last attempt is uncertain: the receiver may already hold the file. Cancelling ends this delivery's record and every retry or reconciliation of it; it does not undo a delivery that happened. Check with the receiver, or reconcile it first, if you need to know."
                  : pending.delivery.held_after_restore
                    ? "It was held after a restore from backup. Cancelling ends its record: nothing more is sent, which is right when the receiver already has this file."
                    : "Like recalling a parcel still at the depot: it stops for good and nothing more is sent. If it has started publishing since, the receiver may already hold it and the cancellation is refused."}{" "}
                The source file stays in custody.
              </p>
            </>
          ) : (
            <>
              <DispatchDetails d={pending.review.definition} />
              <p>
                Exact review <code>{pending.review.id}</code>, revision{" "}
                {pending.review.revision}, SHA-256{" "}
                <code>{pending.review.definition_hash}</code>. Action:{" "}
                {pending.action}. This records consent only; sending rechecks
                the target state and current authority.
              </p>
            </>
          )}
        </ApprovalConfirm>
      )}
    </section>
  );
}
