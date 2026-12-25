import { ApiError, object, uuid } from "./types";
import { digestBytes } from "./crypto";
import {
  asApprovalPolicy,
  type ApprovalPolicy,
} from "./onboarding-approvals-types";
import {
  asTestEffect,
  type TestDefinition,
  type TestEffect,
} from "./onboarding-tests-types";
import { asServerAddress } from "./server-address";
import {
  asDeliveryProgress,
  earlierAttemptLimit,
  maxDeliveryAttempts,
} from "./delivery-attempts";
export type DispatchPolicy = ApprovalPolicy;
export interface PolicyBinding {
  revision: number;
  mode: "author" | "independent";
}
export interface WorkflowBinding {
  workflow_id: string;
  workflow_version: number;
  workflow_hash: string;
  run_id: string;
  step_id: string;
  connection_id: string;
  connection_version: number;
  connection_hash: string;
}
export interface DispatchEffect {
  protocol:
    | "sftp"
    | "ftps"
    | "webdav"
    | "as2"
    | "nats-jetstream"
    | "as1-smtps"
    | "as3-ftps"
    | "s3"
    | "azure-blob"
    | "gcs"
    | "smb"
    | "as4"
    | "oftp2"
    | "pesit"
    | "msgraph-drive";
  address: string;
  user: string;
  directory: string;
  filename: string;
  final_path: string;
  host_fingerprint: string;
  key_fingerprint: string;
  key_reference_sha256: string;
  encryption?: TestEffect["encryption"];
  recipient_fingerprint: string;
  workflow_binding?: WorkflowBinding;
  ftps?: FTPSReviewEffect;
  dav?: DAVReviewEffect;
  as2?: AS2ReviewEffect;
  jetstream?: JetStreamReviewEffect;
  as1?: AS1ReviewEffect;
  as3?: AS3ReviewEffect;
  s3?: S3ReviewEffect;
  azure_blob?: AzureBlobReviewEffect;
  gcs?: GCSReviewEffect;
  smb?: SMBReviewEffect;
  as4?: AS4ReviewEffect;
  oftp2?: OFTP2ReviewEffect;
  pesit?: PeSITReviewEffect;
  graph_drive?: GraphDriveReviewEffect;
}
// One file per delivery in a OneDrive for Business or SharePoint drive,
// written through Microsoft Graph by one registered application that signs
// in with a certificate. The item path is the reviewed folder, then the
// delivery id and filename.
export interface GraphDriveReviewEffect {
  profile: "freightctl-msgraph-drive-upload-v1";
  server_name: string;
  token_address: string;
  token_server_name: string;
  content_address: string;
  content_server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  credential_reference_sha256: string;
  credential_sha256: string;
  tenant_id: string;
  client_id: string;
  drive_id: string;
  folder: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    visibility: "deferred-commit-session";
    overwrite: "conflict-fail";
    duplicates: "item-names-delivery-id";
    receipt: "quickxor-and-full-readback";
  };
}
// One PeSIT write transfer per delivery: its file name, transfer number
// and creation stamp are the "final path", written from this requester to
// one partner PeSIT server over pinned TLS 1.3, and confirmed by the
// partner's end-of-transfer acknowledgement with the exact counts.
export interface PeSITReviewEffect {
  profile: "freightctl-pesit-send-tls-v1";
  server_name: string;
  ca_sha256: string;
  requester_id: string;
  server_id: string;
  password_reference_sha256: string;
  file_name: string;
  file_type: number;
  record_length: number;
  transfer_id: number;
  created: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    confirmation: "ack-trans-end-counts";
    duplicates: "resend-same-name-same-bytes";
    payload: "binary-exact-octets";
  };
}
export interface OFTP2ReviewEffect {
  profile: "freightctl-oftp2-send-tls-v1";
  server_name: string;
  ca_sha256: string;
  station_code: string;
  partner_code: string;
  station_password_reference_sha256: string;
  dataset: string;
  date: string;
  time: string;
  description: string;
  cipher_suite: 3 | 4 | 5 | 6;
  eerp_certificate_sha256: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    response: "signed-eerp";
    duplicates: "virtual-file-identity";
    // The accepted octets as sent, or ZLIB-compressed in a CMS envelope the
    // receiver promises to decompress to exactly them.
    payload: "unstructured-exact-octets" | "cms-zlib-decompressed-exact-octets";
    // freightctl signs each file with this certificate (CMS SignedData).
    signed_by_certificate_sha256?: string;
    encrypted_to_certificate_sha256?: string;
    authenticated_by_certificate_sha256?: string;
    // Text (T) or records (F fixed, V variable, with the record length).
    record_format?: "T" | "F" | "V";
    record_length?: number;
    // The final station a clearing-centre partner routes the file to.
    routed_destination_code?: string;
  };
}
export interface AS4ReviewEffect {
  // Pushed to a pinned endpoint, or offered on a channel for one pinned
  // puller to collect (no endpoint: server name, path and CA are empty).
  profile:
    | "freightctl-as4-push-signed-nrr-v1"
    | "freightctl-as4-pull-offer-signed-nrr-v1";
  mpc?: string;
  puller_certificate_sha256?: string;
  server_name: string;
  path: string;
  ca_sha256: string;
  from_party_id: string;
  from_role: string;
  to_party_id: string;
  to_role: string;
  agreement: string;
  service: string;
  service_type: string;
  action: string;
  payload_mime_type: string;
  signer_certificate_sha256: string;
  receiver_certificate_sha256: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    receipt: "signed-nrr-response" | "signed-nrr-callback";
    duplicates: "duplicate-elimination";
    // The attachment is the accepted octets, or one gzip member the
    // receiver decompresses to exactly them (AS4 compression).
    payload: "octet-stream-exact-bytes" | "gzip-decompressed-exact-bytes";
    // The partner certificate the payload is encrypted to, when it is.
    encrypted_to_certificate_sha256?: string;
  };
}
export interface SMBReviewEffect {
  profile: "freightctl-smb3-encrypted-v1";
  server_name: string;
  share: string;
  domain: string;
  password_reference_sha256: string;
  folder: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    visibility: "hidden-partial-then-rename";
    overwrite: "rename-no-replace";
    duplicates: "file-names-delivery-id";
    receipt: "full-readback";
  };
}
export interface GCSReviewEffect {
  profile: "freightctl-gcs-resumable-v1";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  key_reference_sha256: string;
  service_account: string;
  bucket: string;
  prefix: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    visibility: "resumable-finalize";
    overwrite: "if-generation-match-0";
    duplicates: "object-names-delivery-id";
    receipt: "generation-and-full-readback";
  };
}
export interface AzureBlobReviewEffect {
  profile: "freightctl-azure-blob-block-v1";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  sas_reference_sha256: string;
  account: string;
  container: string;
  prefix: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    visibility: "put-block-list";
    overwrite: "if-none-match";
    duplicates: "blob-names-delivery-id";
    receipt: "metadata-and-full-readback";
  };
}
export interface S3ReviewEffect {
  profile: "freightctl-s3-multipart-v1";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  secret_key_reference_sha256: string;
  region: string;
  bucket: string;
  prefix: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    visibility: "complete-multipart-upload";
    overwrite: "if-none-match";
    duplicates: "key-names-delivery-id";
    receipt: "metadata-and-full-readback";
  };
}
export interface AS3ReviewEffect {
  profile: "freightctl-as3-ftps-signed-mdn-pull-v1";
  mode: "explicit" | "implicit";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  password_reference_sha256: string;
  from: string;
  to: string;
  message_id: string;
  partner_route: string;
  receipt_path: string;
  signer_certificate_sha256: string;
  recipient_certificate_sha256: string;
  receipt_signer_certificate_sha256: string;
  envelope_profile: string;
  signed_entity_sha256: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    acceptance: "ftp-226-stored";
    receipt: "signed-mdn-sha256-pull";
  };
}
export interface AS1ReviewEffect {
  profile: "freightctl-as1-smtps-signed-mdn-v1";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  from: string;
  to: string;
  message_id: string;
  signer_certificate_sha256: string;
  recipient_certificate_sha256: string;
  receipt_signer_certificate_sha256: string;
  envelope_profile: string;
  signed_entity_sha256: string;
  receipt_directory: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    acceptance: "smtp-250-queued";
    receipt: "signed-mdn-sha256";
  };
}
export interface JetStreamReviewEffect {
  profile: "freightctl-jetstream-publish-v1";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  password_reference_sha256: string;
  stream: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    acknowledgement: "jetstream-puback";
    duplicates: "nats-msg-id-window";
    receipt: "stream-last-by-subject";
  };
}
export interface AS2ReviewEffect {
  profile:
    "freightctl-as2-https-sync-mdn-v1" | "freightctl-as2-https-async-mdn-v1";
  message: {
    prepared_id: string;
    preparation_sha256: string;
    message_id: string;
    date: string;
    signed_entity_sha256: string;
    envelope_sha256: string;
    envelope_size_bytes: number;
    envelope_profile?: "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1";
  };
  as2_from: string;
  as2_to: string;
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  signer_certificate_sha256: string;
  recipient_certificate_sha256: string;
  receipt_signer_certificate_sha256: string;
  receipt_signer_reference_sha256: string;
  receipt_delivery_option?: string;
  receiver_contract?: AS2ReceiverContract;
  receipt_signer_rollover?: AS2ReceiptRollover;
}
interface AS2ReceiverContract {
  schema_version: 1;
  document_sha256: string;
  duplicates: "exact-request-replays-committed-mdn";
  replay_until: string;
}
interface AS2ReceiptRollover {
  successor_certificate_sha256: string;
  successor_reference_sha256: string;
  accept_from: string;
  previous_verify_until: string;
}
export interface DAVReviewEffect {
  profile: "freightctl-webdav-delivery-v1";
  authentication: "bearer" | "basic";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  token_reference_sha256?: string;
  password_reference_sha256?: string;
  staging_path: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    staging_visibility: "receiver-private";
    put: "exclusive-create";
    move: "source-etag-no-overwrite";
    duplicates: "receiver-deduplicates-delivery-id";
    receipt: "exact-readback";
  };
}
export interface FTPSReviewEffect {
  mode: "explicit" | "implicit";
  server_name: string;
  ca_sha256: string;
  ca_reference_sha256: string;
  password_reference_sha256: string;
  staging_path: string;
  receiver_contract: {
    schema_version: 1;
    document_sha256: string;
    staging_visibility: "receiver-private";
    rename: "may-replace";
    duplicates: "receiver-deduplicates-delivery-id";
    receipt: "exact-readback";
  };
}
export interface DispatchSelection {
  delivery_id: string;
  definition_hash: string;
  expected_revision: number;
  reviewer_id: string;
}
export interface DispatchDefinition {
  schema_version:
    1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15;
  author_id: string;
  authority_revision: number;
  reviewer_id: string;
  reviewer_authority_revision: number;
  policy: PolicyBinding;
  delivery_id: string;
  delivery_revision: number;
  delivery_hash: string;
  source: TestDefinition["file"];
  storage_id: string;
  namespace_root: "/";
  effect: DispatchEffect;
  attempt_limit: number;
}
export interface DispatchPreview {
  definition: DispatchDefinition;
  definition_hash: string;
  external_contact: false;
  grants_file_access: false;
}
export interface DispatchSummary {
  id: string;
  author_id: string;
  reviewer_id: string;
  delivery_id: string;
  definition_hash: string;
  state: "pending" | "approved" | "rejected" | "withdrawn";
  revision: number;
  created_at: string;
  changed_event_id: string;
}
export interface DispatchReview extends DispatchSummary {
  definition: DispatchDefinition;
}
export interface DispatchView {
  id: string;
  definition_hash: string;
  state: string;
  revision: number;
  attempts: number;
  // Why it is where it is, and when a waiting one is tried again.
  reason: string;
  next_at?: string;
  policy: PolicyBinding;
  current_policy: PolicyBinding;
  current_approval: boolean;
  reviewable: boolean;
  source: TestDefinition["file"];
  effect: DispatchEffect;
  // restore-hold stopped it after a restore from backup.
  held_after_restore: boolean;
}
// One row of the caller's own direct deliveries (GET outbound-deliveries):
// where it stands, when it last changed, which file it sends and what
// sending does, never its stored definition.
export interface DeliveryListItem {
  id: string;
  definition_hash: string;
  state: string;
  revision: number;
  attempts: number;
  reason: string;
  next_at?: string;
  changed_at: string;
  source: TestDefinition["file"];
  effect: DispatchEffect;
  // Blocked because restore-hold stopped it after a restore from backup.
  held_after_restore: boolean;
}
export interface DeliveryPage {
  deliveries: DeliveryListItem[];
  next?: string;
  blocked_by_access_change: boolean;
}
function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
// A field that must be present and exactly empty (an AS4 pull offer has no
// endpoint).
function empty(o: Record<string, unknown>, k: string): string {
  if (o[k] !== "") bad();
  return "";
}
function text(o: Record<string, unknown>, k: string, max = 128): string {
  const v = o[k];
  if (
    typeof v !== "string" ||
    !v ||
    new TextEncoder().encode(v).length > max ||
    /[\u0000-\u001f\u007f-\u009f]/.test(v)
  )
    bad();
  return v as string;
}
function id(o: Record<string, unknown>, k: string): string {
  const v = text(o, k, 36);
  if (!uuid(v)) bad();
  return v;
}
function hash(o: Record<string, unknown>, k: string): string {
  const v = text(o, k, 64);
  if (!/^[a-f0-9]{64}$/.test(v)) bad();
  return v;
}
function num(o: Record<string, unknown>, k: string, min = 1): number {
  const n = o[k];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < min) bad();
  return n as number;
}
function same(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}
export function asDispatchPolicy(v: unknown): DispatchPolicy {
  return asApprovalPolicy(v);
}
function binding(v: unknown): PolicyBinding {
  const o = object(v),
    revision = num(o, "revision", 0);
  if (
    (o.mode !== "author" && o.mode !== "independent") ||
    (revision === 0 && o.mode !== "author")
  )
    bad();
  return { revision, mode: o.mode };
}
function source(v: unknown): TestDefinition["file"] {
  const o = object(v);
  return {
    id: id(o, "id"),
    size_bytes: num(o, "size_bytes", 0),
    sha256: hash(o, "sha256"),
    policy: text(o, "policy", 256),
    accepted_event_id: id(o, "accepted_event_id"),
  };
}
function exact(o: Record<string, unknown>, keys: string[]) {
  if (!same(Object.keys(o).sort(), [...keys].sort())) bad();
}
function ftpsPath(o: Record<string, unknown>, key: string, max = 1024): string {
  const v = text(o, key, max);
  if (!v.startsWith("/") || v.normalize("NFC") !== v) bad();
  if (v !== "/")
    for (const part of v.slice(1).split("/"))
      if (
        !part ||
        part === "." ||
        part === ".." ||
        part === ".freightctl" ||
        new TextEncoder().encode(part).length > 255 ||
        /[\\:]|[. ]$/.test(part) ||
        /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(part)
      )
        bad();
  return v;
}
function ftpsEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "ftps",
    ...(o.encryption === undefined ? [] : ["encryption"]),
    ...(o.workflow_binding === undefined ? [] : ["workflow_binding"]),
  ]);
  const f = object(o.ftps),
    c = object(f.receiver_contract),
    directory = ftpsPath(o, "directory", 768),
    filename = text(o, "filename", 128),
    final = ftpsPath(o, "final_path"),
    stage = ftpsPath(f, "staging_path"),
    serverName = text(f, "server_name", 253);
  exact(f, [
    "mode",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "password_reference_sha256",
    "staging_path",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "staging_visibility",
    "rename",
    "duplicates",
    "receipt",
  ]);
  if (
    (f.mode !== "explicit" && f.mode !== "implicit") ||
    /[\/\\ ]/.test(serverName) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    final !==
      `${directory === "/" ? "" : directory}/${deliveryID}-${filename}` ||
    !stage.endsWith(`/.freightctl-${deliveryID}.partial`) ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    c.schema_version !== 1 ||
    c.staging_visibility !== "receiver-private" ||
    c.rename !== "may-replace" ||
    c.duplicates !== "receiver-deduplicates-delivery-id" ||
    c.receipt !== "exact-readback"
  )
    bad();
  const recipient =
    o.recipient_fingerprint === "" ? "" : text(o, "recipient_fingerprint", 64);
  let encryption: DispatchEffect["encryption"];
  if (o.encryption !== undefined) {
    const e = object(o.encryption),
      key = object(e.key),
      profile = text(e, "profile", 32);
    exact(e, ["key", "profile"]);
    exact(key, ["id", "version", "hash"]);
    if (
      o.workflow_binding === undefined ||
      !["seipd-v1-aes256", "seipd-v2-aes256-ocb"].includes(profile) ||
      !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(recipient)
    )
      bad();
    const version = num(key, "version");
    if (version > 2147483647) bad();
    encryption = {
      key: { id: id(key, "id"), version, hash: hash(key, "hash") },
      profile,
    };
  } else if (recipient) bad();
  const stagingDirectory = stage.slice(0, stage.lastIndexOf("/")) || "/";
  if (
    directory === "/" ||
    stagingDirectory === "/" ||
    new TextEncoder().encode(stagingDirectory).length > 768 ||
    directory === stagingDirectory ||
    directory.startsWith(stagingDirectory + "/") ||
    stagingDirectory.startsWith(directory + "/")
  )
    bad();
  return {
    protocol: "ftps",
    address: asServerAddress(o.address),
    user: text(o, "user", 256),
    directory,
    filename,
    final_path: final,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    ...(encryption ? { encryption } : {}),
    recipient_fingerprint: recipient,
    ...(o.workflow_binding === undefined
      ? {}
      : { workflow_binding: asWorkflowBinding(o.workflow_binding) }),
    ftps: {
      mode: f.mode,
      server_name: serverName,
      ca_sha256: hash(f, "ca_sha256"),
      ca_reference_sha256: hash(f, "ca_reference_sha256"),
      password_reference_sha256: hash(f, "password_reference_sha256"),
      staging_path: stage,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        staging_visibility: "receiver-private",
        rename: "may-replace",
        duplicates: "receiver-deduplicates-delivery-id",
        receipt: "exact-readback",
      },
    },
  };
}

// One message per delivery: the subject is the reviewed prefix plus the
// delivery id, and the stream is named by the receiver's operator.
function jetstreamEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "jetstream",
  ]);
  const j = object(o.jetstream),
    c = object(j.receiver_contract);
  exact(j, [
    "profile",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "password_reference_sha256",
    "stream",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "acknowledgement",
    "duplicates",
    "receipt",
  ]);
  const filename = text(o, "filename", 128),
    subject = text(o, "final_path", 255),
    serverName = text(j, "server_name", 253),
    stream = text(j, "stream", 64),
    user = text(o, "user", 256),
    address = asServerAddress(o.address),
    suffix = "." + deliveryID,
    prefix = subject.endsWith(suffix) ? subject.slice(0, -suffix.length) : "";
  if (
    j.profile !== "freightctl-jetstream-publish-v1" ||
    !/^[a-z0-9:.\-]+$/.test(serverName) ||
    !/^[A-Za-z0-9._@-]{1,256}$/.test(user) ||
    !/^[A-Za-z0-9_-]{1,64}$/.test(stream) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    prefix.length < 1 ||
    prefix.length > 200 ||
    !/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,13}$/.test(prefix) ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.acknowledgement !== "jetstream-puback" ||
    c.duplicates !== "nats-msg-id-window" ||
    c.receipt !== "stream-last-by-subject"
  )
    bad();
  return {
    protocol: "nats-jetstream",
    address,
    user,
    directory: "",
    filename,
    final_path: subject,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    jetstream: {
      profile: "freightctl-jetstream-publish-v1",
      server_name: serverName,
      ca_sha256: hash(j, "ca_sha256"),
      ca_reference_sha256: hash(j, "ca_reference_sha256"),
      password_reference_sha256: hash(j, "password_reference_sha256"),
      stream,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        acknowledgement: "jetstream-puback",
        duplicates: "nats-msg-id-window",
        receipt: "stream-last-by-subject",
      },
    },
  };
}

// One AS1 message per delivery: our pinned key signs, the partner's pinned
// certificate decrypts, and only the partner's pinned receipt certificate
// can complete it. The Message-ID names this delivery.
const as1Envelopes = [
  "as2-authentically-enveloped-signed-mime-v1",
  "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1",
];
function as1Effect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "as1",
  ]);
  const a = object(o.as1),
    c = object(a.receiver_contract);
  exact(a, [
    "profile",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "from",
    "to",
    "message_id",
    "signer_certificate_sha256",
    "recipient_certificate_sha256",
    "receipt_signer_certificate_sha256",
    "envelope_profile",
    "signed_entity_sha256",
    "receipt_directory",
    "receiver_contract",
  ]);
  exact(c, ["schema_version", "document_sha256", "acceptance", "receipt"]);
  const filename = text(o, "filename", 128),
    to = text(a, "to", 254),
    from = text(a, "from", 254),
    serverName = text(a, "server_name", 253),
    address = asServerAddress(o.address),
    messageID = text(a, "message_id", 300),
    envelope = text(a, "envelope_profile", 64),
    receipts = text(a, "receipt_directory", 512),
    domain = from.slice(from.indexOf("@") + 1);
  if (
    a.profile !== "freightctl-as1-smtps-signed-mdn-v1" ||
    !/^[a-z0-9:.\-]+$/.test(serverName) ||
    !/^[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(from) ||
    !/^[A-Za-z0-9._%+-]{1,64}@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(to) ||
    o.final_path !== to ||
    messageID !== "<" + deliveryID + "@" + domain + ">" ||
    !as1Envelopes.includes(envelope) ||
    !/^\/[^\u0000-\u001f]*[^/]$/.test(receipts) ||
    /(^|\/)\.{1,2}(\/|$)|\/\/|(^|\/)\.freightctl(\/|$)/.test(receipts) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    o.user !== "" ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.acceptance !== "smtp-250-queued" ||
    c.receipt !== "signed-mdn-sha256"
  )
    bad();
  return {
    protocol: "as1-smtps",
    address,
    user: "",
    directory: "",
    filename,
    final_path: to,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    as1: {
      profile: "freightctl-as1-smtps-signed-mdn-v1",
      server_name: serverName,
      ca_sha256: hash(a, "ca_sha256"),
      ca_reference_sha256: hash(a, "ca_reference_sha256"),
      from,
      to,
      message_id: messageID,
      signer_certificate_sha256: hash(a, "signer_certificate_sha256"),
      recipient_certificate_sha256: hash(a, "recipient_certificate_sha256"),
      receipt_signer_certificate_sha256: hash(
        a,
        "receipt_signer_certificate_sha256",
      ),
      envelope_profile: envelope,
      signed_entity_sha256: hash(a, "signed_entity_sha256"),
      receipt_directory: receipts,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        acceptance: "smtp-250-queued",
        receipt: "signed-mdn-sha256",
      },
    },
  };
}

// One AS3 message per delivery, stored with STOR on the partner's FTPS
// server. Only a receipt signed by the partner's pinned receipt certificate,
// collected from the folder the partner's route names, can complete it. The
// browser recomputes that folder rather than trusting it.
const as3Name = /^[A-Za-z0-9!#$%&'*+./=?^_`{|}~-]{1,128}$/;
function as3Effect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "as3",
  ]);
  const a = object(o.as3),
    c = object(a.receiver_contract);
  exact(a, [
    "profile",
    "mode",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "password_reference_sha256",
    "from",
    "to",
    "message_id",
    "partner_route",
    "receipt_path",
    "signer_certificate_sha256",
    "recipient_certificate_sha256",
    "receipt_signer_certificate_sha256",
    "envelope_profile",
    "signed_entity_sha256",
    "receiver_contract",
  ]);
  exact(c, ["schema_version", "document_sha256", "acceptance", "receipt"]);
  const directory = ftpsPath(o, "directory", 512),
    filename = text(o, "filename", 128),
    address = asServerAddress(o.address),
    user = text(o, "user", 256),
    serverName = text(a, "server_name", 253),
    from = text(a, "from", 128),
    to = text(a, "to", 128),
    route = text(a, "partner_route", 64),
    envelope = text(a, "envelope_profile", 64),
    messageID = "<" + deliveryID + "@freightctl.as3>",
    base = directory === "/" ? "" : directory,
    folder = digestBytes(
      new TextEncoder().encode(route + "\n" + messageID),
    ).slice(0, 24);
  if (
    a.profile !== "freightctl-as3-ftps-signed-mdn-pull-v1" ||
    (a.mode !== "explicit" && a.mode !== "implicit") ||
    /[\/\\ ]/.test(serverName) ||
    /[\u0000-\u001f\u007f]/.test(user) ||
    !as3Name.test(from) ||
    !as3Name.test(to) ||
    !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(route) ||
    a.message_id !== messageID ||
    o.final_path !== `${base}/${deliveryID}.as3` ||
    a.receipt_path !== `${base}/as3-${folder}/as3-mdn.mime` ||
    !as1Envelopes.includes(envelope) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.acceptance !== "ftp-226-stored" ||
    c.receipt !== "signed-mdn-sha256-pull"
  )
    bad();
  return {
    protocol: "as3-ftps",
    address,
    user,
    directory,
    filename,
    final_path: `${base}/${deliveryID}.as3`,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    as3: {
      profile: "freightctl-as3-ftps-signed-mdn-pull-v1",
      mode: a.mode,
      server_name: serverName,
      ca_sha256: hash(a, "ca_sha256"),
      ca_reference_sha256: hash(a, "ca_reference_sha256"),
      password_reference_sha256: hash(a, "password_reference_sha256"),
      from,
      to,
      message_id: messageID,
      partner_route: route,
      receipt_path: `${base}/as3-${folder}/as3-mdn.mime`,
      signer_certificate_sha256: hash(a, "signer_certificate_sha256"),
      recipient_certificate_sha256: hash(a, "recipient_certificate_sha256"),
      receipt_signer_certificate_sha256: hash(
        a,
        "receipt_signer_certificate_sha256",
      ),
      envelope_profile: envelope,
      signed_entity_sha256: hash(a, "signed_entity_sha256"),
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        acceptance: "ftp-226-stored",
        receipt: "signed-mdn-sha256-pull",
      },
    },
  };
}

function davEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "dav",
  ]);
  const f = object(o.dav),
    c = object(f.receiver_contract),
    mode = f.authentication;
  if (mode !== "bearer" && mode !== "basic") bad();
  exact(f, [
    "profile",
    "authentication",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    mode === "basic" ? "password_reference_sha256" : "token_reference_sha256",
    "staging_path",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "staging_visibility",
    "put",
    "move",
    "duplicates",
    "receipt",
  ]);
  const directory = ftpsPath(o, "directory", 768),
    filename = text(o, "filename", 128),
    final = ftpsPath(o, "final_path"),
    stage = ftpsPath(f, "staging_path"),
    stageDirectory = stage.slice(0, stage.lastIndexOf("/")) || "/",
    serverName = text(f, "server_name", 253),
    address = asServerAddress(o.address);
  const user =
    mode === "basic" ? text(o, "user", 256) : o.user === "" ? "" : bad();
  if (!/^[a-z0-9:.\-]+$/.test(serverName)) bad();
  if (
    f.profile !== "freightctl-webdav-delivery-v1" ||
    /[\/\\ ]/.test(serverName) ||
    user.includes(":") ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    final !== `${directory}/${deliveryID}-${filename}` ||
    stage !== `${stageDirectory}/.freightctl-${deliveryID}.partial` ||
    directory === "/" ||
    stageDirectory === "/" ||
    new TextEncoder().encode(stageDirectory).length > 768 ||
    directory === stageDirectory ||
    directory.startsWith(stageDirectory + "/") ||
    stageDirectory.startsWith(directory + "/") ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.staging_visibility !== "receiver-private" ||
    c.put !== "exclusive-create" ||
    c.move !== "source-etag-no-overwrite" ||
    c.duplicates !== "receiver-deduplicates-delivery-id" ||
    c.receipt !== "exact-readback"
  )
    bad();
  return {
    protocol: "webdav",
    address,
    user,
    directory,
    filename,
    final_path: final,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    dav: {
      profile: "freightctl-webdav-delivery-v1",
      authentication: mode,
      server_name: serverName,
      ca_sha256: hash(f, "ca_sha256"),
      ca_reference_sha256: hash(f, "ca_reference_sha256"),
      ...(mode === "basic"
        ? { password_reference_sha256: hash(f, "password_reference_sha256") }
        : { token_reference_sha256: hash(f, "token_reference_sha256") }),
      staging_path: stage,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        staging_visibility: "receiver-private",
        put: "exclusive-create",
        move: "source-etag-no-overwrite",
        duplicates: "receiver-deduplicates-delivery-id",
        receipt: "exact-readback",
      },
    },
  };
}
function asWorkflowBinding(v: unknown): WorkflowBinding {
  const b = object(v),
    step = text(b, "step_id", 64);
  exact(b, [
    "workflow_id",
    "workflow_version",
    "workflow_hash",
    "run_id",
    "step_id",
    "connection_id",
    "connection_version",
    "connection_hash",
  ]);
  if (!/^[a-z][a-z0-9_]{0,63}$/.test(step)) bad();
  return {
    workflow_id: id(b, "workflow_id"),
    workflow_version: num(b, "workflow_version"),
    workflow_hash: hash(b, "workflow_hash"),
    run_id: id(b, "run_id"),
    step_id: step,
    connection_id: id(b, "connection_id"),
    connection_version: num(b, "connection_version"),
    connection_hash: hash(b, "connection_hash"),
  };
}
function as2Effect(o: Record<string, unknown>): DispatchEffect {
  const empty = [
    "user",
    "directory",
    "filename",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
  ];
  exact(o, ["protocol", "address", "final_path", "as2", ...empty]);
  if (empty.some((field) => o[field] !== "")) bad();
  const address = asServerAddress(o.address),
    final = text(o, "final_path", 256),
    a = object(o.as2),
    m = object(a.message),
    from = text(a, "as2_from"),
    to = text(a, "as2_to"),
    name = text(a, "server_name", 253),
    prepared = id(m, "prepared_id"),
    messageID = text(m, "message_id"),
    date = text(m, "date"),
    size = num(m, "envelope_size_bytes");
  const profile = a.profile;
  if (
    profile !== "freightctl-as2-https-sync-mdn-v1" &&
    profile !== "freightctl-as2-https-async-mdn-v1"
  )
    bad();
  const asyncReceipt = profile === "freightctl-as2-https-async-mdn-v1";
  const callback = asyncReceipt ? text(a, "receipt_delivery_option", 275) : "";
  if (asyncReceipt) {
    const parsed =
      /^https:\/\/([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?\/as2\/mdn$/.exec(
        callback,
      );
    const host = parsed?.[1];
    if (
      !host ||
      host.length > 253 ||
      host
        .split(".")
        .some((label) => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
      Number(parsed?.[2] ?? 443) > 65535
    )
      bad();
  }
  const contract =
    "receiver_contract" in a
      ? as2ReceiverContract(a.receiver_contract)
      : undefined;
  if (asyncReceipt && contract) bad();
  const signerPin = hash(a, "receipt_signer_certificate_sha256");
  const rollover =
    "receipt_signer_rollover" in a
      ? as2ReceiptRollover(a.receipt_signer_rollover, signerPin)
      : undefined;
  exact(a, [
    "profile",
    "message",
    "as2_from",
    "as2_to",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "signer_certificate_sha256",
    "recipient_certificate_sha256",
    "receipt_signer_certificate_sha256",
    "receipt_signer_reference_sha256",
    ...(asyncReceipt ? ["receipt_delivery_option"] : []),
    ...(contract ? ["receiver_contract"] : []),
    ...(rollover ? ["receipt_signer_rollover"] : []),
  ]);
  const envelopeProfile = m.envelope_profile;
  if (
    envelopeProfile !== undefined &&
    envelopeProfile !== "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1"
  )
    bad();
  exact(m, [
    "prepared_id",
    "preparation_sha256",
    "message_id",
    "date",
    "signed_entity_sha256",
    "envelope_sha256",
    "envelope_size_bytes",
    ...(envelopeProfile ? ["envelope_profile"] : []),
  ]);
  const partner = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
  if (
    !partner.test(from) ||
    !partner.test(to) ||
    !/^[a-z0-9:.-]+$/.test(name) ||
    !/^\/[A-Za-z0-9/._-]{0,255}$/.test(final) ||
    (final !== "/" &&
      final
        .slice(1)
        .split("/")
        .some((segment) => !segment || segment === "." || segment === "..")) ||
    messageID !== `<${prepared}@freightctl.invalid>` ||
    new Date(date).toUTCString() !== date ||
    size > 8536064
  )
    bad();
  return {
    protocol: "as2",
    address,
    user: "",
    directory: "",
    filename: "",
    final_path: final,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    as2: {
      profile,
      message: {
        prepared_id: prepared,
        preparation_sha256: hash(m, "preparation_sha256"),
        message_id: messageID,
        date,
        signed_entity_sha256: hash(m, "signed_entity_sha256"),
        envelope_sha256: hash(m, "envelope_sha256"),
        envelope_size_bytes: size,
        ...(envelopeProfile ? { envelope_profile: envelopeProfile } : {}),
      },
      as2_from: from,
      as2_to: to,
      server_name: name,
      ca_sha256: hash(a, "ca_sha256"),
      ca_reference_sha256: hash(a, "ca_reference_sha256"),
      signer_certificate_sha256: hash(a, "signer_certificate_sha256"),
      recipient_certificate_sha256: hash(a, "recipient_certificate_sha256"),
      receipt_signer_certificate_sha256: signerPin,
      receipt_signer_reference_sha256: hash(
        a,
        "receipt_signer_reference_sha256",
      ),
      ...(asyncReceipt ? { receipt_delivery_option: callback } : {}),
      ...(contract ? { receiver_contract: contract } : {}),
      ...(rollover ? { receipt_signer_rollover: rollover } : {}),
    },
  };
}
function as2ReceiverContract(value: unknown): AS2ReceiverContract {
  const contract = object(value);
  exact(contract, [
    "schema_version",
    "document_sha256",
    "duplicates",
    "replay_until",
  ]);
  const until = text(contract, "replay_until", 20);
  if (
    contract.schema_version !== 1 ||
    contract.duplicates !== "exact-request-replays-committed-mdn" ||
    !as2TimeBoundary(until)
  )
    bad();
  return {
    schema_version: 1,
    document_sha256: hash(contract, "document_sha256"),
    duplicates: "exact-request-replays-committed-mdn",
    replay_until: until,
  };
}
function as2ReceiptRollover(
  value: unknown,
  primaryPin: string,
): AS2ReceiptRollover {
  const rollover = object(value);
  exact(rollover, [
    "successor_certificate_sha256",
    "successor_reference_sha256",
    "accept_from",
    "previous_verify_until",
  ]);
  const successor = hash(rollover, "successor_certificate_sha256");
  const from = text(rollover, "accept_from", 20);
  const until = text(rollover, "previous_verify_until", 20);
  if (
    successor === primaryPin ||
    !as2TimeBoundary(from) ||
    !as2TimeBoundary(until) ||
    until < from
  )
    bad();
  return {
    successor_certificate_sha256: successor,
    successor_reference_sha256: hash(rollover, "successor_reference_sha256"),
    accept_from: from,
    previous_verify_until: until,
  };
}
function as2TimeBoundary(value: string): boolean {
  const timestamp = new Date(value);
  return (
    !value.startsWith("0000") &&
    value !== "0001-01-01T00:00:00Z" &&
    Number.isFinite(timestamp.valueOf()) &&
    timestamp.toISOString().replace(".000Z", "Z") === value
  );
}
// One object per delivery: the key is the reviewed prefix, then the
// delivery id and filename, inside one bucket the receiver's operator named.
const s3Segment = /^[A-Za-z0-9._-]{1,255}$/;
function s3Key(key: string): boolean {
  return (
    key.length >= 1 &&
    key.length <= 1024 &&
    key
      .split("/")
      .every((part) => s3Segment.test(part) && part !== "." && part !== "..")
  );
}
// One block blob per delivery: the name is the reviewed prefix, then the
// delivery id and filename, inside one container of the account the TLS
// server name names.
function azureBlobEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "azure_blob",
  ]);
  const a = object(o.azure_blob),
    c = object(a.receiver_contract);
  exact(a, [
    "profile",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "sas_reference_sha256",
    "account",
    "container",
    "prefix",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "visibility",
    "overwrite",
    "duplicates",
    "receipt",
  ]);
  const filename = text(o, "filename", 128),
    name = text(o, "final_path", 1024),
    serverName = text(a, "server_name", 253),
    account = text(a, "account", 24),
    container = text(a, "container", 63),
    prefix = text(a, "prefix", 512),
    user = text(o, "user", 24),
    address = asServerAddress(o.address);
  if (
    a.profile !== "freightctl-azure-blob-block-v1" ||
    !/^[a-z0-9]{3,24}$/.test(account) ||
    user !== account ||
    !/^[a-z0-9.\-]+$/.test(serverName) ||
    !serverName.startsWith(`${account}.blob.`) ||
    serverName.length <= account.length + 6 ||
    !/^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){2,62}$/.test(container) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    !s3Key(prefix) ||
    name !== `${prefix}/${deliveryID}-${filename}` ||
    !s3Key(name) ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.visibility !== "put-block-list" ||
    c.overwrite !== "if-none-match" ||
    c.duplicates !== "blob-names-delivery-id" ||
    c.receipt !== "metadata-and-full-readback"
  )
    bad();
  return {
    protocol: "azure-blob",
    address,
    user,
    directory: "",
    filename,
    final_path: name,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    azure_blob: {
      profile: "freightctl-azure-blob-block-v1",
      server_name: serverName,
      ca_sha256: hash(a, "ca_sha256"),
      ca_reference_sha256: hash(a, "ca_reference_sha256"),
      sas_reference_sha256: hash(a, "sas_reference_sha256"),
      account,
      container,
      prefix,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        visibility: "put-block-list",
        overwrite: "if-none-match",
        duplicates: "blob-names-delivery-id",
        receipt: "metadata-and-full-readback",
      },
    },
  };
}
function s3Effect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "s3",
  ]);
  const s = object(o.s3),
    c = object(s.receiver_contract);
  exact(s, [
    "profile",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "secret_key_reference_sha256",
    "region",
    "bucket",
    "prefix",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "visibility",
    "overwrite",
    "duplicates",
    "receipt",
  ]);
  const filename = text(o, "filename", 128),
    key = text(o, "final_path", 1024),
    serverName = text(s, "server_name", 253),
    region = text(s, "region", 32),
    bucket = text(s, "bucket", 63),
    prefix = text(s, "prefix", 512),
    user = text(o, "user", 128),
    address = asServerAddress(o.address);
  if (
    s.profile !== "freightctl-s3-multipart-v1" ||
    !/^[a-z0-9:.\-]+$/.test(serverName) ||
    !/^[A-Za-z0-9._-]{3,128}$/.test(user) ||
    !/^[a-z0-9][a-z0-9-]{0,31}$/.test(region) ||
    !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) ||
    bucket.includes("..") ||
    /^[0-9.]+$/.test(bucket) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    !s3Key(prefix) ||
    key !== `${prefix}/${deliveryID}-${filename}` ||
    !s3Key(key) ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.visibility !== "complete-multipart-upload" ||
    c.overwrite !== "if-none-match" ||
    c.duplicates !== "key-names-delivery-id" ||
    c.receipt !== "metadata-and-full-readback"
  )
    bad();
  return {
    protocol: "s3",
    address,
    user,
    directory: "",
    filename,
    final_path: key,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    s3: {
      profile: "freightctl-s3-multipart-v1",
      server_name: serverName,
      ca_sha256: hash(s, "ca_sha256"),
      ca_reference_sha256: hash(s, "ca_reference_sha256"),
      secret_key_reference_sha256: hash(s, "secret_key_reference_sha256"),
      region,
      bucket,
      prefix,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        visibility: "complete-multipart-upload",
        overwrite: "if-none-match",
        duplicates: "key-names-delivery-id",
        receipt: "metadata-and-full-readback",
      },
    },
  };
}
// One object per delivery: the name is the reviewed prefix, then the
// delivery id and filename, in one bucket, written as one service account.
function gcsEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "gcs",
  ]);
  const g = object(o.gcs),
    c = object(g.receiver_contract);
  exact(g, [
    "profile",
    "server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "key_reference_sha256",
    "service_account",
    "bucket",
    "prefix",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "visibility",
    "overwrite",
    "duplicates",
    "receipt",
  ]);
  const filename = text(o, "filename", 128),
    name = text(o, "final_path", 1024),
    serverName = text(g, "server_name", 253),
    account = text(g, "service_account", 128),
    bucket = text(g, "bucket", 63),
    prefix = text(g, "prefix", 512),
    user = text(o, "user", 128),
    address = asServerAddress(o.address);
  if (
    g.profile !== "freightctl-gcs-resumable-v1" ||
    !/^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$/.test(
      account,
    ) ||
    user !== account ||
    !/^[a-z0-9.\-]+$/.test(serverName) ||
    /^[0-9.]+$/.test(serverName) ||
    !/^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/.test(bucket) ||
    bucket.includes("..") ||
    /^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/.test(bucket) ||
    bucket.startsWith("goog") ||
    bucket.includes("google") ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    !s3Key(prefix) ||
    name !== `${prefix}/${deliveryID}-${filename}` ||
    !s3Key(name) ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.visibility !== "resumable-finalize" ||
    c.overwrite !== "if-generation-match-0" ||
    c.duplicates !== "object-names-delivery-id" ||
    c.receipt !== "generation-and-full-readback"
  )
    bad();
  return {
    protocol: "gcs",
    address,
    user,
    directory: "",
    filename,
    final_path: name,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    gcs: {
      profile: "freightctl-gcs-resumable-v1",
      server_name: serverName,
      ca_sha256: hash(g, "ca_sha256"),
      ca_reference_sha256: hash(g, "ca_reference_sha256"),
      key_reference_sha256: hash(g, "key_reference_sha256"),
      service_account: account,
      bucket,
      prefix,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        visibility: "resumable-finalize",
        overwrite: "if-generation-match-0",
        duplicates: "object-names-delivery-id",
        receipt: "generation-and-full-readback",
      },
    },
  };
}
// A file or folder name Windows and Samba store unchanged: no separator or
// reserved character, no control character, no leading space, no trailing
// dot or space, at most 255 UTF-16 units and no DOS device name.
function smbName(n: string): boolean {
  return (
    n.length >= 1 &&
    n.length <= 255 &&
    n !== "." &&
    n !== ".." &&
    !/[\\/:*?"<>|\u0000-\u001f\u007f-\u009f]/.test(n) &&
    !n.startsWith(" ") &&
    !n.endsWith(".") &&
    !n.endsWith(" ") &&
    !/^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)$/i.test(
      (n.split(".")[0] ?? "").replace(/ +$/, ""),
    )
  );
}
function smbFolder(f: string): boolean {
  if (f === "") return true;
  const parts = f.split("/");
  return (
    new TextEncoder().encode(f).length <= 1024 &&
    parts.length <= 16 &&
    parts.every(smbName)
  );
}
// One file per delivery: the name is the reviewed folder, then the delivery
// id and filename, on one share, written as one account.
function smbEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "smb",
  ]);
  const m = object(o.smb),
    c = object(m.receiver_contract);
  exact(m, [
    "profile",
    "server_name",
    "share",
    "domain",
    "password_reference_sha256",
    "folder",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "visibility",
    "overwrite",
    "duplicates",
    "receipt",
  ]);
  const filename = text(o, "filename", 128),
    name = text(o, "final_path", 1024),
    serverName = text(m, "server_name", 253),
    share = text(m, "share", 80),
    user = text(o, "user", 104),
    address = asServerAddress(o.address),
    domain = m.domain,
    folder = m.folder;
  if (
    typeof domain !== "string" ||
    typeof folder !== "string" ||
    m.profile !== "freightctl-smb3-encrypted-v1" ||
    !/^[a-z0-9.\-]+$/.test(serverName) ||
    /^[0-9.]+$/.test(serverName) ||
    !/^[A-Za-z0-9._$-]{1,80}$/.test(share) ||
    share.toLowerCase() === "ipc$" ||
    !/^[A-Za-z0-9._-]{0,255}$/.test(domain) ||
    !/^[A-Za-z0-9._-]{1,104}$/.test(user) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    !smbName(filename) ||
    !smbFolder(folder) ||
    name !==
      (folder === "" ? "" : `${folder}/`) + `${deliveryID}-${filename}` ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.visibility !== "hidden-partial-then-rename" ||
    c.overwrite !== "rename-no-replace" ||
    c.duplicates !== "file-names-delivery-id" ||
    c.receipt !== "full-readback"
  )
    bad();
  return {
    protocol: "smb",
    address,
    user,
    directory: "",
    filename,
    final_path: name,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    smb: {
      profile: "freightctl-smb3-encrypted-v1",
      server_name: serverName,
      share,
      domain: domain as string,
      password_reference_sha256: hash(m, "password_reference_sha256"),
      folder: folder as string,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        visibility: "hidden-partial-then-rename",
        overwrite: "rename-no-replace",
        duplicates: "file-names-delivery-id",
        receipt: "full-readback",
      },
    },
  };
}
// An AS4 party, service, action or agreement: one printable token, the
// same pattern the Go profile and PostgreSQL enforce.
function as4Token(o: Record<string, unknown>, k: string): string {
  const v = text(o, k, 255);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,254}$/.test(v)) bad();
  return v;
}
// One AS4 user message per delivery: the message id freightctl minted is the
// "final path", sent to one pinned HTTPS endpoint, from one party to another,
// signed with the pinned sender certificate and answered by a receipt signed
// with the pinned receiver certificate.
function as4Effect(o: Record<string, unknown>): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "as4",
  ]);
  const m = object(o.as4),
    c = object(m.receiver_contract),
    pulled = m.profile === "freightctl-as4-pull-offer-signed-nrr-v1";
  exact(m, [
    ...(pulled ? ["mpc", "puller_certificate_sha256"] : []),
    "profile",
    "server_name",
    "path",
    "ca_sha256",
    "from_party_id",
    "from_role",
    "to_party_id",
    "to_role",
    "agreement",
    "service",
    "service_type",
    "action",
    "payload_mime_type",
    "signer_certificate_sha256",
    "receiver_certificate_sha256",
    "receiver_contract",
  ]);
  // An encrypted push names the partner certificate it is sealed to.
  const encryptedTo =
    c.encrypted_to_certificate_sha256 === undefined
      ? undefined
      : hash(c, "encrypted_to_certificate_sha256");
  exact(c, [
    "schema_version",
    "document_sha256",
    "receipt",
    "duplicates",
    "payload",
    ...(encryptedTo === undefined ? [] : ["encrypted_to_certificate_sha256"]),
  ]);
  if (
    encryptedTo !== undefined &&
    (pulled ||
      encryptedTo === hash(m, "signer_certificate_sha256") ||
      encryptedTo === m.ca_sha256)
  )
    bad();
  const filename = text(o, "filename", 128),
    messageID = text(o, "final_path", 84),
    serverName = pulled ? empty(m, "server_name") : text(m, "server_name", 253),
    path = pulled ? empty(m, "path") : text(m, "path", 256),
    mime = text(m, "payload_mime_type", 127),
    address = pulled ? empty(o, "address") : asServerAddress(o.address),
    from = as4Token(m, "from_party_id"),
    to = as4Token(m, "to_party_id"),
    signer = hash(m, "signer_certificate_sha256"),
    receiver = hash(m, "receiver_certificate_sha256");
  if (pulled) {
    if (
      address !== "" ||
      serverName !== "" ||
      path !== "" ||
      m.ca_sha256 !== ""
    )
      bad();
  } else if (
    m.profile !== "freightctl-as4-push-signed-nrr-v1" ||
    !/^[a-z0-9.:\-]+$/.test(serverName) ||
    !/^\/[A-Za-z0-9/._-]{0,255}$/.test(path) ||
    /(^|\/)\.\.?(\/|$)|\/\/|.\/$/.test(path)
  )
    bad();
  if (
    !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$/.test(
      mime,
    ) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@freightctl\.invalid$/.test(messageID) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    filename.endsWith(".") ||
    from === to ||
    signer === receiver ||
    o.user !== "" ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    (c.receipt !== "signed-nrr-response" &&
      (c.receipt !== "signed-nrr-callback" || pulled)) ||
    c.duplicates !== "duplicate-elimination" ||
    (c.payload !== "octet-stream-exact-bytes" &&
      c.payload !== "gzip-decompressed-exact-bytes")
  )
    bad();
  const pull = pulled
    ? {
        mpc: as4Token(m, "mpc"),
        puller_certificate_sha256: hash(m, "puller_certificate_sha256"),
      }
    : {};
  if (pulled && pull.puller_certificate_sha256 === signer) bad();
  return {
    protocol: "as4",
    address,
    user: "",
    directory: "",
    filename,
    final_path: messageID,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    as4: {
      ...pull,
      profile: pulled
        ? "freightctl-as4-pull-offer-signed-nrr-v1"
        : "freightctl-as4-push-signed-nrr-v1",
      server_name: serverName,
      path,
      ca_sha256: pulled ? "" : hash(m, "ca_sha256"),
      from_party_id: from,
      from_role: as4Token(m, "from_role"),
      to_party_id: to,
      to_role: as4Token(m, "to_role"),
      agreement: as4Token(m, "agreement"),
      service: as4Token(m, "service"),
      service_type: as4Token(m, "service_type"),
      action: as4Token(m, "action"),
      payload_mime_type: mime,
      signer_certificate_sha256: signer,
      receiver_certificate_sha256: receiver,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        receipt:
          c.receipt === "signed-nrr-callback"
            ? "signed-nrr-callback"
            : "signed-nrr-response",
        duplicates: "duplicate-elimination",
        payload:
          c.payload === "gzip-decompressed-exact-bytes"
            ? "gzip-decompressed-exact-bytes"
            : "octet-stream-exact-bytes",
        ...(encryptedTo === undefined
          ? {}
          : { encrypted_to_certificate_sha256: encryptedTo }),
      },
    },
  };
}
// An OFTP code or dataset name: upper-case letters, digits and / - . & ( ),
// the same OFTP String the Go profile and PostgreSQL enforce.
function oftpCode(o: Record<string, unknown>, k: string, max: number): string {
  const v = text(o, k, max);
  if (!/^[A-Z0-9/.&()-]+$/.test(v)) bad();
  return v;
}
// One OFTP2 virtual file per delivery: its dataset name, date and time stamp
// are the "final path", offered by this station to one partner station over
// a pinned TLS 1.3 connection, and answered by an EERP signed with the
// pinned certificate.
function oftp2Effect(o: Record<string, unknown>): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "oftp2",
  ]);
  const m = object(o.oftp2),
    c = object(m.receiver_contract);
  exact(m, [
    "profile",
    "server_name",
    "ca_sha256",
    "station_code",
    "partner_code",
    "station_password_reference_sha256",
    "dataset",
    "date",
    "time",
    "description",
    "cipher_suite",
    "eerp_certificate_sha256",
    "receiver_contract",
  ]);
  // A signed send names the certificate freightctl signs with.
  const signedBy =
    c.signed_by_certificate_sha256 === undefined
      ? undefined
      : hash(c, "signed_by_certificate_sha256");
  // Secure authentication names the certificate this station proves.
  const authenticatedBy =
    c.authenticated_by_certificate_sha256 === undefined
      ? undefined
      : hash(c, "authenticated_by_certificate_sha256");
  if (
    authenticatedBy !== undefined &&
    (authenticatedBy === hash(m, "eerp_certificate_sha256") ||
      authenticatedBy === hash(m, "ca_sha256") ||
      authenticatedBy === c.encrypted_to_certificate_sha256)
  )
    bad();
  // An encrypted send names the partner certificate files are sealed to.
  const encryptedTo =
    c.encrypted_to_certificate_sha256 === undefined
      ? undefined
      : hash(c, "encrypted_to_certificate_sha256");
  exact(c, [
    "schema_version",
    "document_sha256",
    "response",
    "duplicates",
    "payload",
    ...(signedBy === undefined ? [] : ["signed_by_certificate_sha256"]),
    ...(encryptedTo === undefined ? [] : ["encrypted_to_certificate_sha256"]),
    ...(authenticatedBy === undefined
      ? []
      : ["authenticated_by_certificate_sha256"]),
    ...(c.record_format === undefined ? [] : ["record_format"]),
    ...(c.record_length === undefined ? [] : ["record_length"]),
    ...(c.routed_destination_code === undefined
      ? []
      : ["routed_destination_code"]),
  ]);
  const routedTo =
    c.routed_destination_code === undefined
      ? undefined
      : oftpCode(c, "routed_destination_code", 25);
  if (
    routedTo !== undefined &&
    (routedTo === m.station_code || routedTo === m.partner_code)
  )
    bad();
  const recordFormat = c.record_format;
  const recordLength = c.record_length;
  if (
    recordFormat !== undefined &&
    (!(recordFormat === "T" || recordFormat === "F" || recordFormat === "V") ||
      c.payload !== "unstructured-exact-octets" ||
      c.signed_by_certificate_sha256 !== undefined ||
      c.encrypted_to_certificate_sha256 !== undefined)
  )
    bad();
  if (
    (recordFormat === "F" || recordFormat === "V") !==
      (recordLength !== undefined) ||
    (recordLength !== undefined &&
      (typeof recordLength !== "number" ||
        !Number.isInteger(recordLength) ||
        recordLength < 1 ||
        recordLength > 65535))
  )
    bad();
  if (
    signedBy !== undefined &&
    (signedBy === hash(m, "eerp_certificate_sha256") ||
      signedBy === hash(m, "ca_sha256"))
  )
    bad();
  if (
    encryptedTo !== undefined &&
    (encryptedTo === hash(m, "ca_sha256") ||
      encryptedTo === signedBy ||
      (m.cipher_suite !== 4 && m.cipher_suite !== 6))
  )
    bad();
  const filename = text(o, "filename", 128),
    address = asServerAddress(o.address),
    serverName = text(m, "server_name", 253),
    station = oftpCode(m, "station_code", 25),
    partner = oftpCode(m, "partner_code", 25),
    dataset = oftpCode(m, "dataset", 26),
    date = text(m, "date", 8),
    time = text(m, "time", 10),
    description = m.description,
    suite = m.cipher_suite,
    ca = hash(m, "ca_sha256"),
    eerp = hash(m, "eerp_certificate_sha256");
  if (
    m.profile !== "freightctl-oftp2-send-tls-v1" ||
    !/^[a-z0-9.:\-]+$/.test(serverName) ||
    !/^[0-9]{8}$/.test(date) ||
    !/^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$/.test(time) ||
    o.final_path !== `${dataset}|${date}|${time}` ||
    typeof description !== "string" ||
    !/^[ -~]{0,64}$/.test(description) ||
    (suite !== 3 && suite !== 4 && suite !== 5 && suite !== 6) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    filename.endsWith(".") ||
    station === partner ||
    ca === eerp ||
    o.user !== "" ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.response !== "signed-eerp" ||
    c.duplicates !== "virtual-file-identity" ||
    (c.payload !== "unstructured-exact-octets" &&
      c.payload !== "cms-zlib-decompressed-exact-octets")
  )
    bad();
  const day = new Date(
    `${date.slice(0, 4)}-${date.slice(4, 6)}-${date.slice(6)}T00:00:00Z`,
  );
  if (
    Number.isNaN(day.getTime()) ||
    day.toISOString().slice(0, 10).replaceAll("-", "") !== date
  )
    bad();
  return {
    protocol: "oftp2",
    address,
    user: "",
    directory: "",
    filename,
    final_path: `${dataset}|${date}|${time}`,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    oftp2: {
      profile: "freightctl-oftp2-send-tls-v1",
      server_name: serverName,
      ca_sha256: ca,
      station_code: station,
      partner_code: partner,
      station_password_reference_sha256: hash(
        m,
        "station_password_reference_sha256",
      ),
      dataset,
      date,
      time,
      description,
      cipher_suite: suite,
      eerp_certificate_sha256: eerp,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        response: "signed-eerp",
        duplicates: "virtual-file-identity",
        payload:
          c.payload === "cms-zlib-decompressed-exact-octets"
            ? "cms-zlib-decompressed-exact-octets"
            : "unstructured-exact-octets",
        ...(authenticatedBy === undefined
          ? {}
          : { authenticated_by_certificate_sha256: authenticatedBy }),
        ...(recordFormat === undefined
          ? {}
          : { record_format: recordFormat as "T" | "F" | "V" }),
        ...(recordLength === undefined
          ? {}
          : { record_length: recordLength as number }),
        ...(routedTo === undefined
          ? {}
          : { routed_destination_code: routedTo }),
        ...(encryptedTo === undefined
          ? {}
          : { encrypted_to_certificate_sha256: encryptedTo }),
        ...(signedBy === undefined
          ? {}
          : { signed_by_certificate_sha256: signedBy }),
      },
    },
  };
}
function pesitID(o: Record<string, unknown>, k: string): string {
  const v = text(o, k, 24);
  if (!/^[!-~]([ -~]{0,22}[!-~])?$/.test(v)) bad();
  return v;
}
function wholeNumber(
  o: Record<string, unknown>,
  k: string,
  min: number,
  max: number,
): number {
  const v = o[k];
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max)
    bad();
  return v as number;
}
function pesitEffect(o: Record<string, unknown>): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "pesit",
  ]);
  const m = object(o.pesit),
    c = object(m.receiver_contract);
  exact(m, [
    "profile",
    "server_name",
    "ca_sha256",
    "requester_id",
    "server_id",
    "password_reference_sha256",
    "file_name",
    "file_type",
    "record_length",
    "transfer_id",
    "created",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "confirmation",
    "duplicates",
    "payload",
  ]);
  const filename = text(o, "filename", 128),
    address = asServerAddress(o.address),
    serverName = text(m, "server_name", 253),
    requester = pesitID(m, "requester_id"),
    server = pesitID(m, "server_id"),
    fileName = text(m, "file_name", 76),
    fileType = wholeNumber(m, "file_type", 0, 65535),
    recordLength = wholeNumber(m, "record_length", 1, 65527),
    transfer = wholeNumber(m, "transfer_id", 1, 16777215),
    created = text(m, "created", 12);
  if (
    m.profile !== "freightctl-pesit-send-tls-v1" ||
    !/^[a-z0-9.:\-]+$/.test(serverName) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/.test(
      fileName,
    ) ||
    !/^[0-9]{6}([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]$/.test(created) ||
    o.final_path !== `${fileName}|${transfer}|${created}` ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    filename.endsWith(".") ||
    requester === server ||
    o.user !== "" ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.confirmation !== "ack-trans-end-counts" ||
    c.duplicates !== "resend-same-name-same-bytes" ||
    c.payload !== "binary-exact-octets"
  )
    bad();
  return {
    protocol: "pesit",
    address,
    user: "",
    directory: "",
    filename,
    final_path: `${fileName}|${transfer}|${created}`,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    pesit: {
      profile: "freightctl-pesit-send-tls-v1",
      server_name: serverName,
      ca_sha256: hash(m, "ca_sha256"),
      requester_id: requester,
      server_id: server,
      password_reference_sha256: hash(m, "password_reference_sha256"),
      file_name: fileName,
      file_type: fileType,
      record_length: recordLength,
      transfer_id: transfer,
      created,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        confirmation: "ack-trans-end-counts",
        duplicates: "resend-same-name-same-bytes",
        payload: "binary-exact-octets",
      },
    },
  };
}
// A DNS server name (never an address), as a TLS identity.
function dnsName(o: Record<string, unknown>, k: string): string {
  const v = text(o, k, 253);
  if (
    !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(
      v,
    ) ||
    /^[0-9.]+$/.test(v)
  )
    bad();
  return v;
}
function graphDriveEffect(
  o: Record<string, unknown>,
  deliveryID: string,
): DispatchEffect {
  exact(o, [
    "protocol",
    "address",
    "user",
    "directory",
    "filename",
    "final_path",
    "host_fingerprint",
    "key_fingerprint",
    "key_reference_sha256",
    "recipient_fingerprint",
    "graph_drive",
  ]);
  const g = object(o.graph_drive),
    c = object(g.receiver_contract);
  exact(g, [
    "profile",
    "server_name",
    "token_address",
    "token_server_name",
    "content_address",
    "content_server_name",
    "ca_sha256",
    "ca_reference_sha256",
    "credential_reference_sha256",
    "credential_sha256",
    "tenant_id",
    "client_id",
    "drive_id",
    "folder",
    "receiver_contract",
  ]);
  exact(c, [
    "schema_version",
    "document_sha256",
    "visibility",
    "overwrite",
    "duplicates",
    "receipt",
  ]);
  const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    filename = text(o, "filename", 128),
    name = text(o, "final_path", 1024),
    address = asServerAddress(o.address),
    tokenAddress = asServerAddress(g.token_address),
    contentAddress = asServerAddress(g.content_address),
    tenant = text(g, "tenant_id", 36),
    client = text(g, "client_id", 36),
    drive = text(g, "drive_id", 128),
    folder = text(g, "folder", 400),
    user = text(o, "user", 36);
  if (
    g.profile !== "freightctl-msgraph-drive-upload-v1" ||
    !guid.test(tenant) ||
    !guid.test(client) ||
    user !== client ||
    !/^[A-Za-z0-9!_-]{1,128}$/.test(drive) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename) ||
    !s3Key(folder) ||
    name !== `${folder}/${deliveryID}-${filename}` ||
    o.directory !== "" ||
    o.host_fingerprint !== "" ||
    o.key_fingerprint !== "" ||
    o.key_reference_sha256 !== "" ||
    o.recipient_fingerprint !== "" ||
    c.schema_version !== 1 ||
    c.visibility !== "deferred-commit-session" ||
    c.overwrite !== "conflict-fail" ||
    c.duplicates !== "item-names-delivery-id" ||
    c.receipt !== "quickxor-and-full-readback"
  )
    bad();
  return {
    protocol: "msgraph-drive",
    address,
    user,
    directory: "",
    filename,
    final_path: name,
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    graph_drive: {
      profile: "freightctl-msgraph-drive-upload-v1",
      server_name: dnsName(g, "server_name"),
      token_address: tokenAddress,
      token_server_name: dnsName(g, "token_server_name"),
      content_address: contentAddress,
      content_server_name: dnsName(g, "content_server_name"),
      ca_sha256: hash(g, "ca_sha256"),
      ca_reference_sha256: hash(g, "ca_reference_sha256"),
      credential_reference_sha256: hash(g, "credential_reference_sha256"),
      credential_sha256: hash(g, "credential_sha256"),
      tenant_id: tenant,
      client_id: client,
      drive_id: drive,
      folder,
      receiver_contract: {
        schema_version: 1,
        document_sha256: hash(c, "document_sha256"),
        visibility: "deferred-commit-session",
        overwrite: "conflict-fail",
        duplicates: "item-names-delivery-id",
        receipt: "quickxor-and-full-readback",
      },
    },
  };
}
// The protocols beside SFTP and FTPS that a registered connection can send over.
const receivers = {
  webdav: "dav",
  "nats-jetstream": "jetstream",
  s3: "s3",
  "azure-blob": "azure_blob",
  gcs: "gcs",
  smb: "smb",
  "msgraph-drive": "graph_drive",
} as const;
export type ReceiverProtocol = keyof typeof receivers;
export const isReceiverProtocol = (v: unknown): v is ReceiverProtocol =>
  typeof v === "string" && Object.hasOwn(receivers, v);
/**
 * What any delivery over a registered connection does, before there is one: its
 * ID, and in a list of connections its filename, are only marked.
 */
export function asReceiverEffect(v: unknown): DispatchEffect {
  const marks: [string, string][] = [
    ["<delivery UUID>", "00000000-0000-4000-8000-000000000000"],
    ["<filename>", "0-filename-0"],
  ];
  const swap = (x: unknown, to: 0 | 1) =>
    JSON.parse(marks.reduce((s, m) => s.replaceAll(m[1 - to]!, m[to]!), JSON.stringify(x))) as unknown;
  const o = object(v);
  if (!isReceiverProtocol(o.protocol) || o.workflow_binding !== undefined) bad();
  return swap(effect(swap(o, 1), marks[0]![1]), 0) as DispatchEffect;
}
function effect(v: unknown, deliveryID: string): DispatchEffect {
  const o = object(v);
  if (o.workflow_binding !== undefined && isReceiverProtocol(o.protocol)) {
    // In the order in which the server writes it, so that the digest is the same.
    const { workflow_binding: binding, ...rest } = o;
    const own = receivers[o.protocol];
    const { [own]: receiver, ...base } = effect(rest, deliveryID);
    return { ...base, workflow_binding: asWorkflowBinding(binding), [own]: receiver };
  }
  if (o.protocol === "msgraph-drive") return graphDriveEffect(o, deliveryID);
  if (o.graph_drive !== undefined) bad();
  if (o.protocol === "pesit") return pesitEffect(o);
  if (o.pesit !== undefined) bad();
  if (o.protocol === "oftp2") return oftp2Effect(o);
  if (o.oftp2 !== undefined) bad();
  if (o.protocol === "as4") return as4Effect(o);
  if (o.as4 !== undefined) bad();
  if (o.protocol === "smb") return smbEffect(o, deliveryID);
  if (o.smb !== undefined) bad();
  if (o.protocol === "gcs") return gcsEffect(o, deliveryID);
  if (o.gcs !== undefined) bad();
  if (o.protocol === "azure-blob") return azureBlobEffect(o, deliveryID);
  if (o.azure_blob !== undefined) bad();
  if (o.protocol === "s3") return s3Effect(o, deliveryID);
  if (o.s3 !== undefined) bad();
  if (o.protocol === "as3-ftps") return as3Effect(o, deliveryID);
  if (o.as3 !== undefined) bad();
  if (o.protocol === "as1-smtps") return as1Effect(o, deliveryID);
  if (o.as1 !== undefined) bad();
  if (o.protocol === "nats-jetstream") return jetstreamEffect(o, deliveryID);
  if (o.jetstream !== undefined) bad();
  if (o.protocol === "as2") return as2Effect(o);
  if (o.as2 !== undefined) bad();
  if (o.protocol === "webdav") return davEffect(o, deliveryID);
  if (o.dav !== undefined) bad();
  if (o.protocol === "ftps") return ftpsEffect(o, deliveryID);
  if (o.ftps !== undefined) bad();
  const base = asTestEffect(v),
    final = text(o, "final_path", 1280);
  if (
    o.protocol !== "sftp" ||
    !/^\/[\s\S]*$/.test(base.directory) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(base.filename) ||
    final !==
      (base.directory === "/" ? "" : base.directory) +
        "/" +
        deliveryID +
        "-" +
        base.filename
  )
    bad();
  let workflow: WorkflowBinding | undefined;
  if (o.workflow_binding !== undefined) {
    workflow = asWorkflowBinding(o.workflow_binding);
  }
  return {
    protocol: "sftp",
    address: base.address,
    user: base.user,
    directory: base.directory,
    filename: base.filename,
    final_path: final,
    host_fingerprint: base.host_fingerprint,
    key_fingerprint: base.key_fingerprint,
    key_reference_sha256: hash(o, "key_reference_sha256"),
    ...(base.encryption ? { encryption: base.encryption } : {}),
    recipient_fingerprint: base.recipient_fingerprint,
    ...(workflow ? { workflow_binding: workflow } : {}),
  };
}
export function dispatchHash(d: DispatchDefinition): string {
  const b = new TextEncoder().encode(
    JSON.stringify(d).replace(
      /[<>&\u2028\u2029]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
    ),
  );
  try {
    return digestBytes(b);
  } finally {
    b.fill(0);
  }
}
export function asDispatchDefinition(v: unknown): DispatchDefinition {
  const o = object(v),
    policy = binding(o.policy),
    deliveryID = id(o, "delivery_id"),
    author = id(o, "author_id"),
    reviewer = id(o, "reviewer_id"),
    schema = o.schema_version,
    fx = effect(o.effect, deliveryID);
  if (schema === 3 || schema === 4)
    exact(o, [
      "schema_version",
      "author_id",
      "authority_revision",
      "reviewer_id",
      "reviewer_authority_revision",
      "policy",
      "delivery_id",
      "delivery_revision",
      "delivery_hash",
      "source",
      "storage_id",
      "namespace_root",
      "effect",
      "attempt_limit",
    ]);
  if (
    (schema !== 1 &&
      schema !== 2 &&
      schema !== 3 &&
      schema !== 4 &&
      schema !== 5 &&
      schema !== 6 &&
      schema !== 7 &&
      schema !== 8 &&
      schema !== 9 &&
      schema !== 10 &&
      schema !== 11 &&
      schema !== 12 &&
      schema !== 13 &&
      schema !== 14 &&
      schema !== 15) ||
    (schema === 15) !== (fx.protocol === "msgraph-drive") ||
    (schema === 14) !== (fx.protocol === "pesit") ||
    (schema === 13) !== (fx.protocol === "oftp2") ||
    (schema === 12) !== (fx.protocol === "as4") ||
    (schema === 11) !== (fx.protocol === "smb") ||
    (schema === 10) !== (fx.protocol === "gcs") ||
    (schema === 9) !== (fx.protocol === "azure-blob") ||
    (schema === 8) !== (fx.protocol === "s3") ||
    (schema === 7) !== (fx.protocol === "as3-ftps") ||
    (schema === 6) !== (fx.protocol === "as1-smtps") ||
    (schema === 5) !== (fx.protocol === "nats-jetstream") ||
    (schema === 2) !== (fx.protocol === "ftps") ||
    (schema === 3) !== (fx.protocol === "webdav") ||
    (schema === 4) !== (fx.protocol === "as2") ||
    o.namespace_root !== "/" ||
    (o.attempt_limit !== maxDeliveryAttempts &&
      o.attempt_limit !== earlierAttemptLimit) ||
    policy.mode !== "independent" ||
    policy.revision < 1 ||
    author === reviewer
  )
    bad();
  return {
    schema_version: schema,
    author_id: author,
    authority_revision: num(o, "authority_revision"),
    reviewer_id: reviewer,
    reviewer_authority_revision: num(o, "reviewer_authority_revision"),
    policy,
    delivery_id: deliveryID,
    delivery_revision: num(o, "delivery_revision"),
    delivery_hash: hash(o, "delivery_hash"),
    source: source(o.source),
    storage_id: id(o, "storage_id"),
    namespace_root: "/",
    effect: fx,
    attempt_limit: o.attempt_limit as number,
  };
}
export function asDispatchView(v: unknown, expected: string): DispatchView {
  const o = object(v),
    deliveryID = id(o, "id"),
    state = text(o, "state", 16),
    attempts = num(o, "attempts", 0),
    policy = binding(o.policy),
    current = binding(o.current_policy);
  if (
    deliveryID !== expected ||
    ![
      "draft",
      "queued",
      "staging",
      "publishing",
      "retry",
      "ambiguous",
      "blocked",
      "cancelled",
      "succeeded",
    ].includes(state) ||
    attempts > maxDeliveryAttempts ||
    typeof o.current_approval !== "boolean" ||
    typeof o.reviewable !== "boolean" ||
    typeof o.held_after_restore !== "boolean" ||
    (o.held_after_restore && state !== "blocked") ||
    (o.current_approval && !same(policy, current)) ||
    (o.reviewable &&
      (!["draft", "queued"].includes(state) ||
        attempts !== 0 ||
        policy.mode !== "independent" ||
        !same(policy, current)))
  )
    bad();
  return {
    id: deliveryID,
    definition_hash: hash(o, "definition_hash"),
    state,
    revision: num(o, "revision"),
    attempts,
    ...asDeliveryProgress(o, state),
    policy,
    current_policy: current,
    current_approval: o.current_approval,
    reviewable: o.reviewable,
    source: source(o.source),
    effect: effect(o.effect, deliveryID),
    held_after_restore: o.held_after_restore as boolean,
  };
}
export function asDispatchPreview(
  v: unknown,
  actor: string,
  authority: number,
  x: DispatchSelection,
  view: DispatchView,
): DispatchPreview {
  const o = object(v),
    d = asDispatchDefinition(o.definition),
    h = hash(o, "definition_hash");
  if (
    dispatchHash(d) !== h ||
    d.author_id !== actor ||
    d.authority_revision !== authority ||
    d.delivery_id !== x.delivery_id ||
    d.delivery_hash !== x.definition_hash ||
    d.delivery_revision !== x.expected_revision ||
    d.reviewer_id !== x.reviewer_id ||
    d.delivery_id !== view.id ||
    !same(d.source, view.source) ||
    !same(d.effect, view.effect) ||
    !same(d.policy, view.policy) ||
    o.external_contact !== false ||
    o.grants_file_access !== false
  )
    bad();
  return {
    definition: d,
    definition_hash: h,
    external_contact: false,
    grants_file_access: false,
  };
}
export function asDispatchSummary(v: unknown, actor: string): DispatchSummary {
  const o = object(v),
    author = id(o, "author_id"),
    reviewer = id(o, "reviewer_id"),
    state = text(o, "state", 16),
    revision = num(o, "revision"),
    created = text(o, "created_at", 64);
  if (
    author === reviewer ||
    ![author, reviewer].includes(actor) ||
    !["pending", "approved", "rejected", "withdrawn"].includes(state) ||
    !/^\d{4}-\d\d-\d\dT.*Z$/.test(created) ||
    !Number.isFinite(Date.parse(created)) ||
    (state === "pending"
      ? revision !== 1
      : state === "withdrawn"
        ? ![2, 3].includes(revision)
        : revision !== 2)
  )
    bad();
  return {
    id: id(o, "id"),
    author_id: author,
    reviewer_id: reviewer,
    delivery_id: id(o, "delivery_id"),
    definition_hash: hash(o, "definition_hash"),
    state: state as DispatchSummary["state"],
    revision,
    created_at: created,
    changed_event_id: id(o, "changed_event_id"),
  };
}
export function asDispatchReview(
  v: unknown,
  actor: string,
  expected: DispatchSummary,
): DispatchReview {
  const o = object(v),
    r = asDispatchSummary(o, actor),
    d = asDispatchDefinition(o.definition);
  if (
    r.id !== expected.id ||
    r.definition_hash !== expected.definition_hash ||
    d.delivery_id !== r.delivery_id ||
    d.author_id !== r.author_id ||
    d.reviewer_id !== r.reviewer_id ||
    dispatchHash(d) !== r.definition_hash
  )
    bad();
  return { ...r, definition: d };
}
export const deliveryStates = [
  "draft",
  "queued",
  "staging",
  "publishing",
  "retry",
  "ambiguous",
  "blocked",
  "cancelled",
  "succeeded",
];
// asDeliveryPage decodes one page of the caller's own deliveries strictly:
// at most the limit asked for, each ID once and in ID order after `after`,
// and a known state. next, when set, is at or past the last row (the
// server may leave out a row whose source is no longer readable after
// choosing next) and never the page's own starting point.
export function asDeliveryPage(
  v: unknown,
  after: string,
  limit: number,
  state = "",
): DeliveryPage {
  // A filter the server did not apply is refused, not shown as if it had.
  if (state !== "" && !deliveryStates.includes(state)) bad();
  const filter = state;
  const o = object(v);
  if (
    !Array.isArray(o.deliveries) ||
    o.deliveries.length > limit ||
    typeof o.blocked_by_access_change !== "boolean"
  )
    bad();
  const deliveries = (o.deliveries as unknown[]).map((v) => {
    const d = object(v);
    // Exactly these fields: a row that carried the stored definition (which
    // names the server's key files) is refused, not quietly ignored.
    if (
      Object.keys(d)
        .filter((k) => k !== "next_at")
        .sort()
        .join(",") !==
      "attempts,changed_at,definition_hash,effect,held_after_restore,id,reason,revision,source,state"
    )
      bad();
    // Held only while blocked, and said in exactly a boolean.
    if (
      typeof d.held_after_restore !== "boolean" ||
      (d.held_after_restore && d.state !== "blocked")
    )
      bad();
    const deliveryID = id(d, "id"),
      state = text(d, "state", 16),
      attempts = num(d, "attempts", 0),
      changed = text(d, "changed_at", 64);
    if (
      !deliveryStates.includes(state) ||
      (filter !== "" && state !== filter) ||
      attempts > maxDeliveryAttempts ||
      !Number.isFinite(Date.parse(changed))
    )
      bad();
    return {
      id: deliveryID,
      definition_hash: hash(d, "definition_hash"),
      state,
      revision: num(d, "revision"),
      attempts,
      ...asDeliveryProgress(d, state),
      changed_at: changed,
      source: source(d.source),
      effect: effect(d.effect, deliveryID),
      held_after_restore: d.held_after_restore as boolean,
    };
  });
  let previous = after;
  for (const d of deliveries) {
    if (previous && d.id <= previous) bad();
    previous = d.id;
  }
  const next = o.next === undefined ? undefined : id(o, "next");
  if (next !== undefined && (next < previous || next === after)) bad();
  return {
    deliveries,
    ...(next ? { next } : {}),
    blocked_by_access_change: o.blocked_by_access_change,
  };
}
export function asDispatchPage(
  v: unknown,
  actor: string,
): { reviews: DispatchSummary[]; next?: string } {
  const o = object(v);
  if (!Array.isArray(o.reviews) || o.reviews.length > 100) bad();
  const reviews = (o.reviews as unknown[]).map((v) =>
    asDispatchSummary(v, actor),
  );
  if (new Set(reviews.map((v) => v.id)).size !== reviews.length) bad();
  return { reviews, ...(o.next ? { next: id(o, "next") } : {}) };
}
export function asDispatchResult(
  v: unknown,
  actor: string,
  expected: {
    hash: string;
    id?: string;
    delivery: string;
    state: string;
    revision: number;
  },
): DispatchSummary {
  const o = object(object(v).resource);
  if (o.kind !== "outbound_dispatch_review") bad();
  const r = asDispatchSummary(o.review, actor);
  if (
    r.definition_hash !== expected.hash ||
    (expected.id && r.id !== expected.id) ||
    r.delivery_id !== expected.delivery ||
    r.state !== expected.state ||
    r.revision !== expected.revision
  )
    bad();
  return r;
}
export function asDispatchPolicyResult(
  v: unknown,
  expected: DispatchPolicy,
  actor: string,
): DispatchPolicy {
  const o = object(object(v).resource);
  if (o.kind !== "outbound_dispatch_policy") bad();
  const p = asDispatchPolicy(o.policy);
  if (
    p.revision !== expected.revision + 1 ||
    p.mode !== expected.mode ||
    p.author_id !== actor
  )
    bad();
  return p;
}

// A message a PeSIT partner sent about a delivered file, such as its
// end-to-end acknowledgement. The text is the partner's own words:
// untrusted, shown as plain text and never acted on.
export interface PeSITAcknowledgement {
  requester_id: string;
  server_id: string;
  file_name: string;
  file_type: number;
  transfer_id: number;
  created: string;
  text_sha256: string;
  text_bytes: number;
  text: string;
  text_truncated: boolean;
}
export function asPeSITAcknowledgements(v: unknown): PeSITAcknowledgement[] {
  const o = object(v);
  exact(o, ["acknowledgements"]);
  if (!Array.isArray(o.acknowledgements) || o.acknowledgements.length > 32)
    bad();
  return (o.acknowledgements as unknown[]).map((x) => {
    const a = object(x);
    exact(a, [
      "profile",
      "requester_id",
      "server_id",
      "file_name",
      "file_type",
      "transfer_id",
      "created",
      "text_sha256",
      "text_bytes",
      "text",
      "text_truncated",
      "authority_revision",
    ]);
    const shown = a.text;
    if (
      a.profile !== "freightctl-pesit-message-tls-v1" ||
      typeof shown !== "string" ||
      shown.length > 2048 ||
      /[^ -~]/.test(shown) ||
      typeof a.text_truncated !== "boolean" ||
      (a.created !== "" && !/^[0-9]{12}$/.test(String(a.created)))
    )
      bad();
    const fileType = num(a, "file_type", 0),
      transfer = num(a, "transfer_id", 0),
      bytes = num(a, "text_bytes", 0);
    if (fileType > 65535 || transfer > 16777215 || bytes > 65536) bad();
    num(a, "authority_revision", 1);
    const name = String(a.file_name);
    if (
      typeof a.file_name !== "string" ||
      name.length > 76 ||
      /[^ -~]/.test(name)
    )
      bad();
    return {
      requester_id: text(a, "requester_id", 24),
      server_id: text(a, "server_id", 24),
      file_name: name,
      file_type: fileType,
      transfer_id: transfer,
      created: String(a.created),
      text_sha256: hash(a, "text_sha256"),
      text_bytes: bytes,
      text: shown,
      text_truncated: a.text_truncated,
    };
  });
}

// A delivery that can be cancelled, as delivery-cancel allows: one not yet
// delivered (draft, queued, retrying or staging), like a parcel still at
// the depot, or one whose last attempt is uncertain (ambiguous), whose
// record cancelling ends without undoing what the receiver may hold. One
// being published right now, or that ended, cannot be cancelled.
export function cancellableDelivery(v: DispatchView): boolean {
  return (
    ["draft", "queued", "retry", "staging", "ambiguous"].includes(v.state) ||
    releasableDelivery(v)
  );
}

// A delivery restore-hold stopped after a restore from backup goes back to
// the queue only when its owner releases it.
export function releasableDelivery(v: DispatchView): boolean {
  return v.state === "blocked" && v.held_after_restore === true;
}

// A draft can be queued for a worker, as delivery-approve does.
export function queueableDelivery(v: DispatchView): boolean {
  return v.state === "draft";
}

// Offer the decision only for an uncertain AS2 send with a bound duplicate
// contract. The server still checks the exact observation, cutoff, prior
// replay, current authority and dispatch approval before queuing it.
export function retryableAS2Delivery(v: DispatchView): boolean {
  return v.state === "ambiguous" && v.attempts < maxDeliveryAttempts &&
    v.effect.protocol === "as2" && !!v.effect.as2?.receiver_contract;
}

// The answer to POST .../outbound-deliveries/{id}/{approve,cancel,release,retry}: only
// the delivery's state and revision after it, never its definition.
export interface DeliveryChanged {
  id: string;
  state: "queued" | "cancelled" | "retry";
  revision: number;
  replayed: boolean;
}

// Decodes one decision on exactly that delivery from exactly
// the revision the page showed: the answer must name it in the expected
// state at the next revision, and nothing else.
export function asDeliveryChanged(
  v: unknown,
  expected: string,
  from: number,
  state: DeliveryChanged["state"],
): DeliveryChanged {
  const o = object(v);
  if (
    Object.keys(o).sort().join(",") !== "id,replayed,revision,state" ||
    id(o, "id") !== expected ||
    o.state !== state ||
    num(o, "revision") !== from + 1 ||
    typeof o.replayed !== "boolean"
  )
    bad();
  return { id: expected, state, revision: from + 1, replayed: o.replayed as boolean };
}
