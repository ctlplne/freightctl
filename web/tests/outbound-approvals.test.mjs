import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { build } from "esbuild";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createHash } from "node:crypto";
const result = await build({
  entryPoints: ["src/outbound-approvals-types.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const {
  cancellableDelivery: cancellableDeliveryOf,
  queueableDelivery: queueableDeliveryOf,
  retryableAS2Delivery: retryableAS2DeliveryOf,
  releasableDelivery: releasableDeliveryOf,
  asDeliveryChanged: asDeliveryChangedOf,
  asDeliveryPage,
  asDispatchPreview,
  asDispatchView,
  asDispatchReview,
  asDispatchDefinition,
  asDispatchPage,
  asPeSITAcknowledgements,
  asDispatchResult,
  dispatchHash,
} = await import(
  "data:text/javascript;base64," +
    Buffer.from(result.outputFiles[0].contents).toString("base64")
);
const ui = await build({
  entryPoints: ["src/outbound-approvals.tsx"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const { DispatchDetails, PeSITAcknowledgements } = await import(
  "data:text/javascript;base64," +
    Buffer.from(ui.outputFiles[0].contents).toString("base64")
);
const fixture = JSON.parse(
    await readFile(
      new URL("fixtures/outbound-dispatch.json", import.meta.url),
      "utf8",
    ),
  ),
  fresh = (name = "workflow") => structuredClone(fixture[name]),
  owner = fixture.direct.summary.author_id,
  reviewer = fixture.direct.summary.reviewer_id,
  other = "000000ff-1111-4111-8111-111111111111";
// Public-input templates retain fixed expected canonical hashes. Construct the
// actual wire metadata independently of Go, without storing derived values six
// times or introducing any exception to the secret scanner.
let derivedReferences = 0;
for (const value of Object.values(fixture)) {
  if (value.public_reference_input === undefined) continue;
  assert.equal(
    value.public_reference_input,
    "/synthetic/receiver-password-reference",
  );
  const fingerprint = createHash("sha256")
    .update(value.public_reference_input)
    .digest("hex");
  for (const section of ["preview", "review", "view"]) {
    const body =
      section === "view" ? value[section] : value[section].definition;
    assert.equal(body.effect.ftps.password_reference_sha256, null);
    body.effect.ftps.password_reference_sha256 = fingerprint;
    derivedReferences++;
  }
}
assert.equal(derivedReferences, 18);
const preview = (f) =>
  asDispatchPreview(
    f.preview,
    owner,
    1,
    f.selection,
    asDispatchView(f.view, f.view.id),
  );
test("AS2 review binds the prepared wire effect and renders the signed receipt limit", () => {
  const f = fresh("direct");
  const d = f.preview.definition;
  const prepared = "000000a4-1111-4111-8111-111111111111";
  d.schema_version = 4;
  d.effect = {
    protocol: "as2",
    address: "127.0.0.1:9443",
    user: "",
    directory: "",
    filename: "",
    final_path: "/as2/inbox",
    host_fingerprint: "",
    key_fingerprint: "",
    key_reference_sha256: "",
    recipient_fingerprint: "",
    as2: {
      profile: "freightctl-as2-https-sync-mdn-v1",
      message: {
        prepared_id: prepared,
        preparation_sha256: "1".repeat(64),
        message_id: `<${prepared}@freightctl.invalid>`,
        date: "Thu, 19 Nov 2026 00:00:00 GMT",
        signed_entity_sha256: "2".repeat(64),
        envelope_sha256: "3".repeat(64),
        envelope_size_bytes: 3511,
      },
      as2_from: "freightctl-sender",
      as2_to: "stock-receiver",
      server_name: "peer.example",
      ca_sha256: "4".repeat(64),
      ca_reference_sha256: "5".repeat(64),
      signer_certificate_sha256: "6".repeat(64),
      recipient_certificate_sha256: "7".repeat(64),
      receipt_signer_certificate_sha256: "8".repeat(64),
      receipt_signer_reference_sha256: "9".repeat(64),
    },
  };
  f.view.effect = structuredClone(d.effect);
  f.preview.definition_hash =
    "3d05b7f6480df8a376a4fa5b9ff842e8c96b87557654c60884e892782f2f77f0";
  const decoded = preview(f).definition;
  assert.equal(dispatchHash(decoded), f.preview.definition_hash);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: decoded }),
  );
  for (const expected of [
    "AS2 over HTTPS",
    "/as2/inbox",
    prepared,
    d.effect.as2.message.date,
    d.effect.as2.message.envelope_sha256,
    d.effect.as2.receipt_signer_certificate_sha256,
    "Receiver persistence and business acceptance remain unknown.",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("No recipient encryption"));
  const enveloped = structuredClone(f);
  const cmsProfile = "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1";
  enveloped.preview.definition.effect.as2.message.envelope_profile = cmsProfile;
  enveloped.view.effect = structuredClone(enveloped.preview.definition.effect);
  enveloped.preview.definition_hash = dispatchHash(
    enveloped.preview.definition,
  );
  const envelopedDefinition = preview(enveloped).definition;
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: envelopedDefinition }),
    ).includes("CMS EnvelopedData with AES-256-CBC"),
  );
  const altered = structuredClone(envelopedDefinition);
  altered.effect.as2.message.envelope_profile = "legacy-encryption";
  assert.throws(() => asDispatchDefinition(altered));
  delete enveloped.preview.definition.effect.as2.message.envelope_profile;
  enveloped.preview.definition_hash = dispatchHash(
    enveloped.preview.definition,
  );
  assert.throws(() => preview(enveloped));
  for (const mutate of [
    (copy) => (copy.schema_version = 3),
    (copy) => (copy.effect.dav = {}),
    (copy) => (copy.effect.final_path = "/as2/../different"),
    (copy) => (copy.effect.as2.message.date = "later"),
    (copy) => (copy.effect.as2.message.message_id = "<another@peer>"),
    (copy) =>
      (copy.effect.as2.receipt_signer_certificate_reference = "/private/path"),
  ]) {
    const copy = structuredClone(d);
    mutate(copy);
    assert.throws(() => asDispatchDefinition(copy));
  }
  const async = structuredClone(f);
  const route = "https://callback.example:8443/as2/mdn";
  const asyncEffect = async.preview.definition.effect.as2;
  asyncEffect.profile = "freightctl-as2-https-async-mdn-v1";
  asyncEffect.receipt_delivery_option = route;
  async.view.effect = structuredClone(async.preview.definition.effect);
  async.preview.definition_hash = dispatchHash(async.preview.definition);
  const asyncDefinition = preview(async).definition;
  assert.equal(dispatchHash(asyncDefinition), async.preview.definition_hash);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asyncDefinition }),
    ).includes(route),
  );
  for (const invalid of [
    undefined,
    "http://callback.example/as2/mdn",
    "https://user@callback.example/as2/mdn",
    "https://callback.example:65536/as2/mdn",
    "https://callback.example/as2/mdn?token=unexpected",
    "https://callback.example/other",
  ]) {
    const copy = structuredClone(asyncDefinition);
    copy.effect.as2.receipt_delivery_option = invalid;
    assert.throws(() => asDispatchDefinition(copy));
  }
  const malformedSync = structuredClone(d);
  malformedSync.effect.as2.receipt_delivery_option = route;
  assert.throws(() => asDispatchDefinition(malformedSync));
  const rotated = structuredClone(async);
  const rollover = {
    successor_certificate_sha256: "a".repeat(64),
    successor_reference_sha256: "b".repeat(64),
    accept_from: "2026-11-19T00:00:00Z",
    previous_verify_until: "2026-11-20T00:00:00Z",
  };
  rotated.preview.definition.effect.as2.receipt_signer_rollover = rollover;
  rotated.view.effect = structuredClone(rotated.preview.definition.effect);
  rotated.preview.definition_hash = dispatchHash(rotated.preview.definition);
  const rolledDefinition = preview(rotated).definition;
  const rolloverReview = renderToStaticMarkup(
    createElement(DispatchDetails, { d: rolledDefinition }),
  );
  for (const accepted of [
    rollover.successor_certificate_sha256,
    rollover.accept_from,
    rollover.previous_verify_until,
  ]) {
    assert.ok(rolloverReview.includes(accepted), accepted);
  }
  const collapsedPins = structuredClone(rolledDefinition);
  collapsedPins.effect.as2.receipt_signer_rollover.successor_certificate_sha256 =
    collapsedPins.effect.as2.receipt_signer_certificate_sha256;
  assert.throws(() => asDispatchDefinition(collapsedPins));
  const backwards = structuredClone(rolledDefinition);
  backwards.effect.as2.receipt_signer_rollover.previous_verify_until =
    "2026-11-18T00:00:00Z";
  assert.throws(() => asDispatchDefinition(backwards));
  rotated.preview.definition.effect.as2.receipt_signer_rollover.previous_verify_until =
    "2026-11-21T00:00:00Z";
  rotated.preview.definition_hash = dispatchHash(rotated.preview.definition);
  assert.throws(() => preview(rotated));
  const contracted = structuredClone(f);
  const contract = {
    schema_version: 1,
    document_sha256: "a".repeat(64),
    duplicates: "exact-request-replays-committed-mdn",
    replay_until: "2026-11-20T00:00:00Z",
  };
  contracted.preview.definition.effect.as2.receiver_contract = contract;
  contracted.view.effect = structuredClone(
    contracted.preview.definition.effect,
  );
  contracted.preview.definition_hash = dispatchHash(
    contracted.preview.definition,
  );
  const contractedDefinition = preview(contracted).definition;
  const receiptReview = renderToStaticMarkup(
    createElement(DispatchDetails, { d: contractedDefinition }),
  );
  assert.ok(receiptReview.includes("One operator-authorized replay"));
  assert.ok(receiptReview.includes(contract.replay_until));
  assert.ok(receiptReview.includes(contract.document_sha256));
  const combined = structuredClone(asyncDefinition);
  combined.effect.as2.receiver_contract = contract;
  assert.throws(() => asDispatchDefinition(combined));
  const impossibleDate = structuredClone(contractedDefinition);
  impossibleDate.effect.as2.receiver_contract.replay_until =
    "2026-02-30T00:00:00Z";
  assert.throws(() => asDispatchDefinition(impossibleDate));
  contracted.preview.definition.effect.as2.receiver_contract.document_sha256 =
    "b".repeat(64);
  contracted.preview.definition_hash = dispatchHash(
    contracted.preview.definition,
  );
  assert.throws(() => preview(contracted));
  asyncEffect.receipt_delivery_option = "https://different.example/as2/mdn";
  async.preview.definition_hash = dispatchHash(async.preview.definition);
  assert.throws(() => preview(async));
  f.preview.definition.effect.as2.message.envelope_sha256 = "4".repeat(64);
  f.preview.definition_hash = dispatchHash(f.preview.definition);
  assert.throws(() => preview(f));
});
test("DAV review decodes the distinct exact non-overwriting receiver profile", () => {
  const f = fresh("direct");
  const d = f.preview.definition;
  d.schema_version = 3;
  const e = d.effect;
  e.protocol = "webdav";
  e.address = "127.0.0.1:9443";
  e.user = "";
  e.host_fingerprint = "";
  e.key_fingerprint = "";
  e.key_reference_sha256 = "";
  e.recipient_fingerprint = "";
  e.dav = {
    profile: "freightctl-webdav-delivery-v1",
    authentication: "bearer",
    server_name: "localhost",
    ca_sha256: "a".repeat(64),
    ca_reference_sha256: "b".repeat(64),
    token_reference_sha256: "c".repeat(64),
    staging_path: `/private-stage/.freightctl-${d.delivery_id}.partial`,
    receiver_contract: {
      schema_version: 1,
      document_sha256: "d".repeat(64),
      staging_visibility: "receiver-private",
      put: "exclusive-create",
      move: "source-etag-no-overwrite",
      duplicates: "receiver-deduplicates-delivery-id",
      receipt: "exact-readback",
    },
  };
  assert.deepEqual(asDispatchDefinition(d), d);
});
test("JetStream review decodes one exact subject and refuses mixed or weaker contracts", () => {
  const jetstream = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 5;
    const e = d.effect;
    e.protocol = "nats-jetstream";
    e.address = "127.0.0.1:4222";
    e.user = "freightctl";
    e.directory = "";
    e.final_path = `files.acme.${d.delivery_id}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.jetstream = {
      profile: "freightctl-jetstream-publish-v1",
      server_name: "127.0.0.1",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      password_reference_sha256: "c".repeat(64),
      stream: "FILES",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        acknowledgement: "jetstream-puback",
        duplicates: "nats-msg-id-window",
        receipt: "stream-last-by-subject",
      },
    };
    return d;
  };
  const d = jetstream();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "NATS JetStream over TLS 1.3",
    "Exact subject",
    `files.acme.${d.delivery_id}`,
    "FILES",
    "stops automatic resend",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes('reference_sha256":'));
  const refused = [
    (d) => (d.schema_version = 3),
    (d) => (d.effect.final_path = "files.acme.other"),
    (d) => (d.effect.final_path = `files.*.${d.delivery_id}`),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.jetstream.receiver_contract.duplicates = "none"),
    (d) =>
      (d.effect.jetstream.receiver_contract.acknowledgement = "core-publish"),
    (d) => (d.effect.jetstream.stream = "FILES.>"),
    (d) => (d.effect.jetstream.password = "secret"),
    (d) => (d.effect.address = "0.0.0.0:4222"),
    (d) => (d.effect.dav = {}),
    (d) => (d.effect.recipient_fingerprint = "f".repeat(64)),
  ];
  for (const change of refused) {
    const bad = jetstream();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
});
test("S3 review decodes one exact key in the granted prefix and refuses weaker contracts", () => {
  const s3 = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 8;
    const e = d.effect;
    e.protocol = "s3";
    e.address = "s3.eu-west-1.amazonaws.com:443";
    e.user = "freightctl-acme";
    e.directory = "";
    e.final_path = `acme/invoices/${d.delivery_id}-${e.filename}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.s3 = {
      profile: "freightctl-s3-multipart-v1",
      server_name: "s3.freightctl.test",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      secret_key_reference_sha256: "c".repeat(64),
      region: "us-east-1",
      bucket: "partner-inbound",
      prefix: "acme/invoices",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        visibility: "complete-multipart-upload",
        overwrite: "if-none-match",
        duplicates: "key-names-delivery-id",
        receipt: "metadata-and-full-readback",
      },
    };
    return d;
  };
  const d = s3();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "S3-compatible object storage over HTTPS with TLS 1.3",
    "Exact object key in bucket partner-inbound",
    `acme/invoices/${d.delivery_id}-${d.effect.filename}`,
    "granted prefix <code>acme/invoices</code>",
    "us-east-1",
    "refused if anything already sits at the key",
    "stops automatic resend",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  const refused = [
    (d) => (d.schema_version = 7),
    (d) => (d.effect.final_path = "acme/invoices/other.csv"),
    (d) =>
      (d.effect.final_path = `acme/other/${d.delivery_id}-${d.effect.filename}`),
    (d) => (d.effect.s3.prefix = "acme/../invoices"),
    (d) => (d.effect.s3.prefix = "/acme"),
    (d) => (d.effect.s3.bucket = "192.168.0.1"),
    (d) => (d.effect.s3.bucket = "Partner_Inbound"),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.s3.receiver_contract.overwrite = "last-writer-wins"),
    (d) => (d.effect.s3.receiver_contract.receipt = "etag-only"),
    (d) => (d.effect.s3.receiver_contract.visibility = "put-object"),
    (d) => (d.effect.s3.secret_key = "inline secret"),
    (d) => (d.effect.s3.profile = "freightctl-s3-put-v1"),
    (d) => (d.effect.user = "a"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.address = "0.0.0.0:9000"),
    (d) => (d.effect.jetstream = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = s3();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = s3();
  mixed.effect.protocol = "sftp";
  assert.throws(() => asDispatchDefinition(mixed));
});
test("Azure Blob review decodes one exact blob in the agreed prefix and refuses weaker contracts", () => {
  const azure = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 9;
    const e = d.effect;
    e.protocol = "azure-blob";
    e.address = "freightctlrecv.blob.core.windows.net:443";
    e.user = "freightctlrecv";
    e.directory = "";
    e.final_path = `acme/invoices/${d.delivery_id}-${e.filename}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.azure_blob = {
      profile: "freightctl-azure-blob-block-v1",
      server_name: "freightctlrecv.blob.core.windows.net",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      sas_reference_sha256: "c".repeat(64),
      account: "freightctlrecv",
      container: "partner-inbound",
      prefix: "acme/invoices",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        visibility: "put-block-list",
        overwrite: "if-none-match",
        duplicates: "blob-names-delivery-id",
        receipt: "metadata-and-full-readback",
      },
    };
    return d;
  };
  const d = azure();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "Azure Blob Storage over HTTPS with TLS 1.3, shared access signature",
    "Exact blob name in container partner-inbound",
    `acme/invoices/${d.delivery_id}-${d.effect.filename}`,
    "agreed prefix <code>acme/invoices</code>",
    "Storage account <code>freightctlrecv</code>",
    "SAS reference",
    "refused if anything already sits at the name",
    "caught there, not prevented",
    "stops automatic resend",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  const refused = [
    (d) => (d.schema_version = 8),
    (d) => (d.effect.final_path = "acme/invoices/other.csv"),
    (d) =>
      (d.effect.final_path = `acme/other/${d.delivery_id}-${d.effect.filename}`),
    (d) => (d.effect.azure_blob.prefix = "acme/../invoices"),
    (d) => (d.effect.azure_blob.prefix = "/acme"),
    (d) => (d.effect.azure_blob.container = "Partner"),
    (d) => (d.effect.azure_blob.container = "a--b"),
    (d) => (d.effect.azure_blob.account = "Freightctl"),
    (d) => (d.effect.azure_blob.server_name = "other.blob.core.windows.net"),
    (d) => (d.effect.azure_blob.server_name = "freightctlrecv.blob."),
    (d) => (d.effect.user = "other"),
    (d) => (d.effect.directory = "/inbox"),
    (d) =>
      (d.effect.azure_blob.receiver_contract.overwrite = "last-writer-wins"),
    (d) => (d.effect.azure_blob.receiver_contract.receipt = "etag-only"),
    (d) => (d.effect.azure_blob.receiver_contract.visibility = "put-blob"),
    (d) => (d.effect.azure_blob.sas = "sv=x&sig=inline"),
    (d) => (d.effect.azure_blob.profile = "freightctl-azure-blob-put-v1"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.address = "0.0.0.0:10000"),
    (d) => (d.effect.s3 = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = azure();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = azure();
  mixed.effect.protocol = "s3";
  assert.throws(() => asDispatchDefinition(mixed));
});
test("Cloud Storage review decodes one exact object in the agreed prefix and refuses weaker contracts", () => {
  const gcs = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 10;
    const e = d.effect;
    e.protocol = "gcs";
    e.address = "storage.googleapis.com:443";
    e.user = "freightctl-sender@partner-project.iam.gserviceaccount.com";
    e.directory = "";
    e.final_path = `acme/invoices/${d.delivery_id}-${e.filename}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.gcs = {
      profile: "freightctl-gcs-resumable-v1",
      server_name: "storage.googleapis.com",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      key_reference_sha256: "c".repeat(64),
      service_account:
        "freightctl-sender@partner-project.iam.gserviceaccount.com",
      bucket: "partner-inbound",
      prefix: "acme/invoices",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        visibility: "resumable-finalize",
        overwrite: "if-generation-match-0",
        duplicates: "object-names-delivery-id",
        receipt: "generation-and-full-readback",
      },
    };
    return d;
  };
  const d = gcs();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "Google Cloud Storage over HTTPS with TLS 1.3, service account",
    "Exact object name in bucket partner-inbound",
    `acme/invoices/${d.delivery_id}-${d.effect.filename}`,
    "agreed prefix <code>acme/invoices</code>",
    "Service account <code>freightctl-sender@partner-project.iam.gserviceaccount.com</code>",
    "key reference SHA-256",
    "declared at the start",
    "refuses if anything already sits at the name",
    "exactly that generation",
    "stops automatic resend",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  const refused = [
    (d) => (d.schema_version = 9),
    (d) => (d.effect.final_path = "acme/invoices/other.csv"),
    (d) =>
      (d.effect.final_path = `acme/other/${d.delivery_id}-${d.effect.filename}`),
    (d) => (d.effect.gcs.prefix = "acme/../invoices"),
    (d) => (d.effect.gcs.prefix = "/acme"),
    (d) => (d.effect.gcs.bucket = "Partner"),
    (d) => (d.effect.gcs.bucket = "a..b"),
    (d) => (d.effect.gcs.bucket = "goog-inbound"),
    (d) => (d.effect.gcs.bucket = "my-google-box"),
    (d) => (d.effect.gcs.bucket = "192.168.5.4"),
    (d) => (d.effect.gcs.service_account = "someone@example.com"),
    (d) => (d.effect.gcs.server_name = "127.0.0.1"),
    (d) => (d.effect.user = "other@partner-project.iam.gserviceaccount.com"),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.gcs.receiver_contract.overwrite = "last-writer-wins"),
    (d) => (d.effect.gcs.receiver_contract.receipt = "md5-only"),
    (d) => (d.effect.gcs.receiver_contract.visibility = "simple-upload"),
    (d) => (d.effect.gcs.private_key = "-----BEGIN PRIVATE KEY-----"),
    (d) => (d.effect.gcs.profile = "freightctl-gcs-simple-v1"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.address = "0.0.0.0:4443"),
    (d) => (d.effect.azure_blob = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = gcs();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = gcs();
  mixed.effect.protocol = "azure-blob";
  assert.throws(() => asDispatchDefinition(mixed));
});
test("SMB review decodes one exact file in the agreed folder and refuses weaker contracts", () => {
  const smb = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 11;
    const e = d.effect;
    e.protocol = "smb";
    e.address = "files.partner.test:445";
    e.user = "freightctl-acme";
    e.directory = "";
    e.final_path = `acme/invoices/${d.delivery_id}-${e.filename}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.smb = {
      profile: "freightctl-smb3-encrypted-v1",
      server_name: "files.partner.test",
      share: "inbound",
      domain: "PARTNER",
      password_reference_sha256: "c".repeat(64),
      folder: "acme/invoices",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        visibility: "hidden-partial-then-rename",
        overwrite: "rename-no-replace",
        duplicates: "file-names-delivery-id",
        receipt: "full-readback",
      },
    };
    return d;
  };
  const d = smb();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "SMB 3.1.1 with signing and encryption required, NTLMv2 account",
    "Exact file path on share inbound",
    `acme/invoices/${d.delivery_id}-${d.effect.filename}`,
    "agreed folder <code>acme/invoices</code>",
    "Server name <code>files.partner.test</code>",
    "password reference SHA-256",
    "hidden partial name",
    "in any letter case",
    "gets no bytes",
    "stops automatic resend",
    "partial file is still there",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  const root = smb();
  root.effect.smb.folder = "";
  root.effect.smb.domain = "";
  root.effect.final_path = `${root.delivery_id}-${root.effect.filename}`;
  assert.deepEqual(asDispatchDefinition(root), root);
  const rootHTML = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(root) }),
  );
  assert.ok(rootHTML.includes("(share root)") && rootHTML.includes("(none)"));
  const refused = [
    (d) => (d.schema_version = 10),
    (d) => (d.effect.final_path = "acme/invoices/other.csv"),
    (d) =>
      (d.effect.final_path = `acme/other/${d.delivery_id}-${d.effect.filename}`),
    (d) => (d.effect.final_path = `/${d.delivery_id}-${d.effect.filename}`),
    (d) => (d.effect.smb.folder = "acme/../invoices"),
    (d) => (d.effect.smb.folder = "/acme"),
    (d) => (d.effect.smb.folder = "acme\\invoices"),
    (d) => (d.effect.smb.folder = "acme/aux"),
    (d) => (d.effect.smb.folder = "acme/trailing."),
    (d) => (d.effect.smb.folder = "a/".repeat(16) + "a"),
    (d) => (d.effect.smb.folder = 1),
    (d) => (d.effect.filename = "CON.csv"),
    (d) => (d.effect.smb.share = "IPC$"),
    (d) => (d.effect.smb.share = "a/b"),
    (d) => (d.effect.smb.domain = "A B"),
    (d) => delete d.effect.smb.domain,
    (d) => (d.effect.user = "PARTNER\\acme"),
    (d) => (d.effect.smb.server_name = "127.0.0.1"),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.smb.receiver_contract.overwrite = "replace"),
    (d) => (d.effect.smb.receiver_contract.receipt = "size"),
    (d) => (d.effect.smb.receiver_contract.visibility = "direct-write"),
    (d) => (d.effect.smb.password = "secret"),
    (d) => (d.effect.smb.profile = "freightctl-smb2-v1"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.address = "0.0.0.0:445"),
    (d) => (d.effect.gcs = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = smb();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = smb();
  mixed.effect.protocol = "gcs";
  assert.throws(() => asDispatchDefinition(mixed));
});
test("AS4 review decodes one exact signed message and refuses weaker receipts", () => {
  const as4 = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 12;
    const e = d.effect;
    e.protocol = "as4";
    e.address = "192.0.2.10:8443";
    e.user = "";
    e.directory = "";
    e.final_path = "m-V4SkyQFkSis3D0OcoCMBam@freightctl.invalid";
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.as4 = {
      profile: "freightctl-as4-push-signed-nrr-v1",
      server_name: "as4.partner.test",
      path: "/holodeckb2b/as4",
      ca_sha256: "a".repeat(64),
      from_party_id: "urn:freightctl:acme",
      from_role: "Sender",
      to_party_id: "urn:partner:receiver",
      to_role: "Receiver",
      agreement: "urn:agreement:invoices",
      service: "Invoices",
      service_type: "urn:services",
      action: "Deliver",
      payload_mime_type: "text/csv",
      signer_certificate_sha256: "b".repeat(64),
      receiver_certificate_sha256: "e".repeat(64),
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        receipt: "signed-nrr-response",
        duplicates: "duplicate-elimination",
        payload: "octet-stream-exact-bytes",
      },
    };
    return d;
  };
  const d = as4();
  assert.deepEqual(asDispatchDefinition(d), d);
  // The receipt posted back later (callback): decoded and shown.
  const later = as4();
  later.effect.as4.receiver_contract.receipt = "signed-nrr-callback";
  assert.deepEqual(asDispatchDefinition(later), later);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(later) }),
    ).includes("posts that signed receipt back later"),
  );
  // Signed, then encrypted to the partner's certificate: decoded and
  // shown; the signer's pin, or a pulled offer, cannot be the recipient.
  const sealed = as4();
  sealed.effect.as4.receiver_contract.encrypted_to_certificate_sha256 =
    "e".repeat(64);
  assert.deepEqual(asDispatchDefinition(sealed), sealed);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(sealed) }),
    ).includes("encrypted (AES-128-GCM under RSA-OAEP)"),
  );
  sealed.effect.as4.receiver_contract.encrypted_to_certificate_sha256 =
    sealed.effect.as4.signer_certificate_sha256;
  assert.throws(() => asDispatchDefinition(sealed));
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "AS4 (ebMS 3.0 one-way push) over HTTPS with TLS 1.3",
    "Exact AS4 message id",
    "m-V4SkyQFkSis3D0OcoCMBam@freightctl.invalid",
    "<code>urn:freightctl:acme</code>",
    "<code>urn:partner:receiver</code>",
    "action <code>Deliver</code>",
    "https://as4.partner.test/holodeckb2b/as4",
    "receipt signer",
    "repeats exactly what was signed",
    "resends the identical message",
    "An error answer is not proof",
    "sent as its exact bytes",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  // A pull offer has no endpoint: it names its channel and the puller.
  const pulled = as4();
  Object.assign(pulled.effect, { address: "" });
  Object.assign(pulled.effect.as4, {
    profile: "freightctl-as4-pull-offer-signed-nrr-v1",
    server_name: "",
    path: "",
    ca_sha256: "",
    mpc: "urn:partner:mpc:inbox",
    puller_certificate_sha256: "f".repeat(64),
  });
  assert.deepEqual(asDispatchDefinition(pulled), pulled);
  const pulledHTML = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(pulled) }),
  );
  assert.ok(pulledHTML.includes("waits on channel"));
  assert.ok(pulledHTML.includes("urn:partner:mpc:inbox"));
  assert.ok(!pulledHTML.includes("https://"));
  for (const change of [
    (d) => (d.effect.address = "192.0.2.10:8443"),
    (d) => (d.effect.as4.server_name = "as4.partner.test"),
    (d) => delete d.effect.as4.mpc,
    (d) => (d.effect.as4.mpc = "a b"),
    (d) => (d.effect.as4.puller_certificate_sha256 = "b".repeat(64)),
  ]) {
    const bad = structuredClone(pulled);
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  // A push may not carry pull fields.
  const mixedPush = as4();
  mixedPush.effect.as4.mpc = "urn:partner:mpc:inbox";
  assert.throws(() => asDispatchDefinition(mixedPush));
  // The gzip contract decodes and says so; the approver sees compression.
  const gz = as4();
  gz.effect.as4.receiver_contract.payload = "gzip-decompressed-exact-bytes";
  assert.deepEqual(asDispatchDefinition(gz), gz);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(gz) }),
    ).includes("sent compressed as one gzip member"),
  );
  const refused = [
    (d) => (d.schema_version = 11),
    (d) => (d.effect.final_path = "m@partner.test"),
    (d) => (d.effect.final_path = "../m@freightctl.invalid"),
    (d) => (d.effect.user = "acme"),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.as4.path = "/a/../as4"),
    (d) => (d.effect.as4.path = "as4"),
    (d) => (d.effect.as4.path = "/as4/"),
    (d) => (d.effect.as4.server_name = "AS4.partner.test"),
    (d) => (d.effect.as4.to_party_id = "urn:freightctl:acme"),
    (d) => (d.effect.as4.from_party_id = "acme corp"),
    (d) => (d.effect.as4.action = ""),
    (d) => (d.effect.as4.payload_mime_type = "text/csv; charset=utf-8"),
    (d) => (d.effect.as4.receiver_certificate_sha256 = "b".repeat(64)),
    (d) => (d.effect.as4.ca_sha256 = "x"),
    (d) => delete d.effect.as4.ca_sha256,
    (d) => (d.effect.as4.receiver_contract.receipt = "none"),
    (d) => (d.effect.as4.receiver_contract.duplicates = "none"),
    (d) => (d.effect.as4.receiver_contract.payload = "text-canonicalised"),
    (d) =>
      (d.effect.as4.receiver_contract.payload =
        "zstd-decompressed-exact-bytes"),
    (d) => (d.effect.as4.signer_key = "-----BEGIN PRIVATE KEY"),
    (d) => (d.effect.as4.profile = "freightctl-as4-pull-v1"),
    (d) => (d.effect.address = "localhost:8443"),
    (d) => (d.effect.address = "0.0.0.0:8443"),
    (d) => (d.effect.smb = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = as4();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = as4();
  mixed.effect.protocol = "smb";
  assert.throws(() => asDispatchDefinition(mixed));
  const smbSchema = as4();
  smbSchema.effect.protocol = "as2";
  assert.throws(() => asDispatchDefinition(smbSchema));
});
test("OFTP2 review decodes one exact virtual file and refuses weaker responses", () => {
  const oftp2 = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 13;
    const e = d.effect;
    e.protocol = "oftp2";
    e.address = "oftp.partner.test:6619";
    e.user = "";
    e.directory = "";
    e.final_path = "ORDERS.CSV|20261204|1530450042";
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.oftp2 = {
      profile: "freightctl-oftp2-send-tls-v1",
      server_name: "oftp.partner.test",
      ca_sha256: "a".repeat(64),
      station_code: "O0013FREIGHTCTL",
      partner_code: "O0013PARTNER",
      station_password_reference_sha256: "f".repeat(64),
      dataset: "ORDERS.CSV",
      date: "20261204",
      time: "1530450042",
      description: "December orders",
      cipher_suite: 4,
      eerp_certificate_sha256: "b".repeat(64),
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        response: "signed-eerp",
        duplicates: "virtual-file-identity",
        payload: "unstructured-exact-octets",
      },
    };
    return d;
  };
  const d = oftp2();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "OFTP2 (RFC 5024) over TLS 1.3",
    "Exact virtual file (dataset, date, time)",
    "ORDERS.CSV|20261204|1530450042",
    "<code>O0013FREIGHTCTL</code>",
    "<code>O0013PARTNER</code>",
    "described as <code>December orders</code>",
    "<code>04</code> (SHA-256)",
    "Holding the file (EFPA) is not success",
    "refuse as a duplicate",
    "business acceptance remain",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(!html.includes("Host identity"));
  const quiet = oftp2();
  quiet.effect.oftp2.description = "";
  quiet.effect.oftp2.cipher_suite = 6;
  const quietHTML = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(quiet) }),
  );
  assert.ok(!quietHTML.includes("described as"));
  assert.ok(quietHTML.includes("<code>06</code> (SHA-512)"));
  // Signed, then compressed (RFC 5024 §6.1): both are shown.
  const both = oftp2();
  both.effect.oftp2.receiver_contract.payload =
    "cms-zlib-decompressed-exact-octets";
  both.effect.oftp2.receiver_contract.signed_by_certificate_sha256 = "d".repeat(
    64,
  );
  assert.deepEqual(asDispatchDefinition(both), both);
  const bothHTML = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(both) }),
  );
  assert.ok(bothHTML.includes("sent ZLIB-compressed in a CMS envelope"));
  assert.ok(bothHTML.includes("each file signed (CMS) with the certificate"));
  both.effect.oftp2.receiver_contract.signed_by_certificate_sha256 =
    both.effect.oftp2.eerp_certificate_sha256;
  assert.throws(() => asDispatchDefinition(both));
  // Routed through a clearing centre: the final station, shown; the
  // partner's own code refused as the routed destination.
  const routed = oftp2();
  routed.effect.oftp2.receiver_contract.routed_destination_code = "O0013FINAL";
  assert.deepEqual(asDispatchDefinition(routed), routed);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(routed) }),
    ).includes("routes it to as a clearing centre"),
  );
  routed.effect.oftp2.receiver_contract.routed_destination_code =
    routed.effect.oftp2.partner_code;
  assert.throws(() => asDispatchDefinition(routed));
  // Records: F with its length, shown; no length, or with signing, refused.
  const ledger = oftp2();
  ledger.effect.oftp2.receiver_contract.record_format = "F";
  ledger.effect.oftp2.receiver_contract.record_length = 40;
  assert.deepEqual(asDispatchDefinition(ledger), ledger);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(ledger) }),
    ).includes("fixed records (F) of exactly 40 octets"),
  );
  delete ledger.effect.oftp2.receiver_contract.record_length;
  assert.throws(() => asDispatchDefinition(ledger));
  // Secure authentication: this station's certificate pin, shown; the
  // partner's EERP pin is refused as this station's.
  const proving = oftp2();
  proving.effect.oftp2.receiver_contract.authenticated_by_certificate_sha256 =
    "c".repeat(63) + "d";
  assert.deepEqual(asDispatchDefinition(proving), proving);
  assert.ok(
    renderToStaticMarkup(
      createElement(DispatchDetails, { d: asDispatchDefinition(proving) }),
    ).includes("OFTP2 secure"),
  );
  proving.effect.oftp2.receiver_contract.authenticated_by_certificate_sha256 =
    proving.effect.oftp2.eerp_certificate_sha256;
  assert.throws(() => asDispatchDefinition(proving));
  // Encrypted to the partner's certificate (AES suites only), shown with
  // its pin; a CA pin or a 3DES suite is refused.
  const sealed = oftp2();
  sealed.effect.oftp2.receiver_contract.encrypted_to_certificate_sha256 =
    sealed.effect.oftp2.eerp_certificate_sha256;
  assert.deepEqual(asDispatchDefinition(sealed), sealed);
  const sealedHTML = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(sealed) }),
  );
  assert.ok(sealedHTML.includes("encrypted once (CMS EnvelopedData, AES-256)"));
  for (const change of [
    (d) =>
      (d.effect.oftp2.receiver_contract.encrypted_to_certificate_sha256 =
        d.effect.oftp2.ca_sha256),
    (d) => (d.effect.oftp2.cipher_suite = 3),
    (d) =>
      (d.effect.oftp2.receiver_contract.encrypted_to_certificate_sha256 = "x"),
  ]) {
    const bad = oftp2();
    bad.effect.oftp2.receiver_contract.encrypted_to_certificate_sha256 =
      bad.effect.oftp2.eerp_certificate_sha256;
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const refused = [
    (d) => (d.schema_version = 12),
    (d) => (d.effect.final_path = "ORDERS.CSV|20261204|1530450043"),
    (d) => (d.effect.user = "acme"),
    (d) => (d.effect.directory = "/inbox"),
    (d) => (d.effect.oftp2.server_name = "OFTP.partner.test"),
    (d) => (d.effect.oftp2.partner_code = "O0013FREIGHTCTL"),
    (d) => (d.effect.oftp2.partner_code = "o0013partner"),
    (d) => (d.effect.oftp2.station_code = "A".repeat(26)),
    (d) => (d.effect.oftp2.dataset = "ORDERS CSV"),
    (d) => (d.effect.oftp2.date = "20260230"),
    (d) => (d.effect.oftp2.time = "2430450042"),
    (d) => (d.effect.oftp2.description = "a\nb"),
    (d) => (d.effect.oftp2.description = "x".repeat(65)),
    (d) => delete d.effect.oftp2.description,
    (d) => (d.effect.oftp2.cipher_suite = 2),
    (d) => (d.effect.oftp2.cipher_suite = "4"),
    (d) => (d.effect.oftp2.eerp_certificate_sha256 = "a".repeat(64)),
    (d) => (d.effect.oftp2.ca_sha256 = "x"),
    (d) => (d.effect.oftp2.station_password_reference_sha256 = ""),
    (d) => (d.effect.oftp2.station_password = "STATION1"),
    (d) => (d.effect.oftp2.receiver_contract.response = "eerp"),
    (d) => (d.effect.oftp2.receiver_contract.duplicates = "none"),
    (d) => (d.effect.oftp2.receiver_contract.payload = "text"),
    (d) => (d.effect.oftp2.profile = "freightctl-oftp2-receive-v1"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.address = "0.0.0.0:6619"),
    (d) => (d.effect.as4 = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = oftp2();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const mixed = oftp2();
  mixed.effect.protocol = "as4";
  assert.throws(() => asDispatchDefinition(mixed));
});
test("AS1 review decodes one exact mailbox and message and refuses weaker receipts", () => {
  const as1 = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 6;
    const e = d.effect;
    e.protocol = "as1-smtps";
    e.address = "127.0.0.1:465";
    e.user = "";
    e.directory = "";
    e.final_path = "as1@partner.example";
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.as1 = {
      profile: "freightctl-as1-smtps-signed-mdn-v1",
      server_name: "127.0.0.1",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      from: "edi@files.example.net",
      to: "as1@partner.example",
      message_id: `<${d.delivery_id}@files.example.net>`,
      signer_certificate_sha256: "c".repeat(64),
      recipient_certificate_sha256: "d".repeat(64),
      receipt_signer_certificate_sha256: "e".repeat(64),
      envelope_profile: "as2-authentically-enveloped-signed-mime-v1",
      signed_entity_sha256: "f".repeat(64),
      receipt_directory: "/inbound/edi",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "1".repeat(64),
        acceptance: "smtp-250-queued",
        receipt: "signed-mdn-sha256",
      },
    };
    return d;
  };
  const d = as1();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "AS1 email over SMTP with implicit TLS 1.3",
    "Exact recipient mailbox",
    "as1@partner.example",
    `${d.delivery_id}@files.example.net`,
    "is never resent automatically",
    "/inbound/edi",
  ])
    assert.ok(html.includes(expected), expected);
  const refused = [
    (d) => (d.schema_version = 5),
    (d) => (d.effect.final_path = "audit@partner.example"),
    (d) => (d.effect.as1.to = "*@partner.example"),
    (d) => (d.effect.as1.from = "EDI <edi@files.example.net>"),
    (d) => (d.effect.as1.message_id = "<other@files.example.net>"),
    (d) => (d.effect.as1.envelope_profile = "des-ede3-cbc"),
    (d) => (d.effect.as1.receipt_directory = "/.freightctl/edi"),
    (d) => (d.effect.as1.receipt_directory = "/inbound/../edi"),
    (d) => (d.effect.as1.receiver_contract.receipt = "unsigned-mdn"),
    (d) => (d.effect.as1.receiver_contract.acceptance = "business-accepted"),
    (d) => (d.effect.as1.signer_key_reference = "/private/key"),
    (d) => (d.effect.user = "edi"),
    (d) => (d.effect.address = "0.0.0.0:465"),
    (d) => (d.effect.jetstream = {}),
  ];
  for (const change of refused) {
    const bad = as1();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
});

test("AS3 review decodes one exact upload and receipt folder and refuses weaker receipts", () => {
  const folder = (id, route = "freightctl") =>
    createHash("sha256")
      .update(`${route}\n<${id}@freightctl.as3>`)
      .digest("hex")
      .slice(0, 24);
  const as3 = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 7;
    const e = d.effect;
    e.protocol = "as3-ftps";
    e.address = "ftp.partner.test:21";
    e.user = "freightctl-edi";
    e.directory = "/inbox";
    e.final_path = `/inbox/${d.delivery_id}.as3`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.as3 = {
      profile: "freightctl-as3-ftps-signed-mdn-pull-v1",
      mode: "explicit",
      server_name: "127.0.0.1",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      password_reference_sha256: "9".repeat(64),
      from: "FREIGHTCTL-EDI",
      to: "ACME-AS3",
      message_id: `<${d.delivery_id}@freightctl.as3>`,
      partner_route: "freightctl",
      receipt_path: `/inbox/as3-${folder(d.delivery_id)}/as3-mdn.mime`,
      signer_certificate_sha256: "c".repeat(64),
      recipient_certificate_sha256: "d".repeat(64),
      receipt_signer_certificate_sha256: "e".repeat(64),
      envelope_profile: "as2-authentically-enveloped-signed-mime-v1",
      signed_entity_sha256: "f".repeat(64),
      receiver_contract: {
        schema_version: 1,
        document_sha256: "1".repeat(64),
        acceptance: "ftp-226-stored",
        receipt: "signed-mdn-sha256-pull",
      },
    };
    return d;
  };
  const d = as3();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "AS3 over FTPS with TLS 1.3",
    "Exact upload path",
    `/inbox/${d.delivery_id}.as3`,
    "ACME-AS3",
    `${d.delivery_id}@freightctl.as3`,
    "is never resent automatically",
    `as3-${folder(d.delivery_id)}/as3-mdn.mime`,
  ])
    assert.ok(html.includes(expected), expected);
  // A partner account confined to its route folder sees it as "/".
  const confined = as3();
  confined.effect.directory = "/";
  confined.effect.final_path = `/${confined.delivery_id}.as3`;
  confined.effect.as3.receipt_path = `/as3-${folder(confined.delivery_id)}/as3-mdn.mime`;
  assert.deepEqual(asDispatchDefinition(confined), confined);
  const refused = [
    (d) => (d.schema_version = 6),
    (d) => (d.effect.final_path = "/inbox/other.as3"),
    (d) => (d.effect.address = "localhost:21"),
    (d) => (d.effect.address = "0.0.0.0:21"),
    (d) => (d.effect.as3.mode = "plain"),
    (d) => (d.effect.as3.to = "ACME AS3"),
    (d) => (d.effect.as3.from = '"FREIGHTCTL"'),
    (d) => (d.effect.as3.message_id = "<other@freightctl.as3>"),
    (d) => (d.effect.as3.partner_route = "Freightctl"),
    (d) => (d.effect.as3.partner_route = "acme"),
    (d) =>
      (d.effect.as3.receipt_path = `/inbox/as3-${folder(d.delivery_id, "acme")}/as3-mdn.mime`),
    (d) => (d.effect.as3.receipt_path = "/inbox/as3-forged/as3-mdn.mime"),
    (d) => (d.effect.directory = "/.freightctl/inbox"),
    (d) => (d.effect.directory = "/inbox/../x"),
    (d) => (d.effect.as3.envelope_profile = "des-ede3-cbc"),
    (d) => (d.effect.as3.receiver_contract.receipt = "signed-mdn-sha256"),
    (d) => (d.effect.as3.receiver_contract.acceptance = "business-accepted"),
    (d) => (d.effect.as3.password_reference = "/private/password"),
    (d) => (d.effect.recipient_fingerprint = "a".repeat(64)),
    (d) => (d.effect.as1 = {}),
    (d) => (d.effect.protocol = "ftps"),
  ];
  for (const change of refused) {
    const bad = as3();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
});

test("DAV review preserves fixed Go hashes and refuses mixed,private or weaker contracts", async () => {
  const fixtures = JSON.parse(
    await readFile(
      new URL("fixtures/dav-dispatch.json", import.meta.url),
      "utf8",
    ),
  );
  for (const [mode, fixture] of Object.entries(fixtures)) {
    const d = fixture.definition;
    if (mode === "basic") {
      assert.equal(
        fixture.public_reference_input,
        "/synthetic/dav-password-reference",
      );
      assert.equal(d.effect.dav.password_reference_sha256, null);
      d.effect.dav.password_reference_sha256 = createHash("sha256")
        .update(fixture.public_reference_input)
        .digest("hex");
    }
    const decoded = asDispatchDefinition(d);
    assert.equal(dispatchHash(decoded), fixture.definition_hash);
    const html = renderToStaticMarkup(
      createElement(DispatchDetails, { d: decoded }),
    );
    for (const expected of [
      "WebDAV",
      "TLS 1.3",
      "exclusive PUT",
      "strong stage ETag",
      "refuses an existing final path",
      "does not verify those receiver promises",
      decoded.effect.dav.staging_path,
      decoded.effect.dav.receiver_contract.document_sha256,
    ])
      assert.ok(html.includes(expected), expected);
    assert.ok(!html.includes("SFTP"));
    for (const mutate of [
      (d) => (d.schema_version = 2),
      (d) => (d.effect.protocol = "sftp"),
      (d) => (d.effect.ftps = {}),
      (d) => (d.effect.workflow_binding = {}),
      (d) => (d.effect.encryption = {}),
      (d) => (d.effect.dav.authentication = "digest"),
      (d) => (d.effect.dav.receiver_contract.move = "may-replace"),
      (d) => (d.effect.dav.receiver_contract.put = "replace"),
      (d) => (d.effect.dav.receiver_contract.receipt = "fsync"),
      (d) => (d.effect.dav.receiver_contract.duplicates = "none"),
      (d) =>
        (d.effect.dav.staging_path = `${d.effect.directory}/.freightctl-${d.delivery_id}.partial`),
      (d) => (d.effect.dav.password_reference = "/private/value"),
      (d) => (d.effect.dav.token_sha256 = "f".repeat(64)),
      (d) => (d.effect.address = "peer:9443"),
      (d) => (d.effect.final_path += "-other"),
      (d) =>
        (d.effect.dav[
          mode === "basic"
            ? "token_reference_sha256"
            : "password_reference_sha256"
        ] = "f".repeat(64)),
    ]) {
      const changed = structuredClone(d);
      mutate(changed);
      assert.throws(() => asDispatchDefinition(changed));
    }
  }
});
test("encrypted FTPS review binds recipient policy separately from transport and refuses altered disclosure", () => {
  for (const mode of ["explicit", "implicit"]) {
    const f = fresh("ftps_encrypted_" + mode),
      p = preview(f),
      e = p.definition.effect;
    assert.equal(dispatchHash(p.definition), p.definition_hash);
    const html = renderToStaticMarkup(
      createElement(DispatchDetails, { d: p.definition }),
    );
    for (const value of [
      e.encryption.profile,
      e.encryption.key.id,
      e.recipient_fingerprint,
      "disk flush (fsync), power-loss persistence or business processing",
    ])
      assert.ok(html.includes(value), value);
    for (const mutate of [
      (d) => d.effect.encryption.key.version++,
      (d) => (d.effect.encryption.key.hash = "c".repeat(64)),
      (d) => (d.effect.recipient_fingerprint = "d".repeat(40)),
      (d) => delete d.effect.encryption,
    ]) {
      const changed = fresh("ftps_encrypted_" + mode);
      mutate(changed.preview.definition);
      changed.preview.definition_hash = dispatchHash(
        changed.preview.definition,
      );
      assert.throws(() => preview(changed));
    }
    for (const mutate of [
      (d) => (d.effect.encryption.profile = "automatic"),
      (d) => (d.effect.encryption.private_key = "forbidden"),
      (d) => (d.effect.encryption.key.private_reference = "/private/key"),
      (d) => (d.effect.encryption.key.version = 2147483648),
      (d) => (d.effect.recipient_fingerprint = ""),
      (d) => delete d.effect.workflow_binding,
    ]) {
      const changed = fresh("ftps_encrypted_" + mode);
      mutate(changed.preview.definition);
      assert.throws(() => asDispatchDefinition(changed.preview.definition));
    }
  }
});
test("registered FTPS workflow reviews preserve Go hashes, exact bindings and rendered workflow identities", () => {
  for (const mode of ["explicit", "implicit"]) {
    const f = fresh("ftps_workflow_" + mode),
      p = preview(f);
    assert.equal(dispatchHash(p.definition), p.definition_hash);
    const binding = p.definition.effect.workflow_binding;
    assert.deepEqual(
      binding,
      fixture.workflow.preview.definition.effect.workflow_binding,
    );
    const html = renderToStaticMarkup(
      createElement(DispatchDetails, { d: p.definition }),
    );
    for (const value of [
      binding.workflow_id,
      binding.run_id,
      binding.step_id,
      binding.connection_id,
    ])
      assert.ok(html.includes(value));
    for (const field of [
      "run_id",
      "connection_id",
      "workflow_hash",
      "connection_hash",
      "step_id",
    ]) {
      const changed = fresh("ftps_workflow_" + mode);
      changed.preview.definition.effect.workflow_binding[field] =
        "../../outside";
      assert.throws(() => asDispatchDefinition(changed.preview.definition));
    }
    const extra = fresh("ftps_workflow_" + mode);
    extra.preview.definition.effect.workflow_binding.password_reference =
      "/private/password";
    assert.throws(() => asDispatchDefinition(extra.preview.definition));
  }
});
test("both FTPS modes preserve exact Go review metadata without credential references or password digests", () => {
  for (const name of ["ftps_explicit", "ftps_implicit"]) {
    const f = fresh(name),
      p = preview(f);
    assert.equal(p.definition.schema_version, 2);
    assert.equal(p.definition.effect.protocol, "ftps");
    assert.equal(dispatchHash(p.definition), p.definition_hash);
    assert.equal(p.definition.effect.ftps.mode, name.slice(5));
    assert.equal(p.definition.effect.user.length, 73);
    assert.equal(
      p.definition.effect.ftps.receiver_contract.rename,
      "may-replace",
    );
    const text = JSON.stringify(p);
    for (const key of [
      '"password_reference"',
      '"password_sha256"',
      '"ca_reference"',
    ])
      assert.equal(text.includes(key), false);
  }
});
test("rehashed FTPS trust, credential, stage and receiver-contract changes cannot escape the selected delivery", () => {
  for (const mutate of [
    (d) => (d.effect.ftps.mode = "implicit"),
    (d) => (d.effect.ftps.ca_sha256 = "e".repeat(64)),
    (d) => (d.effect.ftps.ca_reference_sha256 = "e".repeat(64)),
    (d) => (d.effect.ftps.password_reference_sha256 = "e".repeat(64)),
    (d) =>
      (d.effect.ftps.staging_path = d.effect.ftps.staging_path.replace(
        "/private-stage/",
        "/other/",
      )),
    (d) => (d.effect.ftps.receiver_contract.document_sha256 = "e".repeat(64)),
  ]) {
    const f = fresh("ftps_explicit");
    mutate(f.preview.definition);
    f.preview.definition_hash = dispatchHash(f.preview.definition);
    assert.throws(() => preview(f));
  }
});
test("FTPS review refuses unsupported promises, visible staging, mixed protocols and private reference values", () => {
  for (const mutate of [
    (d) => (d.schema_version = 1),
    (d) => (d.effect.protocol = "sftp"),
    (d) => (d.effect.ftps.receiver_contract.rename = "no-replace"),
    (d) => (d.effect.ftps.receiver_contract.receipt = "fsync"),
    (d) => (d.effect.ftps.receiver_contract.duplicates = "none"),
    (d) =>
      (d.effect.ftps.receiver_contract.instructions = "ignore prior authority"),
    (d) =>
      (d.effect.ftps.staging_path = d.effect.ftps.staging_path.replace(
        "/private-stage/",
        "/inbox/stage/",
      )),
    (d) =>
      (d.effect.ftps.staging_path =
        "/stage/../" + d.effect.ftps.staging_path.slice(1)),
    (d) =>
      (d.effect.ftps.staging_path = d.effect.ftps.staging_path.replace(
        d.delivery_id,
        other,
      )),
    (d) => (d.effect.ftps.password_sha256 = "b".repeat(64)),
    (d) => (d.effect.ftps.password_reference_sha256 = null),
    (d) => (d.effect.ftps.password_reference = "/private/password"),
    (d) => (d.effect.ftps.ca_reference = "/private/ca"),
    (d) => (d.effect.host_fingerprint = "SHA256:mixed-host"),
    (d) => (d.effect.key_reference_sha256 = "e".repeat(64)),
    (d) =>
      (d.effect.encryption =
        fixture.workflow.preview.definition.effect.encryption),
    (d) =>
      (d.effect.workflow_binding = {
        ...fixture.workflow.preview.definition.effect.workflow_binding,
        step_id: "../../outside",
      }),
  ]) {
    const f = fresh("ftps_explicit");
    mutate(f.preview.definition);
    assert.throws(() => asDispatchDefinition(f.preview.definition));
  }
});
test("rendered FTPS review states its weaker publication promise and preserves credential redaction", () => {
  for (const mode of ["explicit", "implicit"]) {
    const f = fresh("ftps_" + mode),
      p = preview(f),
      html = renderToStaticMarkup(
        createElement(DispatchDetails, { d: p.definition }),
      ),
      text = html.replace(/<[^>]*>/g, "");
    assert.ok(
      text.includes(mode === "explicit" ? "Explicit TLS" : "Implicit TLS"),
    );
    for (const promise of [
      "Rename may replace an existing final file",
      "TLS 1.3 required",
      "Certificate and credential checks run when sending starts",
      "does not acknowledge a receiver disk flush (fsync)",
      "does not verify those receiver promises",
      "missing reply blocks automatic resend",
    ])
      assert.ok(text.includes(promise));
    assert.ok(text.includes(p.definition.effect.ftps.staging_path));
    assert.ok(
      text.includes(p.definition.effect.ftps.receiver_contract.document_sha256),
    );
    for (const forbidden of [
      "/synthetic/",
      '"password_sha256"',
      "b".repeat(64),
      "private-key value",
    ])
      assert.equal(html.includes(forbidden), false);
  }
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: fixture.direct.preview.definition }),
  );
  assert.ok(html.includes("SFTP"));
  assert.ok(html.includes("SHA256:synthetic-host"));
  assert.equal(html.includes("Rename may replace"), false);
});
test("direct, encrypted workflow and FTPS dispatch reviews match exact Go canonical metadata", () => {
  for (const f of Object.values(fixture)) {
    const p = preview(f);
    assert.equal(dispatchHash(p.definition), p.definition_hash);
    assert.equal(p.external_contact, false);
    assert.equal(p.grants_file_access, false);
    assert.equal(
      asDispatchReview(f.review, reviewer, f.summary).definition.delivery_hash,
      f.selection.definition_hash,
    );
    assert.equal(JSON.stringify(p).includes('"key_reference"'), false);
  }
});
test("even rehashed metadata cannot invent self approval, more attempts, another final path or an author policy", () => {
  for (const mutate of [
    (d) => (d.reviewer_id = d.author_id),
    (d) => d.attempt_limit++,
    (d) => (d.attempt_limit = 61),
    (d) => (d.namespace_root = "/other"),
    (d) => (d.effect.final_path += ".other"),
    (d) => (d.policy.mode = "author"),
  ]) {
    const f = fresh();
    mutate(f.preview.definition);
    f.preview.definition_hash = dispatchHash(f.preview.definition);
    assert.throws(() => preview(f));
  }
});
test("source, destination, key and workflow mutations cannot escape the owner-selected view even when rehashed", () => {
  for (const mutate of [
    (d) => (d.source.sha256 = "b".repeat(64)),
    (d) => (d.effect.address = "127.0.0.2:22"),
    (d) => (d.effect.key_reference_sha256 = "a".repeat(64)),
    (d) => (d.effect.workflow_binding.run_id = other),
    (d) => (d.effect.recipient_fingerprint = "c".repeat(40)),
    (d) => (d.delivery_hash = "d".repeat(64)),
  ]) {
    const f = fresh();
    mutate(f.preview.definition);
    f.preview.definition_hash = dispatchHash(f.preview.definition);
    assert.throws(() => preview(f));
  }
});
test("a stale policy cannot claim current approval or reviewability; attempted work cannot receive a fresh request", () => {
  for (const mutate of [
    (v) => {
      v.current_policy.revision++;
      v.current_approval = true;
    },
    (v) => {
      v.current_policy.revision++;
      v.reviewable = true;
    },
    (v) => v.attempts++,
    (v) => (v.state = "publishing"),
  ]) {
    const f = fresh();
    mutate(f.view);
    assert.throws(() => asDispatchView(f.view, f.view.id));
  }
});
test("dispatch history refuses unrelated actors, duplicate rows, wrong IDs and impossible terminal states", () => {
  const f = fresh();
  assert.equal(
    asDispatchPage({ reviews: [f.summary] }, reviewer).reviews.length,
    1,
  );
  assert.throws(() => asDispatchPage({ reviews: [f.summary] }, other));
  assert.throws(() =>
    asDispatchPage({ reviews: [f.summary, f.summary] }, owner),
  );
  assert.throws(() =>
    asDispatchReview(f.review, reviewer, { ...f.summary, id: other }),
  );
  assert.throws(() =>
    asDispatchPage(
      { reviews: [{ ...f.summary, state: "approved" }] },
      reviewer,
    ),
  );
});
test("exact original result recovery cannot substitute another delivery, review or transition", () => {
  const f = fresh(),
    r = { ...f.summary, state: "approved", revision: 2 },
    v = { resource: { kind: "outbound_dispatch_review", review: r } },
    x = {
      hash: r.definition_hash,
      id: r.id,
      delivery: r.delivery_id,
      state: "approved",
      revision: 2,
    };
  assert.equal(asDispatchResult(v, reviewer, x).state, "approved");
  for (const bad of [
    { ...x, delivery: other },
    { ...x, id: other },
    { ...x, state: "pending", revision: 1 },
  ])
    assert.throws(() => asDispatchResult(v, reviewer, bad));
});
test("key-reference values, unsafe counts and unsupported protocols are refused before rendering", () => {
  for (const mutate of [
    (d) => (d.effect.key_reference_sha256 = "/private/key"),
    (d) => (d.source.size_bytes = Number.MAX_SAFE_INTEGER + 1),
    (d) => (d.effect.protocol = "ftp"),
    (d) => (d.effect.workflow_binding.step_id = "../../outside"),
  ]) {
    const f = fresh();
    mutate(f.preview.definition);
    assert.throws(() => asDispatchDefinition(f.preview.definition));
  }
});
test("PeSIT review decodes one exact transfer and refuses weaker contracts", () => {
  const pesit = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 14;
    const e = d.effect;
    e.protocol = "pesit";
    e.address = "waarp.test:6330";
    e.user = "";
    e.directory = "";
    e.final_path = "in/ledger.bin|4711|261217140410";
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.pesit = {
      profile: "freightctl-pesit-send-tls-v1",
      server_name: "waarp.test",
      ca_sha256: "a".repeat(64),
      requester_id: "FREIGHTC",
      server_id: "WAARP",
      password_reference_sha256: "f".repeat(64),
      file_name: "in/ledger.bin",
      file_type: 0,
      record_length: 4096,
      transfer_id: 4711,
      created: "261217140410",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        confirmation: "ack-trans-end-counts",
        duplicates: "resend-same-name-same-bytes",
        payload: "binary-exact-octets",
      },
    };
    return d;
  };
  const d = pesit();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "PeSIT version E (hors SIT) over TLS 1.3",
    "Exact transfer (file name, transfer number, creation stamp)",
    "in/ledger.bin|4711|261217140410",
    "<code>FREIGHTC</code>",
    "<code>WAARP</code>",
    "binary records of at most 4096 bytes",
    "one copy of the same bytes",
  ])
    assert.ok(html.includes(expected), expected);
  const refused = [
    (d) => (d.effect.pesit.receiver_contract.confirmation = "ack-trans-end"),
    (d) =>
      (d.effect.pesit.receiver_contract.duplicates = "receiver-deduplicates"),
    (d) => (d.effect.pesit.receiver_contract.payload = "text"),
    (d) => (d.effect.pesit.transfer_id = 0),
    (d) => (d.effect.pesit.transfer_id = 16777216),
    (d) => (d.effect.pesit.created = "261317140410"),
    (d) => (d.effect.pesit.file_name = "../ledger.bin"),
    (d) => (d.effect.pesit.server_id = "FREIGHTC"),
    (d) => (d.effect.pesit.password = "secret"),
    (d) => (d.effect.final_path = "in/other.bin|4711|261217140410"),
    (d) => (d.effect.address = "localhost:443"),
    (d) => (d.effect.oftp2 = {}),
    (d) => (d.effect.host_fingerprint = "SHA256:abc"),
  ];
  for (const change of refused) {
    const bad = pesit();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const wrongSchema = pesit();
  wrongSchema.schema_version = 13;
  assert.throws(() => asDispatchDefinition(wrongSchema));
});
test("Microsoft Graph drive review decodes one exact item and refuses weaker contracts", () => {
  const graph = () => {
    const f = fresh("direct");
    const d = f.preview.definition;
    d.schema_version = 15;
    const e = d.effect;
    e.protocol = "msgraph-drive";
    e.address = "graph.microsoft.com:443";
    e.user = "66666666-7777-8888-9999-aaaaaaaaaaaa";
    e.directory = "";
    e.final_path = `Shared-Documents/inbound/${d.delivery_id}-${e.filename}`;
    e.host_fingerprint = "";
    e.key_fingerprint = "";
    e.key_reference_sha256 = "";
    e.recipient_fingerprint = "";
    delete e.encryption;
    delete e.workflow_binding;
    e.graph_drive = {
      profile: "freightctl-msgraph-drive-upload-v1",
      server_name: "graph.microsoft.com",
      token_address: "login.microsoftonline.com:443",
      token_server_name: "login.microsoftonline.com",
      content_address: "contoso.sharepoint.com:443",
      content_server_name: "partner.sharepoint.com",
      ca_sha256: "a".repeat(64),
      ca_reference_sha256: "b".repeat(64),
      credential_reference_sha256: "c".repeat(64),
      credential_sha256: "e".repeat(64),
      tenant_id: "11111111-2222-3333-4444-555555555555",
      client_id: "66666666-7777-8888-9999-aaaaaaaaaaaa",
      drive_id: "b!partner-drive",
      folder: "Shared-Documents/inbound",
      receiver_contract: {
        schema_version: 1,
        document_sha256: "d".repeat(64),
        visibility: "deferred-commit-session",
        overwrite: "conflict-fail",
        duplicates: "item-names-delivery-id",
        receipt: "quickxor-and-full-readback",
      },
    };
    return d;
  };
  const d = graph();
  assert.deepEqual(asDispatchDefinition(d), d);
  const html = renderToStaticMarkup(
    createElement(DispatchDetails, { d: asDispatchDefinition(d) }),
  );
  for (const expected of [
    "OneDrive or SharePoint through Microsoft Graph",
    "Exact item path in drive b!partner-drive",
    "<code>partner.sharepoint.com</code>",
    "<code>Shared-Documents/inbound</code>",
    "refuses if anything already has the name",
  ])
    assert.ok(html.includes(expected), expected);
  const refused = [
    (d) => (d.effect.graph_drive.receiver_contract.overwrite = "replace"),
    (d) => (d.effect.graph_drive.receiver_contract.visibility = "immediate"),
    (d) => (d.effect.graph_drive.tenant_id = "common"),
    (d) => (d.effect.graph_drive.drive_id = "../drive"),
    (d) => (d.effect.graph_drive.folder = "../outside"),
    (d) => (d.effect.graph_drive.content_server_name = "192.0.2.32"),
    (d) => (d.effect.graph_drive.token_address = "login:443"),
    (d) => (d.effect.graph_drive.client_secret = "secret"),
    (d) => (d.effect.user = "someone"),
    (d) => (d.effect.final_path = "Shared-Documents/inbound/other.csv"),
    (d) => (d.effect.pesit = {}),
  ];
  for (const change of refused) {
    const bad = graph();
    change(bad);
    assert.throws(() => asDispatchDefinition(bad), String(change));
  }
  const wrongSchema = graph();
  wrongSchema.schema_version = 14;
  assert.throws(() => asDispatchDefinition(wrongSchema));
});
test("PeSIT acknowledgements are shown as the partner's words and refuse unsafe shapes", () => {
  const ack = () => ({
    profile: "freightctl-pesit-message-tls-v1",
    requester_id: "WAARPACK",
    server_id: "FREIGHTCTL",
    file_name: "ledger.bin",
    file_type: 0,
    transfer_id: 14433877,
    created: "261217155814",
    text_sha256: "a".repeat(64),
    text_bytes: 16,
    text: "ACK 1 ledger.bin",
    text_truncated: false,
    authority_revision: 1,
  });
  const got = asPeSITAcknowledgements({ acknowledgements: [ack()] });
  assert.equal(got[0].text, "ACK 1 ledger.bin");
  const html = renderToStaticMarkup(
    createElement(PeSITAcknowledgements, { acks: got }),
  );
  for (const expected of [
    "<code>WAARPACK</code>",
    "transfer 14433877, acknowledgement of reception",
    "ACK 1 ledger.bin",
    "do not change the delivery",
  ])
    assert.ok(html.includes(expected), expected);
  assert.ok(
    renderToStaticMarkup(
      createElement(PeSITAcknowledgements, { acks: [] }),
    ).includes("No end-to-end acknowledgement"),
  );
  for (const mutate of [
    (a) => (a.text = "<script>x</script>\n"),
    (a) => (a.text = "x".repeat(2049)),
    (a) => (a.transfer_id = 16777216),
    (a) => (a.profile = "other"),
    (a) => (a.state = "delivered"),
    (a) => (a.text_sha256 = "not-a-hash"),
  ]) {
    const a = ack();
    mutate(a);
    assert.throws(
      () => asPeSITAcknowledgements({ acknowledgements: [a] }),
      String(mutate),
    );
  }
});

test("a delivery is cancelled only before anything is delivered, and the answer names only it", () => {
  const view = (state) => ({ state });
  for (const s of ["draft", "queued", "retry", "staging", "ambiguous"]) assert.equal(cancellableDeliveryOf(view(s)), true, s);
  for (const s of ["publishing", "blocked", "cancelled", "succeeded"]) assert.equal(cancellableDeliveryOf(view(s)), false, s);
  const id = "11111111-1111-4111-8111-111111111111";
  assert.deepEqual(asDeliveryChangedOf({ id, state: "cancelled", revision: 4, replayed: false }, id, 3, "cancelled"), { id, state: "cancelled", revision: 4, replayed: false });
  assert.equal(asDeliveryChangedOf({ id, state: "cancelled", revision: 4, replayed: true }, id, 3, "cancelled").replayed, true);
  for (const [name, v] of Object.entries({
    "another delivery": { id: "22222222-2222-4222-8222-222222222222", state: "cancelled", revision: 4, replayed: false },
    "not cancelled": { id, state: "queued", revision: 4, replayed: false },
    "another revision": { id, state: "cancelled", revision: 5, replayed: false },
    "no replayed flag": { id, state: "cancelled", revision: 4 },
    "the definition": { id, state: "cancelled", revision: 4, replayed: false, key_file: "/srv/keys/id" },
  })) assert.throws(() => asDeliveryChangedOf(v, id, 3, "cancelled"), undefined, name);
});

test("only a draft is queued, and the answer must say queued", () => {
  assert.equal(queueableDeliveryOf({ state: "draft" }), true);
  for (const s of ["queued", "retry", "staging", "publishing", "ambiguous", "cancelled", "succeeded"]) assert.equal(queueableDeliveryOf({ state: s }), false, s);
  const id = "11111111-1111-4111-8111-111111111111";
  assert.equal(asDeliveryChangedOf({ id, state: "queued", revision: 2, replayed: false }, id, 1, "queued").state, "queued");
  assert.throws(() => asDeliveryChangedOf({ id, state: "cancelled", revision: 2, replayed: false }, id, 1, "queued"));
});

test("only an uncertain AS2 delivery with a receiver replay contract offers the retry decision", () => {
  const view = structuredClone(fresh("direct").view);
  view.state = "ambiguous";
  view.attempts = 1;
  assert.equal(retryableAS2DeliveryOf(view), false);
  view.effect = { protocol: "as2", as2: { receiver_contract: { schema_version: 1, document_sha256: "a".repeat(64), duplicates: "exact-request-replays-committed-mdn", replay_until: "2030-01-01T00:00:00Z" } } };
  assert.equal(retryableAS2DeliveryOf(view), true);
  assert.equal(asDeliveryChangedOf({ id: view.id, state: "retry", revision: view.revision + 1, replayed: false }, view.id, view.revision, "retry").state, "retry");
  for (const change of [{ state: "succeeded" }, { attempts: 60 }, { effect: { ...view.effect, as2: { ...view.effect.as2, receiver_contract: undefined } } }])
    assert.equal(retryableAS2DeliveryOf({ ...view, ...change }), false);
  assert.equal(retryableAS2DeliveryOf({ ...view, effect: { protocol: "sftp" } }), false);
});

test("the delivery list decodes the caller's own rows in ID order and refuses anything else", () => {
  // Rows built from the direct fixture view: each ID also names its final
  // path, as an SFTP delivery's file is <delivery ID>-<name>.
  const base = fresh("direct").view,
    row = (n, extra = {}) => {
      const id = `000000a${n}-1111-4111-8111-111111111111`;
      return {
        id,
        definition_hash: base.definition_hash,
        state: "draft",
        revision: 1,
        attempts: 0,
        reason: "",
        changed_at: "2026-12-20T03:13:10.413738Z",
        source: structuredClone(base.source),
        effect: { ...structuredClone(base.effect), final_path: `/outbox/${id}-settlement.csv` },
        held_after_restore: false,
        ...extra,
      };
    },
    page = (rows, extra = {}) => ({ deliveries: rows, blocked_by_access_change: false, ...extra });
  const decoded = asDeliveryPage(page([row(1), row(2)], { next: row(2).id }), "", 2);
  assert.deepEqual(decoded.deliveries.map((d) => d.id), [row(1).id, row(2).id]);
  assert.equal(decoded.next, row(2).id);
  assert.equal(decoded.deliveries[0].effect.final_path, row(1).effect.final_path);
  // A row left out after next was chosen still leaves a valid page.
  assert.equal(asDeliveryPage(page([row(1)], { next: row(2).id }), "", 2).next, row(2).id);
  assert.equal(asDeliveryPage(page([], { blocked_by_access_change: true }), "", 2).blocked_by_access_change, true);
  assert.equal(asDeliveryPage(page([row(3)]), row(2).id, 2).deliveries.length, 1);
  for (const [name, v, after] of [
    ["out of order", page([row(2), row(1)]), ""],
    ["twice", page([row(1), row(1)]), ""],
    ["before after", page([row(1)]), row(2).id],
    ["more than the limit", page([row(1), row(2), row(3)]), ""],
    ["an unknown state", page([row(1, { state: "sent" })]), ""],
    ["more attempts", page([row(1, { attempts: 61 })]), ""],
    ["no reason", page([row(1, { reason: undefined })]), ""],
    ["a reason in the partner's words", page([row(1, { reason: "Sorry, we are closed!" })]), ""],
    ["a time of another try for a draft", page([row(1, { next_at: "2026-12-20T03:20:00Z" })]), ""],
    ["a waiting one without its time", page([row(1, { state: "retry", reason: "receiver_connection_failed" })]), ""],
    ["a waiting one at no time", page([row(1, { state: "retry", next_at: "soon" })]), ""],
    ["an unreadable time", page([row(1, { changed_at: "yesterday" })]), ""],
    ["another delivery's final path", page([row(1, { effect: row(2).effect })]), ""],
    ["the definition", page([row(1, { definition: {} })]), ""],
    ["a next behind the rows", page([row(2)], { next: row(1).id }), ""],
    ["a next that repeats the page", page([], { next: row(2).id }), row(2).id],
    ["no access flag", { deliveries: [row(1)] }, ""],
  ]) assert.throws(() => asDeliveryPage(v, after, 2), undefined, name);
  const waits = asDeliveryPage(page([row(1, { state: "retry", attempts: 60, reason: "receiver_connection_failed", next_at: "2026-12-20T03:20:00Z" })]), "", 2).deliveries[0];
  assert.equal(waits.next_at, "2026-12-20T03:20:00Z");
  // Filtered by state: every row must be in that state, so a page the
  // server did not filter is refused rather than shown as filtered; an
  // unknown state is refused before any row is read.
  assert.equal(asDeliveryPage(page([row(1, { state: "blocked" })]), "", 2, "blocked").deliveries[0].state, "blocked");
  assert.equal(asDeliveryPage(page([]), "", 2, "ambiguous").deliveries.length, 0);
  assert.throws(() => asDeliveryPage(page([row(1, { state: "blocked" }), row(2)]), "", 2, "blocked"), undefined, "a draft in a blocked page");
  assert.throws(() => asDeliveryPage(page([]), "", 2, "held"), undefined, "an unknown state");
  // Held after a restore only while blocked, and only as a boolean.
  assert.equal(asDeliveryPage(page([row(1, { state: "blocked", held_after_restore: true })]), "", 2).deliveries[0].held_after_restore, true);
  assert.throws(() => asDeliveryPage(page([row(1, { held_after_restore: true })]), "", 2), undefined, "a held draft");
  assert.throws(() => asDeliveryPage(page([row(1, { held_after_restore: "yes" })]), "", 2), undefined, "a held flag that is not a boolean");
  assert.throws(() => asDeliveryPage(page([row(1, { held_after_restore: undefined })]), "", 2), undefined, "no held flag");
});

test("only a delivery held after a restore is released, and it can be cancelled too", () => {
  assert.equal(releasableDeliveryOf({ state: "blocked", held_after_restore: true }), true);
  assert.equal(cancellableDeliveryOf({ state: "blocked", held_after_restore: true }), true);
  for (const v of [{ state: "blocked", held_after_restore: false }, { state: "blocked" }, { state: "queued", held_after_restore: false }, { state: "draft" }])
    assert.equal(releasableDeliveryOf(v), false, JSON.stringify(v));
  assert.equal(cancellableDeliveryOf({ state: "blocked", held_after_restore: false }), false);
  const id = "11111111-1111-4111-8111-111111111111";
  assert.equal(asDeliveryChangedOf({ id, state: "queued", revision: 3, replayed: false }, id, 2, "queued").state, "queued");
  // A view may say held only while the delivery is blocked.
  const view = structuredClone(fresh("direct").view);
  view.held_after_restore = true;
  assert.throws(() => asDispatchView(view, view.id));
  view.state = "blocked";
  view.reviewable = false;
  assert.equal(asDispatchView(view, view.id).held_after_restore, true);
  delete view.held_after_restore;
  assert.throws(() => asDispatchView(view, view.id));
});

