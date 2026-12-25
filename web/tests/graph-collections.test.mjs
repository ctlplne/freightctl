import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";

const bundle = await build({
  entryPoints: ["src/collections-types.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const p = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].contents).toString("base64")
);
const connection = () => ({
  id: "00000000-0000-0000-0000-000000000005",
  version: 1,
  definition_hash: "a".repeat(64),
  state: "active",
  revision: 1,
  address: "graph.microsoft.com:443",
  user: "66666666-7777-8888-9999-aaaaaaaaaaaa",
  directory: "/Shared-Documents/outbound",
  host_fingerprint: "",
  key_fingerprint: "",
  protocol: "msgraph-drive",
  graph_drive: {
    profile: "freightctl-msgraph-drive-collection-source-v1",
    server_name: "graph.microsoft.com",
    token_address: "login.microsoftonline.com:443",
    token_server_name: "login.microsoftonline.com",
    content_address: "contoso.sharepoint.com:443",
    content_server_name: "partner.sharepoint.com",
    ca_sha256: "b".repeat(64),
    ca_reference_sha256: "c".repeat(64),
    credential_reference_sha256: "d".repeat(64),
    credential_sha256: "e".repeat(64),
    tenant_id: "11111111-2222-3333-4444-555555555555",
    client_id: "66666666-7777-8888-9999-aaaaaaaaaaaa",
    drive_id: "b!partner-drive",
    read_only: true,
  },
});
const source = () => ({
  kind: "msgraph.collect",
  connection: { id: connection().id, version: 1, hash: "a".repeat(64) },
  manifest: "batch.ready.json",
  target_directory: "/received",
  completion_contract: "immutable-files-sha256-manifest-v1",
  max_files: 4,
  max_file_bytes: 1048576,
  max_total_bytes: 4194304,
});

test("OneDrive/SharePoint collection exposes exact read-only identities without credential inputs", () => {
  assert.deepEqual(p.asCollectionConnection(connection()), connection());
  assert.deepEqual(p.asCollectionSource(source()), source());
});

test("OneDrive/SharePoint review refuses secrets, write authority, mixed protocols and undated calendar manifests", () => {
  for (const mutate of [
    (c) => (c.graph_drive.read_only = false),
    (c) => (c.graph_drive.credential_reference = "/private/app.pem"),
    (c) => (c.graph_drive.client_secret = "secret"),
    (c) => (c.graph_drive.tenant_id = "common"),
    (c) => (c.graph_drive.content_server_name = "192.0.2.32"),
    (c) => (c.graph_drive.token_address = "login:443"),
    (c) => (c.user = "someone-else"),
    (c) => (c.host_fingerprint = "unexpected-ssh"),
    (c) => (c.directory = "/"),
    (c) => (c.dav = {}),
  ]) {
    const c = connection();
    mutate(c);
    assert.throws(() => p.asCollectionConnection(c), String(mutate));
  }
  // A calendar manifest must carry its due time; with it, the read-only
  // folder may wait for each slot's ready note.
  const scheduled = source();
  scheduled.completion_contract =
    "immutable-files-sha256-scheduled-manifest-v1";
  assert.throws(() => p.asCollectionSource(scheduled));
  scheduled.manifest = "ledger-{due_utc}.ready.json";
  assert.equal(p.asCollectionSource(scheduled).kind, "msgraph.collect");
});
