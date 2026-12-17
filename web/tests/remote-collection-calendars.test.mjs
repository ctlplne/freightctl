import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { build } from "esbuild";

const bundle = await build({
  entryPoints: ["src/schedules-types.ts"],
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
const fixture = JSON.parse(
  await readFile(
    new URL("fixtures/local-scheduled-arrivals.json", import.meta.url),
    "utf8",
  ),
);

// The reviewed connections a WebDAV and a OneDrive/SharePoint calendar
// source show in review (the same public shapes the collection review uses).
const connections = {
  "webdav.collect": {
    protocol: "webdav",
    address: "127.0.0.1:9443",
    user: "",
    directory: "/inbox",
    dav: {
      profile: "freightctl-webdav-collection-source-v1",
      server_name: "localhost",
      ca_sha256: "b".repeat(64),
      ca_reference_sha256: "c".repeat(64),
      token_reference_sha256: "d".repeat(64),
      read_only: true,
    },
  },
  "msgraph.collect": {
    protocol: "msgraph-drive",
    address: "192.0.2.30:443",
    user: "66666666-7777-8888-9999-aaaaaaaaaaaa",
    directory: "/Shared-Documents/outbound",
    graph_drive: {
      profile: "freightctl-msgraph-drive-collection-source-v1",
      server_name: "graph.microsoft.com",
      token_address: "192.0.2.31:443",
      token_server_name: "login.microsoftonline.com",
      content_address: "192.0.2.32:443",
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
  },
};

function definition(kind) {
  const d = structuredClone(fixture.waiting.schedule.definition);
  const local = d.collection.source_connection;
  const remote = connections[kind];
  d.source.kind = kind;
  d.collection.source.kind = kind;
  d.collection.source_connection = {
    id: local.id,
    version: local.version,
    definition_hash: local.definition_hash,
    state: local.state,
    revision: local.revision,
    address: remote.address,
    user: remote.user,
    directory: remote.directory,
    host_fingerprint: "",
    key_fingerprint: "",
    protocol: remote.protocol,
    ...(remote.dav ? { dav: structuredClone(remote.dav) } : {}),
    ...(remote.graph_drive
      ? { graph_drive: structuredClone(remote.graph_drive) }
      : {}),
  };
  return d;
}

test("WebDAV and OneDrive/SharePoint folders can wait for a due-named ready manifest", () => {
  for (const kind of ["webdav.collect", "msgraph.collect"]) {
    const d = p.asScheduleDefinition(definition(kind));
    assert.equal(d.source.kind, kind);
    assert.equal(d.collection.source.kind, kind);
    assert.equal(
      d.collection.source.completion_contract,
      "immutable-files-sha256-scheduled-manifest-v1",
    );
    assert.equal(d.source.recursive, false);
    assert.equal(d.effects.length, 0);
  }
});

test("a remote calendar keeps its kind bound to the exact reviewed protocol and dated manifest", () => {
  for (const kind of ["webdav.collect", "msgraph.collect"]) {
    for (const mutate of [
      // The step kind and the reviewed connection must name one protocol.
      (d) =>
        (d.collection.source_connection.protocol =
          kind === "webdav.collect" ? "msgraph-drive" : "webdav"),
      (d) => {
        d.source.kind = d.collection.source.kind =
          kind === "webdav.collect" ? "msgraph.collect" : "webdav.collect";
      },
      (d) => {
        d.source.kind = d.collection.source.kind = "sftp.collect";
      },
      // A calendar cannot recurse or wait for an undated or manual manifest.
      (d) => (d.source.recursive = true),
      (d) =>
        (d.collection.source.completion_contract =
          "immutable-files-sha256-manifest-v1"),
      (d) => {
        d.source.filename_pattern = d.collection.source.manifest =
          "settlement.ready.json";
      },
      // The source connection must stay active and read-only.
      (d) => (d.collection.source_connection.state = "revoked"),
    ]) {
      const d = definition(kind);
      mutate(d);
      assert.throws(() => p.asScheduleDefinition(d), kind + " " + mutate);
    }
  }
});
