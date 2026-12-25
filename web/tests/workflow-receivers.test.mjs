import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const c = await load("src/collections-types.ts"), s = await load("src/schedules-types.ts"), a = await load("src/outbound-approvals-types.ts"), h = await load("src/crypto.ts");
// Written by internal/workflow TestTheConsoleReadsWhatTheServerWritesAboutReceivers.
const all = JSON.parse(readFileSync(new URL("fixtures/workflow-receivers.json", import.meta.url), "utf8"));
const clone = (v) => JSON.parse(JSON.stringify(v));

test("the console reads connections and steps over every storage protocol", () => {
  assert.deepEqual(all.map((x) => x.protocol).sort(), ["azure-blob", "gcs", "msgraph-drive", "nats-jetstream", "s3", "smb", "webdav"]);
  for (const x of all) {
    const connection = c.asCollectionConnection(x.connection);
    assert.deepEqual(connection, x.connection, x.protocol);
    assert.equal(c.stepKind(connection), x.protocol + ".deliver");
    const workflow = c.asWorkflowDefinition(x.workflow);
    assert.equal(workflow.steps[0].kind, x.protocol + ".deliver");
    const [effect] = c.effectsForWorkflow([x.effect], workflow);
    assert.deepEqual(effect, x.effect, x.protocol);
    assert.equal(h.digestBytes(s.canonicalWorkflowBytes(effect)), x.effect_sha256, x.protocol);
    assert.ok(effect.receiver.final_path.includes("<delivery UUID>"), x.protocol);
    // The second person sees the run, and signs the digest that the server has.
    const review = a.asDispatchDefinition(x.review);
    assert.deepEqual(review, x.review, x.protocol);
    assert.equal(a.dispatchHash(review), x.review_sha256, x.protocol);
    assert.equal(review.effect.workflow_binding.step_id, "send");
  }
});

test("the console refuses a step that shows two receivers, or another one than its connection", () => {
  const refuses = (what, change) => {
    for (const x of all) {
      const bad = clone(x);
      if (change(bad) === false) continue;
      assert.throws(() => { c.asCollectionConnection(bad.connection); c.effectsForWorkflow([bad.effect], c.asWorkflowDefinition(bad.workflow)); }, /invalid_server_response/, `${what}: ${x.protocol}`);
    }
  };
  refuses("another address in short", (x) => (x.effect.address = "elsewhere.example:443"));
  refuses("another address in the connection", (x) => (x.connection.address = "elsewhere.example:443"));
  refuses("another protocol in short", (x) => (x.effect.protocol = x.protocol === "s3" ? "gcs" : "s3"));
  refuses("another step kind", (x) => (x.workflow.steps[0].kind = x.protocol === "s3" ? "gcs.deliver" : "s3.deliver"));
  refuses("no receiver", (x) => delete x.effect.receiver);
  refuses("a host key", (x) => (x.effect.host_fingerprint = "SHA256:" + "Q".repeat(43)));
  refuses("another filename", (x) => (x.effect.receiver.filename = "other.csv"));
  refuses("another place", (x) => (x.effect.receiver.final_path = "somewhere/else"));
  refuses("a binding before there is a run", (x) => (x.effect.receiver.workflow_binding = x.review.effect.workflow_binding));
  refuses("an unknown field", (x) => (x.effect.note = "x"));
  refuses("an unknown field of the connection", (x) => (x.connection.note = "x"));
  refuses("recipient encryption", (x) => (x.workflow.steps[0].encryption = { key: x.workflow.steps[0].connection, profile: "seipd-v1-aes256" }));
  refuses("another user", (x) => (x.effect.user = "root"));
  for (const kind of ["as2.deliver", "s3", "s3.collect", ".deliver", "constructor.deliver"]) refuses(kind, (x) => (x.workflow.steps[0].kind = kind));
});

test("files are collected from some connections and sent to others", () => {
  const graph = { local: undefined, dav: undefined, graph_drive: { drive_id: "b!1" }, protocol: "msgraph-drive" };
  assert.equal(c.stepKind(graph), undefined);
  assert.equal(c.stepKind({ dav: {}, protocol: "webdav" }), undefined);
  assert.equal(c.stepKind({ local: {}, protocol: "local" }), undefined);
  assert.equal(c.stepKind({}), "sftp.deliver");
  assert.equal(c.stepKind({ protocol: "ftps" }), "ftps.deliver");
});

test("a received file goes on over every storage protocol", async () => {
  const o = await load("src/artifact-onward-types.ts");
  const read = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), "utf8"));
  const { review } = read("fixtures/artifact-onward.json");
  const named = read("../../docs/api/artifact-onward.openapi.json").components.schemas.OnwardEffect.properties.protocol.enum;
  for (const protocol of all.map((x) => x.protocol)) assert.ok(named.includes(protocol), protocol);
  for (const protocol of named) {
    const v = clone(review);
    v.effects[0].protocol = protocol;
    assert.equal(o.asOnwardReview(v, v.request).effects[0].protocol, protocol);
  }
  for (const protocol of ["as2", "S3", "toString", "", null, ["s3"]]) {
    const v = clone(review);
    v.effects[0].protocol = protocol;
    assert.throws(() => o.asOnwardReview(v, v.request), undefined, String(protocol));
  }
});
