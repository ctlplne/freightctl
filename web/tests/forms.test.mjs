import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const T = await load("src/form-types.ts");
const { parseShareFragment } = await load("src/share-types.ts");
const { parseInvitationFragment } = await load("src/guest-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3), formID = id(4), workflowID = id(5), subID = id(6), fileID = id(7), runID = id(8);
const secret = "c".repeat(64), sha = "d".repeat(64), hash = "e".repeat(64);
const fields = [
  { id: "company", label: "Company", kind: "text", required: true, max_length: 200 },
  { id: "notes", label: "Notes", kind: "paragraph", required: false, max_length: 2000 },
  { id: "contact", label: "Email", kind: "email", required: true },
  { id: "amount", label: "Total", kind: "number", required: true },
  { id: "due", label: "Due", kind: "date", required: false },
  { id: "region", label: "Region", kind: "choice", required: true, options: ["EU", "US"] },
  { id: "consent", label: "I may share this", kind: "checkbox", required: true },
];
const form = (extra = {}) => ({
  id: formID, title: "Supplier invoices", instructions: "One invoice.\nPDF only.", fields, inbox: "/forms", max_bytes: 4096, extensions: [".csv", ".pdf"],
  workflow: { id: workflowID, version: 1, hash }, max_submissions: 3, submissions: 0, created_at: "2026-12-04T10:00:00Z", expires_at: "2026-12-05T10:00:00Z",
  state: "active", status: "open", revision: 1, last_operation: "publish", ...extra,
});
const submission = (extra = {}) => ({
  id: subID, form_id: formID, ordinal: 1, answers: { company: "Acme", consent: true }, file_name: "a.pdf", file_size: 10, file_sha256: sha,
  state: "started", file_id: fileID, run_id: runID, received_at: "2026-12-04T10:00:00Z", accepted_at: "2026-12-04T10:00:01Z", started_at: "2026-12-04T10:00:02Z", ...extra,
});
const input = { title: "Supplier invoices", instructions: "", fields: fields.map(({ max_length, ...f }) => f), inbox: "/forms", max_bytes: 4096, extensions: [".csv", ".pdf"],
  workflow: { id: workflowID, version: 1, hash }, max_submissions: 3, expires_in_seconds: 86400 };
function client(respond, session = true) {
  const api = new Api();
  if (session)
    api.session = {
      identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "x", permissions: ["read", "write", "workflow_execute"] },
      session: { id: id(9) },
      csrf_token: "csrf",
    };
  const calls = [];
  api.request = async (path, options, decode, timeout) => {
    calls.push({ path, options, timeout });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("form decoders accept the exact shapes and refuse inconsistent ones", () => {
  assert.equal(T.asForm(form()).status, "open");
  assert.equal(T.asForm(form({ state: "closed", status: "closed", last_operation: "close" })).status, "closed");
  assert.equal(T.asForm(form({ submissions: 3, status: "full", last_operation: "submit" })).status, "full");
  assert.equal(T.asForm(form({ recent_submissions: [submission()] })).recent_submissions.length, 1);
  for (const bad of [
    form({ extra: 1 }),
    form({ status: "closed" }),
    form({ state: "closed", status: "open" }),
    form({ status: "full" }),
    form({ submissions: 4 }),
    form({ extensions: [".pdf", ".csv"] }),
    form({ extensions: ["pdf"] }),
    form({ inbox: "/" }),
    form({ inbox: "/.freightctl/x" }),
    form({ title: "Invoices‮" }),
    form({ title: "" }),
    form({ instructions: "a\u0007b" }),
    form({ fields: [...fields, fields[0]] }),
    form({ fields: [{ id: "Company", label: "Company", kind: "text", required: true, max_length: 200 }] }),
    form({ fields: [{ id: "company", label: "Company", kind: "text", required: true }] }),
    form({ fields: [{ id: "r", label: "R", kind: "choice", required: true, options: ["EU"] }] }),
    form({ workflow: { id: workflowID, version: 1, hash: "x" } }),
    form({ recent_submissions: [submission({ form_id: id(12) })] }),
  ]) assert.throws(() => T.asForm(bad), /invalid_server_response/);
  assert.throws(() => T.asForm(form(), id(12)), /invalid_server_response/);
  assert.equal(T.asSubmission(submission({ state: "received", file_id: undefined, run_id: undefined, accepted_at: undefined, started_at: undefined })).state, "received");
  for (const bad of [
    submission({ run_id: undefined }),
    submission({ state: "accepted" }),
    submission({ state: "received", run_id: undefined, started_at: undefined }),
    submission({ answers: { Company: "x" } }),
    submission({ answers: { company: 1 } }),
    submission({ answers: [] }),
  ]) assert.throws(() => T.asSubmission(bad), /invalid_server_response/);
  // A file that intake checks still hold says so, and only while accepted.
  const waiting = { state: "accepted", run_id: undefined, started_at: undefined };
  for (const file_check of T.submissionChecks) assert.equal(T.asSubmission(submission({ ...waiting, file_check })).file_check, file_check);
  assert.equal("file_check" in T.asSubmission(submission(waiting)), false);
  for (const bad of [
    submission({ ...waiting, file_check: "released" }),
    submission({ ...waiting, file_check: "" }),
    submission({ file_check: "held" }),
    submission({ state: "received", file_id: undefined, run_id: undefined, accepted_at: undefined, started_at: undefined, file_check: "held" }),
  ]) assert.throws(() => T.asSubmission(bad), /invalid_server_response/);
  const issue = T.asFormIssue({ form: form(), link_secret: secret, replayed: false });
  assert.equal(issue.link_secret, secret);
  assert.equal(T.asFormIssue({ form: form(), replayed: true }).link_secret, undefined);
  assert.throws(() => T.asFormIssue({ form: form(), link_secret: secret, replayed: true }), /invalid_server_response/);
  assert.throws(() => T.asFormIssue({ form: form(), replayed: false }), /invalid_server_response/);
  // A passcode form shows its passcode once, beside the link; the owner's
  // view counts wrong passcodes, and only the fifth sets a lock.
  const guarded = form({ passcode_required: true });
  assert.equal(T.asFormIssue({ form: guarded, link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }).passcode, "K7M2Q-9XRTB");
  assert.equal(T.asForm(form({ passcode_required: true, passcode_failures: 5, locked_until: "2026-12-04T10:15:00Z", last_operation: "fail", revision: 2 })).locked_until, "2026-12-04T10:15:00Z");
  for (const bad of [
    { form: guarded, link_secret: secret, replayed: false },
    { form: guarded, link_secret: secret, passcode: "K7M2Q-9XRTU", replayed: false },
    { form: form(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false },
    { form: guarded, passcode: "K7M2Q-9XRTB", replayed: true },
  ]) assert.throws(() => T.asFormIssue(bad), /invalid_server_response/, JSON.stringify(bad));
  for (const bad of [
    form({ passcode_required: false }),
    form({ passcode_failures: 2 }),
    form({ passcode_required: true, passcode_failures: 4, locked_until: "2026-12-04T10:15:00Z" }),
    form({ passcode_required: true, passcode_failures: 6 }),
    form({ last_operation: "fail", revision: 2 }),
  ]) assert.throws(() => T.asForm(bad), /invalid_server_response/, JSON.stringify(bad));
  assert.throws(() => T.asFormList({ forms: [form()], limit: 100 }), /invalid_server_response/);
  const page = T.asFormSubmissionPage({ form: form(), submissions: [submission(), submission({ id: id(13), ordinal: 2 })], next_after: 2 }, formID, 0);
  assert.equal(page.next_after, 2);
  assert.throws(() => T.asFormSubmissionPage({ form: form(), submissions: [submission({ ordinal: 2 }), submission({ id: id(13), ordinal: 1 })], next_after: 0 }, formID, 0), /invalid_server_response/);
  assert.throws(() => T.asFormSubmissionPage({ form: form(), submissions: [submission()], next_after: 0 }, formID, 1), /invalid_server_response/);
  assert.throws(() => T.asFormSubmissionPage({ form: form(), submissions: [submission()], next_after: 5 }, formID, 0), /invalid_server_response/);
});

test("the public form shows only questions and limits, and receipts must match what was declared", () => {
  const view = { id: formID, title: "Supplier invoices", instructions: "", fields, max_bytes: 4096, extensions: [".pdf"], expires_at: "2026-12-05T10:00:00Z" };
  assert.equal(T.asPublicForm(view, formID).fields.length, 7);
  assert.throws(() => T.asPublicForm({ ...view, inbox: "/forms" }, formID), /invalid_server_response/);
  assert.throws(() => T.asPublicForm({ ...view, workflow: { id: workflowID } }, formID), /invalid_server_response/);
  assert.throws(() => T.asPublicForm(view, id(12)), /invalid_server_response/);
  assert.equal(T.asPublicForm({ ...view, passcode_required: true }, formID).passcode_required, true);
  assert.throws(() => T.asPublicForm({ ...view, passcode_required: false }, formID), /invalid_server_response/);
  const declared = { file_name: "a.pdf", file_size: 10, file_sha256: sha };
  const receipt = { id: subID, ordinal: 1, state: "received", ...declared, received_at: "2026-12-04T10:00:00Z", replayed: false };
  const r = T.asSubmissionReceipt(receipt, declared);
  assert.equal(r.ordinal, 1);
  assert.throws(() => T.asSubmissionReceipt({ ...receipt, file_sha256: hash }, declared), /invalid_server_response/);
  assert.throws(() => T.asSubmissionReceipt({ ...receipt, file_name: "b.pdf" }, declared), /invalid_server_response/);
  assert.equal(T.asFormSubmissionResult({ id: subID, ordinal: 1, state: "started", ...declared }, r).state, "started");
  assert.throws(() => T.asFormSubmissionResult({ id: subID, ordinal: 1, state: "received", ...declared }, r), /invalid_server_response/);
  assert.throws(() => T.asFormSubmissionResult({ id: subID, ordinal: 2, state: "started", ...declared }, r), /invalid_server_response/);
});

test("answers are checked like the server checks them", () => {
  const good = { company: "Acme", contact: "ap@example.com", amount: "-12.50", region: "EU", consent: true, notes: "line one\nline two", due: "2026-02-28" };
  assert.deepEqual(T.collectAnswers(fields, good), { answers: good });
  assert.deepEqual(T.collectAnswers(fields, { ...good, notes: "", due: "" }), { answers: { company: "Acme", contact: "ap@example.com", amount: "-12.50", region: "EU", consent: true } });
  for (const [field, value] of [
    ["company", ""],
    ["company", " Acme"],
    ["company", "Acme‮"],
    ["company", "a\nb"],
    ["contact", "Ann <ap@example.com>"],
    ["contact", "ap@example"],
    ["contact", "a@b@example.com"],
    ["amount", "1e3"],
    ["amount", "01"],
    ["amount", "-0"],
    ["amount", "1.1234567"],
    ["due", "2026-02-30"],
    ["due", "26-02-01"],
    ["region", "APAC"],
    ["consent", false],
    ["notes", "x\u0000"],
  ]) assert.deepEqual(T.collectAnswers(fields, { ...good, [field]: value }), { problems: [field] }, `${field}=${JSON.stringify(value)}`);
  assert.ok(T.validFormFileName("Invoice.PDF", [".pdf"]));
  for (const name of ["", ".pdf", "a/b.pdf", "a\\b.pdf", " a.pdf", "a.pdf ", "a.exe", "a.pdf‮", "x".repeat(252) + ".pdf"]) assert.equal(T.validFormFileName(name, [".pdf"]), false, name);
});

test("publish input, question IDs and extensions follow the server rules", () => {
  assert.ok(T.validFormInput(input));
  for (const change of [
    (i) => (i.title = " Invoices"),
    (i) => (i.inbox = "/"),
    (i) => (i.inbox = "forms"),
    (i) => (i.extensions = [".pdf", ".csv"]),
    (i) => (i.extensions = []),
    (i) => (i.max_bytes = 0),
    (i) => (i.max_bytes = 11 * 1024 ** 3),
    (i) => (i.expires_in_seconds = 60),
    (i) => (i.expires_in_seconds = 91 * 86400),
    (i) => (i.max_submissions = 10001),
    (i) => (i.workflow.hash = "x"),
    (i) => i.fields.push(i.fields[0]),
    (i) => (i.fields = Array.from({ length: 25 }, (_, n) => ({ id: "q" + n, label: "Q" + n, kind: "text", required: false }))),
  ]) {
    const copy = structuredClone(input);
    change(copy);
    assert.equal(T.validFormInput(copy), false, change.toString());
  }
  assert.equal(T.fieldIDFor("Company name", []), "company_name");
  assert.equal(T.fieldIDFor("Company name", ["company_name"]), "company_name_2");
  assert.equal(T.fieldIDFor("2026 total", []), "q_2026_total");
  assert.equal(T.fieldIDFor("???", []), "question");
  assert.equal(T.fieldIDFor("Société", []), "societe");
  assert.deepEqual(T.normalizeExtensions("PDF, .csv pdf"), [".csv", ".pdf"]);
  assert.equal(T.normalizeExtensions(".tar.gz"), null);
  assert.equal(T.normalizeExtensions(""), null);
});

test("the form link lives only in the fragment and never matches another link kind", () => {
  const f = { tenant, partner, form: formID, secret };
  const link = T.formLink("https://files.example", f);
  assert.equal(link, `https://files.example/#form=${tenant}/${partner}/${formID}/${secret}`);
  assert.deepEqual(T.parseFormFragment(new URL(link).hash), f);
  assert.equal(parseShareFragment(new URL(link).hash), null);
  assert.equal(parseInvitationFragment(new URL(link).hash), null);
  for (const bad of ["#form=x", `#form=${tenant}/${partner}/${formID}/${"C".repeat(64)}`, `#form=${tenant}/${partner}/${formID}`, `#share=${tenant}/${partner}/${formID}/${secret}`]) assert.equal(T.parseFormFragment(bad), null);
});

test("owner requests carry stable keys and the submitter's secret stays out of every URL", async () => {
  const { api, calls } = client((path) => {
    if (path.endsWith("/forms") ) return { form: form(), link_secret: secret, replayed: false };
    if (path.endsWith("/close")) return { form: form({ state: "closed", status: "closed", last_operation: "close", revision: 2 }), replayed: false };
    if (path.includes("/workflows/")) return { id: workflowID, version: 1, definition: { name: "Review" }, definition_hash: hash, state: "approved", revision: 2, approval_authority: 1 };
    throw new Error(path);
  });
  await api.publishForm(input, "n1");
  await api.publishForm(input, "n1");
  await api.publishForm(input, "n2");
  const keys = calls.map((c) => c.options.headers["Idempotency-Key"]);
  assert.equal(keys[0], keys[1]);
  assert.notEqual(keys[0], keys[2]);
  assert.match(keys[0], /^browser-share-form-publish-[0-9a-f]{64}$/);
  // The passcode choice is sent, and changes what the request means.
  const guarded = client(() => ({ form: form({ passcode_required: true }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  const issued = await guarded.api.publishForm({ ...input, passcode_required: true }, "n1");
  assert.equal(issued.passcode, "K7M2Q-9XRTB");
  assert.equal(JSON.parse(guarded.calls[0].options.body).passcode_required, true);
  assert.notEqual(guarded.calls[0].options.headers["Idempotency-Key"], keys[0]);
  assert.equal(JSON.parse(calls[0].options.body).passcode_required, undefined);
  await assert.rejects(api.publishForm({ ...input, inbox: "/" }, "n3"), /invalid_form_command/);
  const closed = await api.closeForm(formID, 1);
  assert.equal(closed.form.status, "closed");
  const w = await api.formWorkflow(workflowID, 1);
  assert.equal(w.hash, hash);
  const draft = client(() => ({ id: workflowID, version: 1, definition: { name: "Review" }, definition_hash: hash, state: "draft", revision: 1, approval_authority: 0 }));
  await assert.rejects(draft.api.formWorkflow(workflowID, 1), /form_workflow_not_approved/);
  assert.equal(api.formExportPath(formID), `/v1/tenants/${tenant}/partners/${partner}/forms/${formID}/submissions/export`);

  const fragment = { tenant, partner, form: formID, secret };
  const declared = { file_name: "a.pdf", file_size: 3, file_sha256: sha };
  const pub = client((path) => {
    if (path.endsWith("/view")) return { id: formID, title: "T", instructions: "", fields, max_bytes: 4096, extensions: [".pdf"], expires_at: "2026-12-05T10:00:00Z" };
    if (path.endsWith("/submissions")) return { id: subID, ordinal: 1, state: "received", ...declared, received_at: "2026-12-04T10:00:00Z", replayed: false };
    if (path.endsWith("/file")) return { id: subID, ordinal: 1, state: "started", ...declared };
    throw new Error(path);
  }, false);
  await pub.api.viewForm(fragment);
  const receipt = await pub.api.submitForm(fragment, "k-1", { company: "Acme" }, declared, [".pdf"]);
  const file = new File([new Uint8Array([1, 2, 3])], "a.pdf");
  const done = await pub.api.uploadFormFile(fragment, receipt, file);
  assert.equal(done.state, "started");
  for (const c of pub.calls) {
    assert.ok(c.path.startsWith(`/v1/shared/${tenant}/${partner}/forms/${formID}/`));
    assert.ok(!c.path.includes(secret));
    assert.equal(c.options.headers["X-CSRF-Token"], undefined);
  }
  assert.equal(JSON.parse(pub.calls[0].options.body).secret, secret);
  assert.equal(pub.calls[2].options.method, "PUT");
  assert.equal(pub.calls[2].options.body, file);
  assert.equal(pub.calls[2].options.headers["X-Freightctl-Form-Secret"], secret);
  await assert.rejects(pub.api.uploadFormFile(fragment, receipt, new File([new Uint8Array(4)], "a.pdf")), /form_file_invalid/);
  await assert.rejects(pub.api.submitForm(fragment, "k 2", {}, declared, [".pdf"]), /form_file_invalid/);
  await assert.rejects(pub.api.submitForm(fragment, "k-2", {}, { ...declared, file_name: "a.exe" }, [".pdf"]), /form_file_invalid/);
  // A passcode travels only in the body, like the link secret, and a
  // malformed one is refused before any request.
  await pub.api.submitForm(fragment, "k-3", { company: "Acme" }, declared, [".pdf"], "k7m2q-9xrtb");
  const sent = pub.calls.at(-1);
  assert.equal(JSON.parse(sent.options.body).passcode, "k7m2q-9xrtb");
  assert.ok(!sent.path.includes("k7m2q") && !JSON.stringify(sent.options.headers).includes("k7m2q"));
  const before = pub.calls.length;
  await assert.rejects(pub.api.submitForm(fragment, "k-4", {}, declared, [".pdf"], "not a code"), /form_passcode_rejected/);
  assert.equal(pub.calls.length, before);
});

test("a form freightctl emails carries its mail state for the owner, fitting the form", () => {
  const sent = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  assert.deepEqual(T.asForm(form({ mail: sent })).mail, sent);
  assert.deepEqual(T.asForm(form({ state: "closed", status: "closed", last_operation: "close", revision: 2, mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_unavailable" } })).mail.state, "recalled");
  for (const bad of [
    form({ mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } }),
    form({ submissions: 1, last_operation: "submit", revision: 2, mail: { address: "ana@partner.example", state: "sending" } }),
    form({ passcode_required: true, passcode_failures: 1, last_operation: "fail", revision: 2, mail: { address: "ana@partner.example", state: "sending" } }),
    form({ mail: { address: "ana@partner.example", state: "sending", outcome: "250 accepted" } }),
    form({ mail: { address: "ana@Partner.example", state: "sent", outcome: "250 accepted" } }),
  ]) assert.throws(() => T.asForm(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad.mail));
  assert.deepEqual(T.asFormList({ forms: [], limit: 200 }).mail_domains, []);
  assert.deepEqual(T.asFormList({ forms: [form({ mail: sent })], limit: 200, mail_domains: ["partner.example"] }).mail_domains, ["partner.example"]);
  const asked = { ...input, mail_to: "ana@partner.example" };
  assert.ok(T.validFormInput(asked) && !T.validFormInput({ ...input, mail_to: "nope" }));
  // The answer must show the email went exactly where it was asked to.
  assert.throws(() => T.asFormIssue({ form: form(), link_secret: secret, replayed: false }, asked), /invalid_server_response/);
  assert.throws(() => T.asFormIssue({ form: form({ mail: { ...sent, address: "bob@partner.example" } }), link_secret: secret, replayed: false }, asked), /invalid_server_response/);
  assert.throws(() => T.asFormIssue({ form: form({ mail: sent }), link_secret: secret, replayed: false }, input), /invalid_server_response/);
  assert.equal(T.asFormIssue({ form: form({ mail: sent }), link_secret: secret, replayed: false }, asked).form.mail.state, "sent");
});

test("the form's email address is part of the request and its key", async () => {
  const mailed = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  const { api, calls } = client(() => ({ form: form({ mail: mailed }), link_secret: secret, replayed: false }));
  await api.publishForm({ ...input, mail_to: "ana@partner.example" }, "nonce-1");
  assert.equal(JSON.parse(calls[0].options.body).mail_to, "ana@partner.example");
  const plain = client(() => ({ form: form(), link_secret: secret, replayed: false }));
  await plain.api.publishForm(input, "nonce-1");
  assert.equal(JSON.parse(plain.calls[0].options.body).mail_to, undefined);
  assert.notEqual(calls[0].options.headers["Idempotency-Key"], plain.calls[0].options.headers["Idempotency-Key"]);
  await assert.rejects(api.publishForm({ ...input, mail_to: "bad" }, "n"), /invalid_form_command/);
  assert.equal(calls.length, 1);
});

test("a form offers only the sizes this server stores", async () => {
  const bundle = await build({ entryPoints: ["src/forms.tsx"], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022", jsx: "automatic" });
  const { offeredFormSizes } = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
  // serve's default, 64 MiB: the round sizes up to it, then its own.
  assert.deepEqual(offeredFormSizes(64 << 20).map(([, n]) => n), [1048576, 10485760, 64 << 20]);
  assert.match(offeredFormSizes(64 << 20)[2][0], /^64\.0 MiB \(this server's largest\)$/);
  // Exactly a round size: no extra entry.
  assert.deepEqual(offeredFormSizes(1073741824).map(([, n]) => n), [1048576, 10485760, 104857600, 1073741824]);
  // Below the smallest round size: only the server's own.
  assert.deepEqual(offeredFormSizes(524288).map(([, n]) => n), [524288]);
});
