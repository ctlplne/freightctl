import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const {
  asRegistrationForm, asRegistrationFormIssue, asRegistrationRequest, asRegistrationOverview, asRegistrationApproval, asPublicRegistrationForm, asRegistrationClaim,
  asRegistrationStatus, parseRegistrationFragment, parseRequestFragment, registrationLink, requestLink, validRegistrationInput, validRegistrationFormInput,
} = await load("src/guest-registration-types.ts");
const { parseInvitationFragment } = await load("src/guest-types.ts");
const { parseShareFragment } = await load("src/share-types.ts");
const { parseFormFragment } = await load("src/form-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-2222-4222-8222-222222222222";
const tenant = id(1), partner = id(2), me = id(3), formID = id(4), requestID = id(5), guestID = id(6), invitationID = id(7), manager = id(8);
const secret = "c".repeat(64), claim = "d".repeat(64);
const form = (extra = {}) => ({
  id: formID, inviter_id: me, label: "Supplier invoice uploads", namespace_root: "/suppliers/inbound", permissions: ["list", "write"], guest_expires_in_seconds: 3 * 86400,
  created_at: "2026-12-18T10:00:00Z", expires_at: "2026-12-25T10:00:00Z", max_requests: 10, requests: 2, pending_requests: 1, state: "open", status: "open", revision: 3,
  last_operation: "request", ...extra,
});
const request = (extra = {}) => ({
  id: requestID, form_id: formID, form_label: "Supplier invoice uploads", inviter_id: me, ordinal: 1, name: "Dana Supplier", email: "dana@supplier.example",
  organization: "Supplier Ltd", message: "Monthly invoices.\nThank you.", created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", state: "pending",
  status: "pending", decided_by: null, decided_at: null, guest_id: null, invitation_id: null, revision: 1, ...extra,
});
const approvedRequest = (extra = {}) =>
  request({ state: "approved", status: "approved", decided_by: me, decided_at: "2026-12-18T11:00:00Z", guest_id: guestID, invitation_id: invitationID, revision: 2, ...extra });
const invitation = (extra = {}) => ({ id: invitationID, purpose: "invite", state: "pending", status: "pending", passcode_failures: 0, created_at: "2026-12-18T11:00:00Z", expires_at: "2026-12-19T11:00:00Z", ...extra });
const guest = (extra = {}) => ({
  id: guestID, inviter_id: me, label: "Dana Supplier", namespace_root: "/suppliers/inbound", permissions: ["list", "write"], created_at: "2026-12-18T11:00:00Z",
  expires_at: "2026-12-21T11:00:00Z", state: "invited", status: "invited", revision: 1, last_operation: "invite", invitations: [invitation()], ...extra,
});
const delegation = { inviter_id: me, folders: ["/suppliers"], permissions: ["list", "read", "write"], max_days: 7, max_guests: 5, state: "active", granted_by: manager, revision: 1, open_guests: 0 };
function client(respond, session = true) {
  const api = new Api();
  if (session) {
    api.session = {
      identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "x", permissions: ["list", "read", "write"] },
      session: { id: id(9) },
      csrf_token: "csrf",
    };
  }
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("sign-up decoders accept the exact shapes and refuse inconsistent ones", () => {
  assert.equal(asRegistrationForm(form()).status, "open");
  assert.equal(asRegistrationForm(form({ state: "closed", status: "closed", last_operation: "close" })).status, "closed");
  for (const bad of [
    form({ extra: 1 }),
    form({ requests: 11 }),
    form({ pending_requests: 3 }),
    form({ state: "closed", status: "open" }),
    form({ state: "open", status: "closed" }),
    form({ status: "paused" }),
    form({ namespace_root: "/suppliers/" }),
    form({ permissions: ["write", "list"] }),
    form({ guest_expires_in_seconds: 31 * 86400 }),
  ]) assert.throws(() => asRegistrationForm(bad), /invalid_server_response/);
  assert.equal(asRegistrationRequest(request()).message, "Monthly invoices.\nThank you.");
  assert.equal(asRegistrationRequest(request({ organization: "", message: "" })).organization, "");
  assert.equal(asRegistrationRequest(request({ status: "expired" })).status, "expired");
  assert.equal(asRegistrationRequest(approvedRequest()).guest_id, guestID);
  for (const bad of [
    request({ extra: 1 }),
    request({ name: "" }),
    request({ name: "Dana ‮admin" }),
    request({ organization: "tab\there" }),
    request({ message: "bell\u0007" }),
    request({ decided_by: me }),
    request({ state: "declined", status: "declined", decided_by: me, decided_at: null }),
    request({ state: "approved", status: "approved", decided_by: me, decided_at: "2026-12-18T11:00:00Z" }),
    approvedRequest({ invitation_id: null }),
    request({ state: "declined", status: "expired", decided_by: me, decided_at: "2026-12-18T11:00:00Z" }),
  ]) assert.throws(() => asRegistrationRequest(bad), /invalid_server_response/);
  const overview = asRegistrationOverview({ account_manager: false, inviter: true, forms: [form()], requests: [request()] });
  assert.equal(overview.requests[0].email, "dana@supplier.example");
  assert.throws(() => asRegistrationOverview({ account_manager: false, inviter: true, forms: [], requests: [], extra: 1 }), /invalid_server_response/);
  assert.equal(asRegistrationFormIssue({ form: form(), link_secret: secret, replayed: false }).link_secret, secret);
  assert.equal(asRegistrationFormIssue({ form: form(), replayed: true }).link_secret, undefined);
  for (const bad of [{ form: form(), replayed: false }, { form: form(), link_secret: secret, replayed: true }, { form: form(), link_secret: "short", replayed: false }])
    assert.throws(() => asRegistrationFormIssue(bad), /invalid_server_response/);
});

test("an approval binds exactly the asked-for guest and its invitation, and shows the passcode once", () => {
  const a = asRegistrationApproval({ request: approvedRequest(), guest: guest(), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: false }, requestID);
  assert.equal(a.passcode, "K7M2Q-9XRTB");
  assert.equal(asRegistrationApproval({ request: approvedRequest(), guest: guest(), invitation: invitation(), replayed: true }, requestID).passcode, undefined);
  for (const bad of [
    { request: approvedRequest(), guest: guest(), invitation: invitation(), replayed: false },
    { request: approvedRequest(), guest: guest(), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: true },
    { request: approvedRequest(), guest: guest({ label: "Someone Else" }), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: false },
    { request: approvedRequest({ guest_id: id(99) }), guest: guest(), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: false },
    { request: request(), guest: guest(), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: false },
    { request: approvedRequest(), guest: guest(), invitation: invitation(), passcode: "k7m2q9xrtb", replayed: false },
  ]) assert.throws(() => asRegistrationApproval(bad, requestID), /invalid_server_response/);
  assert.throws(() => asRegistrationApproval({ request: approvedRequest(), guest: guest(), invitation: invitation(), replayed: true }, id(98)), /invalid_server_response/);
});

test("the public shapes reveal only what the person needs and bind the right form and request", () => {
  const view = { id: formID, label: "Supplier invoice uploads", permissions: ["list", "write"], guest_expires_in_seconds: 3 * 86400, expires_at: "2026-12-25T10:00:00Z", proof_bits: 16 };
  assert.equal(asPublicRegistrationForm(view, formID).label, "Supplier invoice uploads");
  // The difficulty is the server's, bounded to what a browser can solve.
  assert.equal(asPublicRegistrationForm({ ...view, proof_bits: 19 }, formID).proof_bits, 19);
  for (const bits of [15, 23, 16.5, "16"]) assert.throws(() => asPublicRegistrationForm({ ...view, proof_bits: bits }, formID), /invalid_server_response/);
  assert.throws(() => asPublicRegistrationForm({ ...view, namespace_root: "/suppliers/inbound" }, formID), /invalid_server_response/);
  assert.throws(() => asPublicRegistrationForm(view, id(99)), /invalid_server_response/);
  const receipt = { request_id: requestID, form_id: formID, created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", replayed: false, claim };
  assert.equal(asRegistrationClaim(receipt, formID).claim, claim);
  assert.equal(asRegistrationClaim({ ...receipt, replayed: true, claim: undefined }, formID).claim, undefined);
  for (const bad of [{ ...receipt, claim: undefined }, { ...receipt, replayed: true }, { ...receipt, claim: "short" }]) assert.throws(() => asRegistrationClaim(bad, formID), /invalid_server_response/);
  assert.throws(() => asRegistrationClaim(receipt, id(99)), /invalid_server_response/);
  const pending = { request_id: requestID, state: "pending", status: "pending", created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", invitation: null };
  assert.equal(asRegistrationStatus(pending, requestID).status, "pending");
  const approved = { ...pending, state: "approved", status: "approved", invitation: { id: invitationID, status: "pending", expires_at: "2026-12-19T11:00:00Z" } };
  assert.equal(asRegistrationStatus(approved, requestID).invitation.id, invitationID);
  for (const bad of [{ ...pending, invitation: approved.invitation }, { ...approved, invitation: null }, { ...pending, status: "declined" }, { ...approved, extra: 1 }])
    assert.throws(() => asRegistrationStatus(bad, requestID), /invalid_server_response/);
});

test("sign-up and request links are fragments no other link page claims", () => {
  const f = { tenant, partner, form: formID, secret };
  const link = registrationLink("https://files.example.com", f);
  assert.equal(link, `https://files.example.com/#register=${tenant}/${partner}/${formID}/${secret}`);
  assert.deepEqual(parseRegistrationFragment(new URL(link).hash), f);
  const r = { tenant, partner, request: requestID, claim };
  const back = requestLink("https://files.example.com", r);
  assert.deepEqual(parseRequestFragment(new URL(back).hash), r);
  for (const hash of [new URL(link).hash, new URL(back).hash]) {
    assert.equal(parseInvitationFragment(hash), null);
    assert.equal(parseShareFragment(hash), null);
    assert.equal(parseFormFragment(hash), null);
  }
  assert.equal(parseRegistrationFragment(new URL(back).hash), null);
  assert.equal(parseRequestFragment(new URL(link).hash), null);
  for (const hash of [`#register=${tenant}/${partner}/${formID}/${secret.slice(1)}`, `#register=${tenant}/${partner}/${formID}/${secret.toUpperCase()}`, `#register=x/${partner}/${formID}/${secret}`])
    assert.equal(parseRegistrationFragment(hash), null);
});

test("the browser checks details the way the server does before sending", async () => {
  const ok = { name: "Dana Supplier", email: "dana@supplier.example", organization: "", message: "Line one\nLine two" };
  assert.equal(validRegistrationInput(ok), true);
  for (const bad of [
    { ...ok, name: "" },
    { ...ok, name: " Dana" },
    { ...ok, name: "Dana ‮admin" },
    { ...ok, name: "René" },
    { ...ok, email: "dana" },
    { ...ok, email: "Dana <dana@supplier.example>" },
    { ...ok, email: "dana@localhost" },
    { ...ok, organization: "Ltd " },
    { ...ok, message: "bell\u0007" },
    { ...ok, message: "m".repeat(2001) },
  ]) assert.equal(validRegistrationInput(bad), false, JSON.stringify(bad).slice(0, 80));
  const input = { label: "Supplier invoice uploads", namespace_root: "/suppliers/inbound", permissions: ["list", "write"], guest_expires_in_seconds: 3 * 86400, expires_in_seconds: 7 * 86400, max_requests: 10 };
  assert.equal(validRegistrationFormInput(input, delegation), true);
  for (const bad of [
    { ...input, namespace_root: "/internal" },
    { ...input, guest_expires_in_seconds: 8 * 86400 },
    { ...input, expires_in_seconds: 31 * 86400 },
    { ...input, max_requests: 201 },
    { ...input, permissions: ["write", "list"] },
  ]) assert.equal(validRegistrationFormInput(bad, delegation), false);
  assert.equal(validRegistrationFormInput(input, { ...delegation, state: "withdrawn" }), false);

  // The inviter's calls carry stable keys; the person's carry no session.
  const { api, calls } = client((path) => {
    if (path.endsWith("/guest-registration-forms")) return { form: form({ requests: 0, pending_requests: 0, last_operation: "publish", revision: 1 }), link_secret: secret, replayed: false };
    if (path.endsWith("/approve")) return { request: approvedRequest(), guest: guest(), invitation: invitation(), passcode: "K7M2Q-9XRTB", replayed: false };
    throw new Error(path);
  });
  await api.publishGuestRegistrationForm(input, "nonce-1");
  await api.publishGuestRegistrationForm(input, "nonce-1");
  assert.equal(calls[0].options.headers["Idempotency-Key"], calls[1].options.headers["Idempotency-Key"]);
  assert.match(calls[0].options.headers["Idempotency-Key"], /^browser-share-guest-registration-publish-[0-9a-f]{64}$/);
  await assert.rejects(api.publishGuestRegistrationForm({ ...input, max_requests: 0 }, "nonce-2"), /invalid_registration/);
  await api.approveGuestRegistration(requestID, 1, 86400);
  assert.equal(calls[2].path, `/v1/tenants/${tenant}/partners/${partner}/guest-registration-requests/${requestID}/approve`);
  assert.equal(calls[2].options.body, JSON.stringify({ invitation_expires_in_seconds: 86400 }));
  await assert.rejects(api.approveGuestRegistration(requestID, 1, 60), /invalid_registration/);
  const visitor = client((path) => {
    if (path.endsWith("/view")) return { id: formID, label: "Supplier invoice uploads", permissions: ["list", "write"], guest_expires_in_seconds: 3 * 86400, expires_at: "2026-12-25T10:00:00Z", proof_bits: 16 };
    if (path.endsWith("/requests")) return { request_id: requestID, form_id: formID, created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", replayed: false, claim };
    if (path.endsWith("/status")) return { request_id: requestID, state: "pending", status: "pending", created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", invitation: null };
    throw new Error(path);
  }, false);
  const fragment = { tenant, partner, form: formID, secret };
  await visitor.api.viewGuestRegistration(fragment);
  const got = await visitor.api.submitGuestRegistration(fragment, "key-1", ok);
  assert.equal(got.claim, claim);
  // The request carries a proof of work for exactly this request.
  const sent = JSON.parse(visitor.calls[1].options.body);
  const { proof_window, proof_nonce, ...plain } = sent;
  assert.deepEqual(plain, { secret, key: "key-1", ...ok });
  assert.ok(Number.isSafeInteger(proof_window) && /^[0-9a-z]{1,32}$/.test(proof_nonce));
  assert.equal(visitor.calls[1].path, `/v1/shared/${tenant}/${partner}/registration-forms/${formID}/requests`);
  await assert.rejects(visitor.api.submitGuestRegistration(fragment, "key-2", { ...ok, email: "nope" }), /invalid_registration/);
  await visitor.api.guestRegistrationStatus({ tenant, partner, request: requestID, claim });
  assert.deepEqual(JSON.parse(visitor.calls[2].options.body), { claim });
  for (const call of visitor.calls) assert.ok(!call.path.includes(secret) && !call.path.includes(claim), "a secret appeared in a URL path");
});

test("the sign-up proof hashes exactly the server's bytes and meets its difficulty (internal/api TestSignupProofBindsTheFormWindowKeyAndContents)", async () => {
  const c = await load("src/crypto.ts");
  const { createHash } = await import("node:crypto");
  const form = "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d";
  const message = c.signupProofMessage([form, "2970000", "dana-1", "Dana Süpplier", "dana@supplier.example", "Supplier Ltd", "Monthly invoices <for> Acme.\nThank you.", "z9"]);
  assert.equal(createHash("sha256").update(message).digest("hex"), "5af22662d36a4f818c0cf3c584db6093dab7c21f048cf66a3606f207a263cda6");
  const input = { name: "Dana", email: "dana@supplier.example", organization: "", message: "" };
  const now = 1_782_000_000_000;
  const proof = await c.signupProof(form, "dana-1", input, now);
  assert.equal(proof.proof_window, Math.floor(now / 1000 / 600));
  assert.match(proof.proof_nonce, /^[0-9a-z]{1,32}$/);
  const digest = createHash("sha256").update(c.signupProofMessage([form, String(proof.proof_window), "dana-1", input.name, input.email, input.organization, input.message, proof.proof_nonce])).digest();
  assert.ok(digest[0] === 0 && digest[1] === 0, "fewer than 16 leading zero bits");
  // A busy form asks for more: 18 bits means the third byte starts with
  // two zero bits too.
  const harder = await c.signupProof(form, "dana-1", input, now, 18);
  const hard = createHash("sha256").update(c.signupProofMessage([form, String(harder.proof_window), "dana-1", input.name, input.email, input.organization, input.message, harder.proof_nonce])).digest();
  assert.ok(hard[0] === 0 && hard[1] === 0 && hard[2] < 0x40, "fewer than 18 leading zero bits");
  for (const bits of [15, 23, 16.5]) await assert.rejects(c.signupProof(form, "dana-1", input, now, bits), /invalid proof difficulty/);
});

test("a busy form's refusal reads the form's difficulty again and solves the proof once more", async () => {
  // Api and ApiError from one bundle, so the refusal is the class Api knows.
  const together = await build({ stdin: { contents: 'export { Api } from "./src/api.ts"; export { ApiError } from "./src/types.ts";', resolveDir: new URL("..", import.meta.url).pathname, loader: "ts" },
    bundle: true, write: false, format: "esm", target: "es2022" });
  const { Api, ApiError } = await import("data:text/javascript;base64," + Buffer.from(together.outputFiles[0].contents).toString("base64"));
  const api = new Api();
  const calls = [];
  let refused = false;
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    if (path.endsWith("/view")) return decode({ id: formID, label: "Supplier invoice uploads", permissions: ["list", "write"], guest_expires_in_seconds: 3 * 86400, expires_at: "2026-12-25T10:00:00Z", proof_bits: 17 });
    if (!refused) {
      refused = true;
      throw new ApiError("registration_proof_too_weak", 400);
    }
    return decode({ request_id: requestID, form_id: formID, created_at: "2026-12-18T10:05:00Z", expires_at: "2026-12-25T10:05:00Z", replayed: false, claim });
  };
  const input = { name: "Dana", email: "dana@supplier.example", organization: "", message: "" };
  const got = await api.submitGuestRegistration({ tenant, partner, form: formID, secret }, "key-busy", input, 16);
  assert.equal(got.claim, claim);
  assert.deepEqual(calls.map((c) => c.path.split("/").pop()), ["requests", "view", "requests"]);
  const second = JSON.parse(calls[2].options.body);
  const { createHash } = await import("node:crypto");
  const c = await load("src/crypto.ts");
  const digest = createHash("sha256").update(c.signupProofMessage([formID, String(second.proof_window), "key-busy", input.name, input.email, input.organization, input.message, second.proof_nonce])).digest();
  assert.ok(digest[0] === 0 && digest[1] === 0 && digest[2] < 0x80, "the second proof has fewer than 17 leading zero bits");
});

test("an approval's emailed passcode is part of the request and its key, and goes only to the request's own address", async () => {
  const email = approvedRequest().email;
  const sent = { address: email, state: "sent", outcome: "250 accepted" };
  const answer = (mail) => ({ request: approvedRequest(), guest: guest(), invitation: invitation(mail ? { mail } : {}), passcode: "K7M2Q-9XRTB", replayed: false });
  const mailed = client(() => answer(sent));
  const a = await mailed.api.approveGuestRegistration(requestID, 1, 86400, true);
  assert.equal(a.invitation.mail.address, email);
  assert.deepEqual(JSON.parse(mailed.calls[0].options.body), { invitation_expires_in_seconds: 86400, mail_passcode: true });
  const plain = client(() => answer(undefined));
  await plain.api.approveGuestRegistration(requestID, 1, 86400);
  assert.deepEqual(JSON.parse(plain.calls[0].options.body), { invitation_expires_in_seconds: 86400 });
  const key = (c) => new Headers(c.calls[0].options.headers).get("Idempotency-Key");
  assert.notEqual(key(mailed), key(plain));
  // The answer must show the email went to the request's own address, or
  // that none was sent when none was asked for.
  const elsewhere = client(() => answer({ ...sent, address: "someone@partner.example" }));
  await assert.rejects(elsewhere.api.approveGuestRegistration(requestID, 1, 86400, true), /invalid_server_response/);
  await assert.rejects(mailed.api.approveGuestRegistration(requestID, 1, 86400), /invalid_server_response/);
  await assert.rejects(plain.api.approveGuestRegistration(requestID, 1, 86400, true), /invalid_server_response/);
});
