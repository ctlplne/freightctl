import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { asGuest, asGuestIssue, asGuestOverview, asDelegation, asGuestCredential, parseInvitationFragment, invitationLink, validGuestInput, validDelegationInput, validFolder } = await load("src/guest-types.ts");
const { parseShareFragment } = await load("src/share-types.ts");
const { parsePackageFragment } = await load("src/package-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3), guestID = id(4), invitationID = id(5), manager = id(6);
const secret = "b".repeat(64);
const invitation = (extra = {}) => ({ id: invitationID, purpose: "invite", state: "pending", status: "pending", passcode_failures: 0, created_at: "2026-12-04T10:00:00Z", expires_at: "2026-12-05T10:00:00Z", ...extra });
const guest = (extra = {}) => ({
  id: guestID, inviter_id: me, label: "Acme auditor", namespace_root: "/clients/acme", permissions: ["list", "read"], created_at: "2026-12-04T10:00:00Z",
  expires_at: "2026-12-11T10:00:00Z", state: "invited", status: "invited", revision: 1, last_operation: "invite", invitations: [invitation()], ...extra,
});
const delegation = (extra = {}) => ({ inviter_id: me, folders: ["/clients"], permissions: ["list", "read", "write"], max_days: 14, max_guests: 5, state: "active", granted_by: manager, revision: 1, open_guests: 1, ...extra });
const input = { label: "Acme auditor", namespace_root: "/clients/acme", permissions: ["list", "read"], expires_in_seconds: 7 * 86400, invitation_expires_in_seconds: 86400 };
function client(respond) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "x", permissions: ["list", "read"] },
    session: { id: id(9) },
    csrf_token: "csrf",
  };
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("guest decoders accept the exact shapes and refuse inconsistent ones", () => {
  assert.equal(asGuest(guest()).status, "invited");
  assert.equal(asGuest(guest({ state: "active", status: "suspended", last_operation: "redeem" })).status, "suspended");
  assert.equal(asGuest(guest({ state: "revoked", status: "revoked", invitations: [invitation({ state: "withdrawn", status: "withdrawn" })] })).status, "revoked");
  assert.equal(asGuest(guest({ invitations: [invitation({ status: "expired" })] })).invitations[0].status, "expired");
  for (const bad of [
    guest({ extra: 1 }),
    guest({ status: "active" }),
    guest({ state: "revoked", status: "active" }),
    guest({ permissions: ["read", "list"] }),
    guest({ permissions: ["list", "list"] }),
    guest({ permissions: ["delete"] }),
    guest({ permissions: [] }),
    guest({ namespace_root: "/clients/../acme" }),
    guest({ namespace_root: "/clients/.freightctl" }),
    guest({ namespace_root: "clients" }),
    guest({ inviter_id: guestID }),
    guest({ invitations: [invitation(), invitation({ id: id(7) })] }),
    guest({ invitations: [invitation({ state: "locked", status: "locked", passcode_failures: 4 })] }),
    guest({ invitations: [invitation({ state: "redeemed", status: "pending" })] }),
    guest({ invitations: [invitation({ purpose: "admin" })] }),
  ]) assert.throws(() => asGuest(bad), /invalid_server_response/);
  assert.throws(() => asGuest(guest(), id(8)), /invalid_server_response/);
  assert.deepEqual(asDelegation(delegation()).folders, ["/clients"]);
  for (const bad of [delegation({ folders: [] }), delegation({ folders: ["/a", "/a"] }), delegation({ max_days: 31 }), delegation({ max_guests: 51 }), delegation({ state: "paused" }), delegation({ permissions: ["write", "read"] })])
    assert.throws(() => asDelegation(bad), /invalid_server_response/);
  const overview = asGuestOverview({ delegation: null, account_manager: false, guests: [] });
  assert.equal(overview.delegation, null);
  assert.throws(() => asGuestOverview({ delegation: null, account_manager: "no", guests: [] }), /invalid_server_response/);
});

test("an issued invitation carries a link secret and passcode exactly once", () => {
  const fresh = asGuestIssue({ guest: guest(), invitation: invitation(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false });
  assert.equal(fresh.passcode, "K7M2Q-9XRTB");
  const replay = asGuestIssue({ guest: guest(), invitation: invitation(), replayed: true });
  assert.equal(replay.link_secret, undefined);
  for (const bad of [
    { guest: guest(), invitation: invitation(), replayed: false },
    { guest: guest(), invitation: invitation(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: true },
    { guest: guest(), invitation: invitation(), link_secret: secret, replayed: false },
    { guest: guest(), invitation: invitation(), link_secret: "x".repeat(64), passcode: "K7M2Q-9XRTB", replayed: false },
    { guest: guest(), invitation: invitation(), link_secret: secret, passcode: "k7m2q-9xrtb", replayed: false },
  ]) assert.throws(() => asGuestIssue(bad), /invalid_server_response/);
});

test("the invitation fragment never collides with share or package links and round-trips", () => {
  const f = { tenant, partner, invitation: invitationID, secret };
  const link = invitationLink("https://files.example", f);
  assert.equal(link, `https://files.example/#invite=${tenant}/${partner}/${invitationID}/${secret}`);
  assert.deepEqual(parseInvitationFragment(new URL(link).hash), f);
  assert.equal(parseShareFragment(new URL(link).hash), null);
  assert.equal(parsePackageFragment(new URL(link).hash), null);
  for (const bad of [`#invite=${tenant}/${partner}/${invitationID}`, `#invite=${tenant}/${partner}/${invitationID}/${secret}x`, `#invite=${tenant}/${partner}/${invitationID}/${"B".repeat(64)}`, `#package=${tenant}/${partner}/${invitationID}/${secret}`])
    assert.equal(parseInvitationFragment(bad), null);
});

test("the credential answer must match the invitation's tenant and partner", () => {
  const f = { tenant, partner, invitation: invitationID, secret };
  const answer = { account_id: guestID, tenant_id: tenant, partner_id: partner, label: "Acme auditor", namespace_root: "/clients/acme", permissions: ["list", "read"], expires_at: "2026-12-11T10:00:00Z", purpose: "invite", credential: "c".repeat(64) };
  assert.equal(asGuestCredential(answer, f).credential, "c".repeat(64));
  for (const bad of [{ ...answer, tenant_id: id(8) }, { ...answer, partner_id: id(8) }, { ...answer, credential: "C".repeat(64) }, { ...answer, credential: "c".repeat(63) }, { ...answer, purpose: "admin" }, { ...answer, extra: true }])
    assert.throws(() => asGuestCredential(bad, f), /invalid_server_response/);
});

test("input checks mirror the server limits and the delegation", () => {
  assert.equal(validGuestInput(input), true);
  const d = asDelegation(delegation());
  assert.equal(validGuestInput(input, d), true);
  assert.equal(validGuestInput({ ...input, namespace_root: "/other" }, d), false);
  assert.equal(validGuestInput({ ...input, namespace_root: "/clientsx" }, d), false);
  assert.equal(validGuestInput({ ...input, expires_in_seconds: 15 * 86400 }, d), false);
  assert.equal(validGuestInput({ ...input, permissions: ["write"] }, asDelegation(delegation({ permissions: ["list", "read"] }))), false);
  assert.equal(validGuestInput(input, asDelegation(delegation({ state: "withdrawn" }))), false);
  for (const bad of [{ label: " padded" }, { label: "" }, { label: "a\u0085b" }, { label: "x".repeat(129) }, { expires_in_seconds: 3599 }, { expires_in_seconds: 31 * 86400 }, { invitation_expires_in_seconds: 299 }, { invitation_expires_in_seconds: 8 * 86400 }, { expires_in_seconds: 3600, invitation_expires_in_seconds: 7200 }, { permissions: ["read", "list"] }])
    assert.equal(validGuestInput({ ...input, ...bad }), false, JSON.stringify(bad));
  for (const p of ["/", "/a", "/a b/c"]) assert.equal(validFolder(p), true, p);
  for (const p of ["", "a", "/a/", "//a", "/a/./b", "/a/../b", "/a\\b", "/.freightctl/x", "/a\u0001"]) assert.equal(validFolder(p), false, p);
  const di = { inviter_id: me, folders: ["/clients"], permissions: ["list", "read"], max_days: 7, max_guests: 10 };
  assert.equal(validDelegationInput(di), true);
  for (const bad of [{ folders: [] }, { folders: Array.from({ length: 9 }, (_, i) => `/f${i}`) }, { folders: ["/a", "/a"] }, { max_days: 0 }, { max_days: 31 }, { max_guests: 51 }, { inviter_id: "me" }])
    assert.equal(validDelegationInput({ ...di, ...bad }), false, JSON.stringify(bad));
});

test("API methods send exact bodies, stable keys, and refuse bad input before the network", async () => {
  const { api, calls } = client((path) => {
    if (path.endsWith("/guests") ) return { guest: guest(), invitation: invitation(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false };
    if (path.endsWith("/recover")) return { guest: guest(), invitation: invitation({ purpose: "recover" }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false };
    if (path.endsWith("/revoke")) return { guest: guest({ state: "revoked", status: "revoked", revision: 2, last_operation: "revoke" }), replayed: false };
    if (path.endsWith("/guest-delegations")) return { delegation: delegation({ folders: ["/clients"], permissions: ["list", "read"] }), replayed: false };
    if (path.endsWith("/withdraw")) return { delegation: delegation({ state: "withdrawn", revision: 2 }), replayed: false };
    if (path.endsWith("/redeem")) return { account_id: guestID, tenant_id: tenant, partner_id: partner, label: "Acme auditor", namespace_root: "/clients/acme", permissions: ["list", "read"], expires_at: "2026-12-11T10:00:00Z", purpose: "invite", credential: "c".repeat(64) };
    throw new Error(path);
  });
  await api.inviteGuest(input, "n1");
  await api.inviteGuest(input, "n1");
  await api.inviteGuest(input, "n2");
  assert.equal(calls[0].path, `/v1/tenants/${tenant}/partners/${partner}/guests`);
  assert.deepEqual(JSON.parse(calls[0].options.body), input);
  const key = (i) => new Headers(calls[i].options.headers).get("Idempotency-Key");
  assert.equal(key(0), key(1));
  assert.notEqual(key(0), key(2));
  assert.match(key(0), /^browser-share-guest-invite-[0-9a-f]{64}$/);
  await assert.rejects(api.inviteGuest({ ...input, namespace_root: "/a/../b" }, "n3"), /invalid_guest_command/);
  await api.recoverGuest(guestID, 1, 3600, "n4");
  assert.deepEqual(JSON.parse(calls[3].options.body), { invitation_expires_in_seconds: 3600 });
  await assert.rejects(api.recoverGuest(guestID, 1, 60, "n5"), /invalid_guest_command/);
  const revoked = await api.revokeGuest(guestID, 1);
  assert.equal(revoked.guest.status, "revoked");
  assert.equal(calls[4].options.body, undefined);
  await api.setGuestDelegation({ inviter_id: me, folders: ["/clients"], permissions: ["list", "read"], max_days: 14, max_guests: 5 }, 0);
  assert.deepEqual(JSON.parse(calls[5].options.body), { inviter_id: me, folders: ["/clients"], permissions: ["list", "read"], max_days: 14, max_guests: 5 });
  await assert.rejects(api.setGuestDelegation({ inviter_id: me, folders: ["/clients/"], permissions: ["list"], max_days: 1, max_guests: 1 }, 0), /invalid_guest_command/);
  await api.withdrawGuestDelegation(me, 1);
  assert.equal(calls[6].path, `/v1/tenants/${tenant}/partners/${partner}/guest-delegations/${me}/withdraw`);
  const anonymous = new Api();
  anonymous.request = api.request;
  const f = { tenant, partner, invitation: invitationID, secret };
  const c = await anonymous.redeemInvitation(f, "K7M2Q-9XRTB");
  assert.equal(c.account_id, guestID);
  assert.equal(calls[7].path, `/v1/shared/${tenant}/${partner}/invitations/${invitationID}/redeem`);
  assert.deepEqual(JSON.parse(calls[7].options.body), { secret, passcode: "K7M2Q-9XRTB" });
  await assert.rejects(anonymous.redeemInvitation(f, "short"), /invalid_share_passcode/);
  assert.equal(calls.length, 8);
});

test("an emailed invitation carries its mail state, and the state must fit the invitation", async () => {
  const { asInvitation } = await load("src/guest-types.ts");
  const sent = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  assert.deepEqual(asInvitation(invitation({ mail: sent })).mail, sent);
  assert.equal(asInvitation(invitation({ state: "withdrawn", status: "withdrawn", mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } })).mail.state, "recalled");
  for (const bad of [
    invitation({ mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } }),
    invitation({ state: "redeemed", status: "redeemed", mail: { address: "ana@partner.example", state: "sending" } }),
    invitation({ passcode_failures: 1, mail: { address: "ana@partner.example", state: "sending" } }),
    invitation({ mail: { address: "ana", state: "sent", outcome: "250 accepted" } }),
  ]) assert.throws(() => asInvitation(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad.mail));
  assert.deepEqual(asGuestOverview({ delegation: null, account_manager: false, guests: [] }).mail_domains, []);
  assert.deepEqual(asGuestOverview({ delegation: null, account_manager: false, guests: [], mail_domains: ["partner.example"] }).mail_domains, ["partner.example"]);
  assert.throws(() => asGuestOverview({ delegation: null, account_manager: false, guests: [], mail_domains: [] }), /invalid_server_response/);
});

test("the invitation's email address is part of the request, its key and its answer", async () => {
  const mailed = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  const { api, calls } = client(() => ({ guest: guest({ invitations: [invitation({ mail: mailed })] }), invitation: invitation({ mail: mailed }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await api.inviteGuest({ ...input, mail_to: "ana@partner.example" }, "nonce-1");
  assert.equal(JSON.parse(calls[0].options.body).mail_to, "ana@partner.example");
  await assert.rejects(api.inviteGuest({ ...input, mail_to: "eve@partner.example" }, "nonce-2"), /invalid_server_response/);
  await assert.rejects(api.inviteGuest(input, "nonce-3"), /invalid_server_response/);
  const before = calls.length;
  await assert.rejects(api.inviteGuest({ ...input, mail_to: "not an address" }, "n"), /invalid_guest_command/);
  assert.equal(calls.length, before);
});

test("a recovery's email address is part of the request, its key and its answer", async () => {
  const mailed = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  const answer = (mail) => ({ guest: guest(), invitation: invitation({ purpose: "recover", ...(mail ? { mail } : {}) }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false });
  const mailedClient = client(() => answer(mailed));
  const issue = await mailedClient.api.recoverGuest(guestID, 1, 3600, "n1", "ana@partner.example");
  assert.equal(issue.invitation.mail.state, "sent");
  assert.deepEqual(JSON.parse(mailedClient.calls[0].options.body), { invitation_expires_in_seconds: 3600, mail_to: "ana@partner.example" });
  const plain = client(() => answer(undefined));
  await plain.api.recoverGuest(guestID, 1, 3600, "n1");
  assert.deepEqual(JSON.parse(plain.calls[0].options.body), { invitation_expires_in_seconds: 3600 });
  const key = (c) => new Headers(c.calls[0].options.headers).get("Idempotency-Key");
  assert.notEqual(key(mailedClient), key(plain));
  // The answer must show exactly the email that was asked for, or none.
  await assert.rejects(mailedClient.api.recoverGuest(guestID, 1, 3600, "n2", "bob@partner.example"), /invalid_server_response/);
  await assert.rejects(mailedClient.api.recoverGuest(guestID, 1, 3600, "n3"), /invalid_server_response/);
  const before = mailedClient.calls.length;
  await assert.rejects(mailedClient.api.recoverGuest(guestID, 1, 3600, "n4", "not an address"), /invalid_guest_command/);
  assert.equal(mailedClient.calls.length, before);
});

test("a pending guest's re-invitation has its own route, key and invite purpose", async () => {
  const mailed = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  const answer = (mail, purpose = "invite") => ({ guest: guest(), invitation: invitation({ purpose, ...(mail ? { mail } : {}) }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false });
  const sent = client(() => answer(mailed));
  await sent.api.reinviteGuest(guestID, 1, 3600, "same", "ana@partner.example");
  assert.equal(sent.calls[0].path, `/v1/tenants/${tenant}/partners/${partner}/guests/${guestID}/reinvite`);
  assert.deepEqual(JSON.parse(sent.calls[0].options.body), { invitation_expires_in_seconds: 3600, mail_to: "ana@partner.example" });
  const originalKey = new Headers(sent.calls[0].options.headers).get("Idempotency-Key");
  await sent.api.reinviteGuest(guestID, 1, 3600, "same", "ana@partner.example");
  assert.equal(new Headers(sent.calls[1].options.headers).get("Idempotency-Key"), originalKey);
  await sent.api.reinviteGuest(guestID, 1, 3600, "different", "ana@partner.example");
  assert.notEqual(new Headers(sent.calls[2].options.headers).get("Idempotency-Key"), originalKey);
  const plain = client(() => answer(undefined));
  await plain.api.reinviteGuest(guestID, 1, 3600, "same");
  assert.notEqual(new Headers(plain.calls[0].options.headers).get("Idempotency-Key"), originalKey);
  await assert.rejects(client(() => answer(undefined, "recover")).api.reinviteGuest(guestID, 1, 3600, "n"), /invalid_server_response/);
  await assert.rejects(sent.api.reinviteGuest(guestID, 1, 3600, "bad", "bob@partner.example"), /invalid_server_response/);
  const before = sent.calls.length;
  await assert.rejects(sent.api.reinviteGuest(guestID, 1, 60, "short"), /invalid_guest_command/);
  assert.equal(sent.calls.length, before);
});
