import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({
    entryPoints: [entry],
    absWorkingDir: new URL("..", import.meta.url).pathname,
    bundle: true,
    write: false,
    format: "esm",
    target: "es2022",
  });
  return import(
    "data:text/javascript;base64," +
      Buffer.from(bundle.outputFiles[0].contents).toString("base64")
  );
}
const { asNotificationList, asNotificationStatus, asNotificationRevoke } =
  await load("src/notification-types.ts");
const id = (n) =>
  n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const hex = (c) => c.repeat(64);
const subscription = (extra = {}) => ({
  subscription_id: id(1),
  folder: "/inbox",
  recursive: false,
  filename_regex: "\\.csv$",
  endpoint: {
    address: "10.0.0.7:8443",
    server_name: "hooks.partner.example",
    path: "/hooks/files",
    ca_reference: "/etc/freightctl/ca.pem",
    ca_sha256: hex("a"),
    secret_reference: "/etc/freightctl/hook.secret",
    secret_sha256: hex("b"),
  },
  endpoint_sha256: hex("c"),
  state: "active",
  ...extra,
});
const record = (extra = {}) => ({
  notification_id: id(7),
  path: "/inbox/a.csv",
  file_id: id(8),
  state: "delivered",
  attempts: 2,
  last_status: 204,
  created_at: "2026-12-16T10:00:00.123456Z",
  next_attempt_at: "2026-12-16T10:00:05Z",
  ...extra,
});

test("subscriptions decode only the exact server shape", () => {
  assert.equal(
    asNotificationList({ subscriptions: [subscription()] })[0].endpoint
      .server_name,
    "hooks.partner.example",
  );
  assert.deepEqual(asNotificationList({ subscriptions: [] }), []);
  for (const bad of [
    { subscriptions: [subscription({ extra: 1 })] },
    { subscriptions: [subscription({ state: "paused" })] },
    { subscriptions: [subscription({ folder: "inbox" })] },
    { subscriptions: [subscription({ folder: "/a/../b" })] },
    { subscriptions: [subscription(), subscription()] },
    {
      subscriptions: [
        subscription({
          endpoint: { ...subscription().endpoint, secret: "plain" },
        }),
      ],
    },
    { subscriptions: [subscription({ endpoint_sha256: "x" })] },
    { subscriptions: [subscription()], more: true },
  ])
    assert.throws(() => asNotificationList(bad), /invalid_server_response/);
});

test("a subscription has exactly one channel", () => {
  const mail = {
    address: "10.0.0.25:465",
    server_name: "relay.corp.example",
    ca_reference: "/etc/freightctl/relay-ca.pem",
    ca_sha256: hex("d"),
    starttls: false,
    user: "",
    password_reference: "",
    password_sha256: "",
    from: "freightctl@corp.example",
    to: "ops@partner.example",
  };
  const { endpoint, ...noEndpoint } = subscription();
  assert.equal(
    asNotificationList({ subscriptions: [{ ...noEndpoint, mail }] })[0].mail.to,
    "ops@partner.example",
  );
  for (const bad of [
    noEndpoint,
    { ...subscription(), mail },
    { ...noEndpoint, mail: { ...mail, user: "u" } },
    { ...noEndpoint, mail: { ...mail, to: "Ops <ops@partner.example>" } },
  ])
    assert.throws(
      () => asNotificationList({ subscriptions: [bad] }),
      /invalid_server_response/,
    );
});

test("status keeps outcomes honest", () => {
  const s = asNotificationStatus(
    {
      subscription: subscription(),
      counts: { delivered: 1, failed: 2 },
      latest: [
        record(),
        record({
          notification_id: id(9),
          state: "failed",
          attempts: 1,
          last_status: 400,
          last_error: "receiver_refused",
        }),
      ],
    },
    id(1),
  );
  assert.equal(s.counts.failed, 2);
  assert.equal(s.latest[1].last_error, "receiver_refused");
  assert.deepEqual(
    asNotificationStatus(
      { subscription: subscription(), counts: {}, latest: null },
      id(1),
    ).latest,
    [],
  );
  for (const bad of [
    { subscription: subscription(), counts: { sent: 1 }, latest: [] },
    {
      subscription: subscription(),
      counts: {},
      latest: [record({ last_status: 500 })],
    }, // delivered needs a 2xx answer
    {
      subscription: subscription(),
      counts: {},
      latest: [record({ attempts: 9 })],
    },
    {
      subscription: subscription(),
      counts: {},
      latest: [record({ created_at: "2026-12-16T10:00:00+01:00" })],
    },
    {
      subscription: subscription({ subscription_id: id(2) }),
      counts: {},
      latest: [],
    },
  ])
    assert.throws(
      () => asNotificationStatus(bad, id(1)),
      /invalid_server_response/,
    );
  assert.equal(
    asNotificationRevoke({ subscription_id: id(1), state: "revoked" }, id(1))
      .state,
    "revoked",
  );
  assert.throws(
    () =>
      asNotificationRevoke({ subscription_id: id(2), state: "revoked" }, id(1)),
    /invalid_server_response/,
  );
});
