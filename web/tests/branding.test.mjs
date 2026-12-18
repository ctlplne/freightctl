import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { accentContrast, asBranding, asPublicBranding, brandingLogoURL, parseSignInFragment, signInLink, validBrandingInput } = await load("src/branding-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-3333-4333-8333-333333333333";
const sha = "ab".repeat(32);

test("the contrast arithmetic matches the server's WCAG rule", () => {
  assert.equal(accentContrast("#ffffff"), 1);
  assert.ok(Math.abs(accentContrast("#000000") - 21) < 1e-9);
  assert.ok(accentContrast("#767676") >= 4.5 && accentContrast("#777777") < 4.5);
  assert.ok(accentContrast("#176249") > 7);
  assert.equal(accentContrast("green"), 0);
  assert.equal(accentContrast("#FFFFFF"), 0, "only lower-case hex, like the server");
});

test("branding input and server shapes are checked exactly", () => {
  const ok = { display_name: "Acme Logistics", accent: "#176249", message: "Welcome.\nUpload here." };
  assert.equal(validBrandingInput(ok), true);
  for (const bad of [{ ...ok, display_name: "" }, { ...ok, display_name: " Acme" }, { ...ok, display_name: "a".repeat(65) }, { ...ok, accent: "#9ec5ff" }, { ...ok, message: "m".repeat(501) }, { ...ok, message: "bell\u0007" }])
    assert.equal(validBrandingInput(bad), false, JSON.stringify(bad).slice(0, 60));
  const branding = { display_name: "Acme Logistics", accent: "#176249", message: "", logo_sha256: sha, revision: 2, changed_by: id(1), changed_at: "2026-12-18T12:00:00Z" };
  assert.equal(asBranding(branding).revision, 2);
  assert.equal(asBranding({ ...branding, logo_sha256: null }).logo_sha256, null);
  for (const bad of [{ ...branding, extra: 1 }, { ...branding, accent: "#17624G" }, { ...branding, logo_sha256: "x" }, { ...branding, revision: 0 }])
    assert.throws(() => asBranding(bad), /invalid_server_response/);
  const shown = { display_name: "Acme Logistics", accent: "#176249", message: "Hi", logo_sha256: null };
  assert.equal(asPublicBranding(shown).message, "Hi");
  assert.throws(() => asPublicBranding({ ...shown, revision: 1 }), /invalid_server_response/, "a link page is never told who changed it");
});

test("the logo address stays on this origin and changes with the logo", () => {
  assert.equal(brandingLogoURL(id(1), id(2), sha), `/v1/shared/${id(1)}/${id(2)}/branding/logo?v=${sha}`);
  assert.equal(brandingLogoURL("https://evil.example", id(2), sha), "");
  assert.equal(brandingLogoURL(id(1), id(2), "../x"), "");
});

test("a partner sign-in link carries only the two workspace IDs and round-trips", () => {
  const tenant = "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d", partner = "7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d";
  const link = signInLink("https://files.example.test", tenant, partner);
  assert.equal(link, `https://files.example.test/#sign-in=${tenant}/${partner}`);
  assert.deepEqual(parseSignInFragment(new URL(link).hash), { tenant, partner });
  for (const bad of ["#sign-in=" + tenant, `#sign-in=${tenant}/${partner}/extra`, `#sign-in=${tenant.toUpperCase()}/${partner}`, `#signin=${tenant}/${partner}`, `#sign-in=${tenant}/not-a-uuid-not-a-uuid-not-a-uuid-1234`, ""])
    assert.equal(parseSignInFragment(bad), null, bad);
});
