import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { build } from "esbuild";
const bundle = await build({
  entryPoints: ["src/shared-refusals.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const { sharedRefusalMessages } = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].contents).toString("base64")
);

// The codes of docs/api.md's shared refusal table, read the way the Go
// refusal test reads them.
async function sharedCodes() {
  const doc = await readFile(new URL("../../docs/api.md", import.meta.url), "utf8");
  let section = doc.split("### Refusals any route can give\n")[1];
  assert.ok(section, "the shared refusal table is missing from docs/api.md");
  const end = section.indexOf("\n#");
  if (end >= 0) section = section.slice(0, end);
  return [...section.matchAll(/^\| `([a-z0-9_]+)` \|/gm)].map((m) => m[1]);
}

test("every refusal any route can give has words a person can act on", async () => {
  const codes = await sharedCodes();
  assert.ok(codes.length >= 20, "the shared refusal table looks truncated");
  for (const code of codes) {
    const words = sharedRefusalMessages[code];
    assert.ok(words, `no browser words for the shared refusal ${code}`);
    assert.match(words, /^[A-Z].{20,240}[.]$/, `${code}: one or two plain sentences`);
    assert.ok(!/[a-z]+_[a-z_]+/.test(words), `${code}: words, not codes`);
  }
  for (const code of Object.keys(sharedRefusalMessages))
    assert.ok(codes.includes(code), `${code} is not a shared refusal any more`);
});
