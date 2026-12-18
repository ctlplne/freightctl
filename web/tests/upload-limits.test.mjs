import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { FileTooLarge, byteSize, fileTooLargeMessage } = await load("src/upload-limits.ts");

test("an oversized file is refused with both sizes and the two ways forward", () => {
  const message = fileTooLargeMessage(34603008, 33554432);
  assert.equal(
    message,
    "This file is 33.0 MiB (34,603,008 bytes), but this server accepts files up to 32.0 MiB (33,554,432 bytes). Choose a smaller file, or ask an administrator to raise the limit.",
  );
  assert.doesNotMatch(message, /admission|existing work/);
});

test("sizes that round alike still read differently", () => {
  assert.notEqual(byteSize(33554432), byteSize(33554433));
  assert.equal(byteSize(33554433), "32.0 MiB (33,554,433 bytes)");
});

test("each unit keeps the number at least one", () => {
  assert.equal(byteSize(0), "0 bytes");
  assert.equal(byteSize(1), "1 byte");
  assert.equal(byteSize(1023), "1,023 bytes");
  assert.equal(byteSize(1024), "1.0 KiB (1,024 bytes)");
  assert.equal(byteSize(5 * 1024 ** 3), "5.0 GiB (5,368,709,120 bytes)");
  assert.equal(byteSize(2 * 1024 ** 4), "2.0 TiB (2,199,023,255,552 bytes)");
});

test("the refusal carries the sizes it names", () => {
  const e = new FileTooLarge(10, 5);
  assert.ok(e instanceof Error);
  assert.equal(e.size, 10);
  assert.equal(e.max, 5);
  assert.equal(e.message, "file_too_large");
});
