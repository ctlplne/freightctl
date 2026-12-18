import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { planBatch, componentProblem, maxBatchFiles } = await load("src/batch-upload-plan.ts");

test("a batch plan places each file in the folder and refuses what the server would", () => {
  const plan = planBatch(
    [
      { name: "invoice-1.pdf", size: 10 },
      { name: "été.csv", size: 0 },
      { name: "invoice-1.pdf", size: 11 },
      { name: "huge.bin", size: 5 * 1048576 },
      { name: "CON.txt", size: 1 },
      { name: "trailing.", size: 1 },
      { name: "a:b", size: 1 },
      { name: ".freightctl", size: 1 },
      { name: "x".repeat(256), size: 1 },
    ],
    "/suppliers/inbound",
    4 * 1048576,
  );
  assert.deepEqual(plan.map((p) => p.destination.slice(0, 40)), [
    "/suppliers/inbound/invoice-1.pdf",
    "/suppliers/inbound/été.csv",
    "/suppliers/inbound/invoice-1.pdf",
    "/suppliers/inbound/huge.bin",
    "/suppliers/inbound/CON.txt",
    "/suppliers/inbound/trailing.",
    "/suppliers/inbound/a:b",
    "/suppliers/inbound/.freightctl",
    "/suppliers/inbound/" + "x".repeat(21),
  ]);
  assert.deepEqual(plan.map((p) => p.problem === null), [true, true, false, false, false, false, false, false, false]);
  assert.match(plan[2].problem, /same name as another file/);
  assert.match(plan[3].problem, /too large: 5\.0 MiB, and this server takes at most 4\.0 MiB/);
  assert.match(plan[4].problem, /Windows reserves/);
  assert.match(plan[8].problem, /longer than 255 bytes/);
  assert.equal(planBatch([{ name: "root.txt", size: 1 }], "/", 10)[0].destination, "/root.txt");
  assert.match(planBatch([{ name: "edge.bin", size: 2097153 }], "/", 2097152)[0].problem, /too large: 2097153 bytes, and this server takes at most 2097152 bytes/);
});

test("a batch takes at most fifty files and a path of at most 1,024 bytes", () => {
  const many = Array.from({ length: maxBatchFiles + 2 }, (_, i) => ({ name: `f${i}.txt`, size: 1 }));
  const plan = planBatch(many, "/inbox", 10);
  assert.equal(plan.filter((p) => p.problem === null).length, maxBatchFiles);
  assert.match(plan[maxBatchFiles].problem, /beyond the 50 files/);
  const deep = "/" + Array.from({ length: 5 }, () => "d".repeat(200)).join("/");
  assert.match(planBatch([{ name: "x".repeat(30), size: 1 }], deep, 10)[0].problem, /longer than 1,024 bytes/);
  for (const ok of ["report.csv", "Q4 summary (final).xlsx", "日本.txt", "LPT10.txt", "COM.txt"]) assert.equal(componentProblem(ok), null, ok);
  for (const bad of ["", ".", "..", "a/b", "a\\b", "tab\there", "nul", "lpt1.log"]) assert.notEqual(componentProblem(bad), null, bad);
});
