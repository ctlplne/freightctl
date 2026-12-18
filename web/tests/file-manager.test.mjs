import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/file-manager-plan.ts");
const file = { id: "e1", path: "/work/a.csv", kind: "file", size_bytes: 3, revision: 4, file_id: "f1" };
const dir = { id: "e2", path: "/work/sub", kind: "dir", size_bytes: 0, revision: 2 };

test("new folders, renames and moves name the revision the list showed", () => {
  assert.deepEqual(m.newFolderCommand("/work", " reports ", true).command, { operation: "mkdir", path: "/work/reports", mode: 0o770 });
  assert.deepEqual(m.newFolderCommand("/", "inbox", false).command, { operation: "mkdir", path: "/inbox" });
  assert.match(m.newFolderCommand("/work", "a/b", false).problem, /slash/);
  assert.match(m.newFolderCommand("/work", "CON", false).problem, /Windows reserves/);
  assert.deepEqual(m.renameCommand(file, "b.csv").command, { operation: "rename", path: "/work/a.csv", target: "/work/b.csv", expected_revision: 4, file_id: "f1" });
  assert.deepEqual(m.renameCommand(dir, "sub2").command, { operation: "rename", path: "/work/sub", target: "/work/sub2", expected_revision: 2 });
  assert.match(m.renameCommand(file, "a.csv").problem, /already its name/);
  assert.match(m.renameCommand(file, "bad.").problem, /dot or space/);
  assert.deepEqual(m.moveCommand(file, "/archive").command, { operation: "rename", path: "/work/a.csv", target: "/archive/a.csv", expected_revision: 4, file_id: "f1" });
  assert.deepEqual(m.moveCommand(file, "/").command.target, "/a.csv");
  assert.match(m.moveCommand(file, "/work").problem, /already in that folder/);
  assert.match(m.moveCommand(dir, "/work/sub/deeper").problem, /into itself/);
  assert.match(m.moveCommand(dir, "/work/sub").problem, /into itself/);
  assert.ok(m.moveCommand(dir, "/work/subway").command, "a sibling whose name starts the same is a different folder");
  for (const bad of ["archive", "/archive/", "/a/../b", "/a//b", "/a/."]) assert.ok(m.moveCommand(file, bad).problem, bad);
});

test("deleting removes a file by its revision and a folder only when empty", () => {
  assert.deepEqual(m.deleteCommand(file), { operation: "remove", path: "/work/a.csv", expected_revision: 4, file_id: "f1" });
  assert.deepEqual(m.deleteCommand(dir), { operation: "rmdir", path: "/work/sub", expected_revision: 2 });
  assert.match(m.itemRefusal("operation_state_conflict", "rmdir"), /not empty/);
  assert.match(m.itemRefusal("revision_conflict", "remove"), /changed since this list/);
  assert.match(m.itemRefusal("path_exists", "rename"), /nothing was replaced/);
  assert.match(m.itemRefusal("something_new", "remove"), /something_new/);
});

test("a folder's contents go only when chosen, and access is set on folders by their revision", () => {
  assert.deepEqual(m.deleteCommand(dir, true), { operation: "remove_tree", path: "/work/sub", expected_entry_id: "e2", expected_revision: 2 });
  assert.deepEqual(m.deleteCommand(file, true), { operation: "remove", path: "/work/a.csv", expected_revision: 4, file_id: "f1" }, "files ignore the contents choice");
  assert.deepEqual(m.accessCommand({ ...dir, mode: 0o770 }, 0o750).command, { operation: "setstat", path: "/work/sub", mode: 0o750, expected_revision: 2 });
  assert.match(m.accessCommand(file, 0o750).problem, /folders/);
  assert.match(m.accessCommand({ ...dir, mode: 0o750 }, 0o750).problem, /already/);
  assert.match(m.accessCommand(dir, 0o777).problem, /offered/);
  assert.equal(m.accessWords(0o700), "Only its creator may see inside");
  assert.equal(m.accessWords(0o755), "Mode 0755");
  assert.match(m.itemRefusal("operation_state_conflict", "remove_tree"), /nothing was deleted/);
  assert.match(m.itemRefusal("permission_denied", "setstat"), /creator or an administrator/);
});

test("a drag drops only on a folder that is neither dragged nor inside a dragged folder (internal/api TestFileManagerNativeBrowserMakesRenamesMovesAndDeletes)", () => {
  const entry = (path, kind) => ({ id: path, path, kind, size_bytes: 0, revision: 1 });
  const reports = entry("/work/reports", "dir"), sub = entry("/work/sub", "dir"), inner = entry("/work/sub/deep", "dir"), file = entry("/work/e.csv", "file");
  assert.equal(m.dropAllowed([file], reports), true);
  assert.equal(m.dropAllowed([file, sub], reports), true);
  assert.equal(m.dropAllowed([sub], sub), false, "onto itself");
  assert.equal(m.dropAllowed([sub], inner), false, "into its own subfolder");
  assert.equal(m.dropAllowed([file], file), false, "onto a file");
  assert.equal(m.dropAllowed(null, reports), false, "nothing dragged");
  assert.equal(m.dropAllowed([], reports), false, "nothing dragged");
  assert.equal(m.dropAllowed([entry("/work/sub-two", "dir")], sub), true, "a sibling whose name starts the same");
});
