import { componentProblem } from "./batch-upload-plan";
import type { Entry } from "./types";

// Managing files and folders in the browser: making a folder, renaming,
// moving and deleting one item or several. Every item is its own guarded
// path command that names the revision the list showed, so something that
// changed since is refused for that item alone instead of being overwritten.

export type PathCommandInput =
  | { operation: "mkdir"; path: string; mode?: number }
  | { operation: "rename"; path: string; target: string; expected_revision: number; file_id?: string }
  | { operation: "remove"; path: string; expected_revision: number; file_id?: string }
  | { operation: "rmdir"; path: string; expected_revision: number };

export function baseName(path: string): string {
  return path.slice(path.lastIndexOf("/") + 1);
}

export function childPath(folder: string, name: string): string {
  return `${folder === "/" ? "" : folder}/${name}`;
}

// A destination folder as the server spells it: absolute, no empty, "." or
// ".." segments, no trailing slash, each segment a usable name.
export function folderProblem(folder: string): string | null {
  if (folder === "/") return null;
  if (!folder.startsWith("/") || folder.endsWith("/")) return "Write the folder as a path from the top, such as /archive/2026.";
  for (const segment of folder.slice(1).split("/")) {
    const p = componentProblem(segment.normalize("NFC"));
    if (p) return `A part of that folder path ${p}.`;
  }
  return null;
}

export function newFolderCommand(folder: string, name: string, shared: boolean): { command?: PathCommandInput; problem?: string } {
  const n = name.trim().normalize("NFC");
  const p = componentProblem(n);
  if (p) return { problem: `That folder name ${p}.` };
  return { command: { operation: "mkdir", path: childPath(folder, n), ...(shared ? { mode: 0o770 } : {}) } };
}

export function renameCommand(entry: Entry, name: string): { command?: PathCommandInput; problem?: string } {
  const n = name.trim().normalize("NFC");
  const p = componentProblem(n);
  if (p) return { problem: `That name ${p}.` };
  const parent = entry.path.slice(0, entry.path.lastIndexOf("/")) || "/";
  const target = childPath(parent, n);
  if (target === entry.path) return { problem: "That is already its name." };
  return { command: { operation: "rename", path: entry.path, target, expected_revision: entry.revision, ...(entry.kind === "file" && entry.file_id ? { file_id: entry.file_id } : {}) } };
}

export function moveCommand(entry: Entry, destination: string): { command?: PathCommandInput; problem?: string } {
  const folder = destination.trim().normalize("NFC");
  const p = folderProblem(folder);
  if (p) return { problem: p };
  const target = childPath(folder, baseName(entry.path));
  if (target === entry.path) return { problem: "It is already in that folder." };
  if (entry.kind === "dir" && (folder === entry.path || folder.startsWith(entry.path + "/"))) return { problem: "A folder cannot be moved into itself." };
  return { command: { operation: "rename", path: entry.path, target, expected_revision: entry.revision, ...(entry.kind === "file" && entry.file_id ? { file_id: entry.file_id } : {}) } };
}

export function deleteCommand(entry: Entry): PathCommandInput {
  return entry.kind === "dir"
    ? { operation: "rmdir", path: entry.path, expected_revision: entry.revision }
    : { operation: "remove", path: entry.path, expected_revision: entry.revision, ...(entry.file_id ? { file_id: entry.file_id } : {}) };
}

// What each refusal means for one item, in the words of the action.
export function itemRefusal(code: string, operation: PathCommandInput["operation"]): string {
  switch (code) {
    case "path_exists":
      return operation === "mkdir" ? "Something with that name is already in this folder." : "Something with that name is already there; nothing was replaced.";
    case "revision_conflict":
      return "It changed since this list was shown. Refresh the list and try again.";
    case "operation_state_conflict":
      return operation === "rmdir" ? "The folder is not empty. Move or delete what is inside it first." : "A folder cannot be moved into itself or into something that is not a folder.";
    case "not_found":
      return operation === "rename" ? "It, or the destination folder, no longer exists. Refresh the list." : "It no longer exists. Refresh the list.";
    case "permission_denied":
      return "Your account may not change this, or may not add to that folder.";
    case "evidence_bound_exceeded":
      return "That folder holds more than 1,000 entries; move it with freightctl's move_tree command.";
    case "invalid_path":
      return "That path cannot be used.";
    default:
      return `Refused (${code}).`;
  }
}
