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
  | { operation: "rmdir"; path: string; expected_revision: number }
  | { operation: "remove_tree"; path: string; expected_entry_id: string; expected_revision: number }
  | { operation: "setstat"; path: string; mode: number; expected_revision: number; group_id?: string }
  | { operation: "setstat"; path: string; owner_id: string; expected_revision: number };

// Folder access in plain words: the owner bits always allow everything;
// the group bits are every other account of the partner.
export const folderAccess = [
  { mode: 0o770, words: "Every account of this partner may add and read files" },
  { mode: 0o750, words: "Only its creator may add files; others may read" },
  { mode: 0o700, words: "Only its creator may see inside" },
] as const;

export function accessWords(mode: number | undefined): string {
  return folderAccess.find((a) => a.mode === mode)?.words ?? (mode === undefined ? "Unknown" : `Mode ${mode.toString(8).padStart(4, "0")}`);
}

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

// A folder is deleted only when empty unless withContents is chosen; then
// the whole folder goes, bound to its exact entry and revision.
export function deleteCommand(entry: Entry, withContents = false): PathCommandInput {
  if (entry.kind === "dir" && withContents) return { operation: "remove_tree", path: entry.path, expected_entry_id: entry.id, expected_revision: entry.revision };
  return entry.kind === "dir"
    ? { operation: "rmdir", path: entry.path, expected_revision: entry.revision }
    : { operation: "remove", path: entry.path, expected_revision: entry.revision, ...(entry.file_id ? { file_id: entry.file_id } : {}) };
}

// Access for a folder: a level, and optionally which account group "the
// group" means (group undefined leaves the folder's group as it is; "" means
// every other account of the partner).
export function accessCommand(entry: Entry, mode: number, group?: string): { command?: PathCommandInput; problem?: string } {
  if (entry.kind !== "dir") return { problem: "Access is set on folders." };
  if (!folderAccess.some((a) => a.mode === mode)) return { problem: "Choose one of the offered access levels." };
  const groupChanges = group !== undefined && group !== (entry.group_id ?? "");
  if (entry.mode === mode && !groupChanges) return { problem: "It already has that access." };
  return { command: { operation: "setstat", path: entry.path, mode, expected_revision: entry.revision, ...(groupChanges ? { group_id: group } : {}) } };
}

// Giving one file or folder to another account, like chown: only an
// administrator may, and only to an account that may sign in now. The new
// owner's bits then apply to it, and the old owner gets what the entry's
// access gives every other account.
export function ownerCommand(entry: Entry, owner: string): { command?: PathCommandInput; problem?: string } {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(owner)) return { problem: "Choose the account to give it to." };
  if (owner === entry.owner_actor_id) return { problem: "It already belongs to that account." };
  return { command: { operation: "setstat", path: entry.path, owner_id: owner, expected_revision: entry.revision } };
}

// The access levels in words for a folder limited to a named group.
export function groupAccessWords(mode: number, group: string): string {
  switch (mode) {
    case 0o770:
      return `Members of ${group} may add and read files; other accounts may not see inside`;
    case 0o750:
      return `Only its creator may add files; members of ${group} may read; other accounts may not see inside`;
    case 0o700:
      return "Only its creator may see inside";
    default:
      return accessWords(mode);
  }
}

// What each refusal means for one item, in the words of the action.
// giving says the command gives the item to another account.
export function itemRefusal(code: string, operation: PathCommandInput["operation"], giving = false): string {
  if (giving && code === "permission_denied") return "Only an administrator may give something to another account.";
  if (giving && code === "not_found") return "That account cannot sign in now, or the item no longer exists. Refresh the list and choose again.";
  switch (code) {
    case "path_exists":
      return operation === "mkdir" ? "Something with that name is already in this folder." : "Something with that name is already there; nothing was replaced.";
    case "revision_conflict":
      return "It changed since this list was shown. Refresh the list and try again.";
    case "operation_state_conflict":
      return operation === "rmdir"
        ? "The folder is not empty. Move or delete what is inside it first, or choose to delete everything inside."
        : operation === "remove_tree"
          ? "Something inside is still in use or changed; nothing was deleted."
          : "A folder cannot be moved into itself or into something that is not a folder.";
    case "not_found":
      return operation === "rename" ? "It, or the destination folder, no longer exists. Refresh the list." : "It no longer exists. Refresh the list.";
    case "permission_denied":
      return operation === "setstat" ? "Only the folder's creator or an administrator may change its access." : "Your account may not change this, or may not add to that folder.";
    case "evidence_bound_exceeded":
      return "That folder holds more than 1,000 entries; move it with freightctl's move_tree command.";
    case "invalid_path":
      return "That path cannot be used.";
    default:
      return `Refused (${code}).`;
  }
}

// Whether dragged items may be dropped on a folder: never on one of them,
// or inside one of the folders being dragged.
export function dropAllowed(dragged: Entry[] | null, target: Entry): boolean {
  return target.kind === "dir" && dragged !== null && dragged.length > 0 && !dragged.some((d) => d.path === target.path || target.path.startsWith(d.path + "/"));
}
