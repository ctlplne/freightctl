import { ApiError } from "./types";

// One revision published at a file's path, as the server's
// namespace-revisions-v1 answer gives it.
export interface FileRevision {
  entry_revision: number;
  revision_id: string;
  size_bytes: number;
  sha256: string;
  published_at: string;
  published_by: string;
  current: boolean;
  bytes_deleted: boolean;
}

export interface FileRevisionHistory {
  path: string;
  revisions: FileRevision[];
  truncated: boolean;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const sha256 = /^[0-9a-f]{64}$/;
const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}

// asFileRevisionHistory reads the revision history of exactly the file asked
// about: newest first with strictly falling entry revisions, at most one
// current revision and only ever the newest, each a well-formed ID, digest
// and UTC time, a deleted one never offered for download.
export function asFileRevisionHistory(v: unknown, path: string): FileRevisionHistory {
  if (typeof v !== "object" || v === null) bad();
  const o = v as Record<string, unknown>;
  const e = o.entry as Record<string, unknown> | null | undefined;
  if (
    o.profile !== "namespace-revisions-v1" ||
    typeof o.truncated !== "boolean" ||
    !Array.isArray(o.revisions) ||
    o.revisions.length < 1 ||
    o.revisions.length > 100 ||
    typeof e !== "object" ||
    e === null ||
    e.path !== path ||
    e.kind !== "file"
  )
    bad();
  const revisions = (o.revisions as unknown[]).map((raw): FileRevision => {
    if (typeof raw !== "object" || raw === null) bad();
    const r = raw as Record<string, unknown>;
    const n = (k: string, min: number) => {
      const x = r[k];
      if (typeof x !== "number" || !Number.isSafeInteger(x) || x < min) bad();
      return x as number;
    };
    const s = (k: string, pattern: RegExp) => {
      const x = r[k];
      if (typeof x !== "string" || !pattern.test(x)) bad();
      return x as string;
    };
    if (typeof r.current !== "boolean" || typeof r.bytes_deleted !== "boolean") bad();
    return {
      entry_revision: n("entry_revision", 1),
      revision_id: s("revision_id", uuid),
      size_bytes: n("size_bytes", 0),
      sha256: s("sha256", sha256),
      published_at: s("published_at", instant),
      published_by: s("published_by", uuid),
      current: r.current as boolean,
      bytes_deleted: r.bytes_deleted as boolean,
    };
  });
  revisions.forEach((r, i) => {
    if ((r.current && i !== 0) || (i > 0 && r.entry_revision >= revisions[i - 1]!.entry_revision)) bad();
  });
  return { path, revisions, truncated: o.truncated as boolean };
}

// revisionState says what a revision is to the person reading the list.
export function revisionState(r: FileRevision): string {
  if (r.current) return "Current";
  return r.bytes_deleted ? "Earlier; bytes deleted under retention" : "Earlier";
}

// revisionTime is a revision's publication time in UTC, to the second.
export function revisionTime(r: FileRevision): string {
  return r.published_at.slice(0, 19).replace("T", " ") + " UTC";
}
