import type { Upload, UploadPage } from "./types";
// Planning a batch upload: which of the chosen or dropped files can go into
// the current folder, and why the others cannot. These are the server's
// path rules (internal/vpath) and the session's size limit, checked before
// any byte is read; the server's own checks stay authoritative.
export const maxBatchFiles = 50;

export interface BatchSource {
  name: string;
  size: number;
}
export interface BatchItem {
  index: number;
  name: string;
  size: number;
  destination: string;
  problem: string | null;
}

const reserved = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/;
const utf8 = (s: string) => new TextEncoder().encode(s).length;

// Why name cannot be one path component, or null when it can.
export function componentProblem(name: string): string | null {
  if (name === "" || name === "." || name === "..") return "has no usable name";
  if (utf8(name) > 255) return "has a name longer than 255 bytes";
  if (name.endsWith(".") || name.endsWith(" ")) return "has a name ending in a dot or space";
  if (/[\u0000-\u001f\u007f-\u009f\\:/]/.test(name)) return "has a name with a control character, slash, backslash or colon";
  if (name === ".freightctl") return "uses the reserved name .freightctl";
  if (reserved.test(name.split(".")[0]!.toUpperCase())) return "uses a name Windows reserves (such as CON or NUL)";
  return null;
}

const human = (n: number) => (n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MiB` : `${(n / 1073741824).toFixed(1)} GiB`);

export function planBatch(files: readonly BatchSource[], folder: string, maxBytes: number): BatchItem[] {
  const seen = new Set<string>();
  return files.map((f, index) => {
    const name = f.name.normalize("NFC");
    const destination = `${folder === "/" ? "" : folder}/${name}`;
    let problem = componentProblem(name);
    if (!problem && index >= maxBatchFiles) problem = `is beyond the ${maxBatchFiles} files one batch takes`;
    if (!problem && utf8(destination) > 1024) problem = "makes a path longer than 1,024 bytes";
    if (!problem && f.size > maxBytes) {
      // Rounded sizes can look equal just over the limit; then say bytes.
      const [size, limit] = human(f.size) === human(maxBytes) ? [`${f.size} bytes`, `${maxBytes} bytes`] : [human(f.size), human(maxBytes)];
      problem = `is too large: ${size}, and this server takes at most ${limit}`;
    }
    if (!problem && seen.has(name)) problem = "has the same name as another file in this batch";
    if (!problem) seen.add(name);
    return { index, name, size: f.size, destination, problem };
  });
}

// A batch chosen again after an interruption continues this account's own
// saved uploads. Uploads are matched by destination, size and SHA-256 (the
// file is hashed first), never by name alone.
export function savedKey(path: string, size: number, sha256: string): string {
  return `${path.normalize("NFC")}\u0000${size}\u0000${sha256}`;
}

// The saved uploads this account owns (at most maxPages pages), keyed by
// savedKey. Accelerated uploads (only their sending machine's CLI resumes
// them) and aborted or rejected ones are skipped; an unfinished upload wins
// over a finished one for the same key.
export async function savedUploads(source: { uploads(after: string, signal?: AbortSignal): Promise<UploadPage> }, signal: AbortSignal, maxPages = 20): Promise<Map<string, Upload>> {
  const found = new Map<string, Upload>();
  let after = "";
  for (let page = 0; page < maxPages; page++) {
    const p = await source.uploads(after, signal);
    for (const u of p.uploads) {
      if (u.segment_size !== undefined || (u.state !== "open" && u.state !== "completed")) continue;
      const k = savedKey(u.path, u.expected_size, u.expected_sha256);
      if (u.state === "open" || !found.has(k)) found.set(k, u);
    }
    if (!p.next) break;
    after = p.next;
  }
  return found;
}
