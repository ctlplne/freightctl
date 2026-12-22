import { ApiError } from "./types";
import { digestBytes, operationKey } from "./crypto";
import type { FormFileProgress, FormSubmissionResult } from "./form-types";

// A small file goes in one request. A larger one goes in pieces, so a line
// that breaks costs the piece that was on its way and not the whole file.
export const wholeFormFileBytes = 4 * 1024 * 1024;

// What sendInPieces needs from the page around it: the three requests, a
// clock, and a way to wait.
export interface PiecePort {
  progress(): Promise<FormFileProgress>;
  piece(offset: number, data: Uint8Array): Promise<FormFileProgress>;
  complete(): Promise<FormSubmissionResult>;
  now(): number;
  wait(milliseconds: number): Promise<void>;
}

const firstPiece = 1024 * 1024;
const pauses = [1, 2, 4, 8, 15, 30];
// So long without a single piece arriving means that waiting is not enough.
export const patienceMilliseconds = 10 * 60 * 1000;

// passing says that trying again may help: no answer came, or the server is
// busy or restarting. A refusal with a reason is final.
function passing(e: unknown): boolean {
  if (!(e instanceof ApiError)) return !(e instanceof DOMException && e.name === "AbortError");
  if (e.status === 507) return false;
  return e.status === 408 || e.status === 429 || (e.status >= 500 && !["invalid_server_response", "response_budget_exceeded"].includes(e.code));
}

// sendInPieces sends the rest of a file, wherever it stopped before. Pieces
// grow while the line is quick and shrink when it is slow or breaks. onState
// hears how many bytes arrived, and whether it is waiting for the line.
export async function sendInPieces(port: PiecePort, file: Blob, onState: (arrived: number, waiting: boolean) => void): Promise<FormSubmissionResult> {
  let failures = 0,
    chances = 3,
    last = port.now();
  async function insist<T>(ask: () => Promise<T>, arrived: number): Promise<T> {
    for (let interrupted = false; ; interrupted = true) {
      try {
        const answer = await ask();
        // The line is back after an interruption: give the pieces a fair
        // chance, but not for ever.
        if (interrupted && chances-- > 0) last = Math.max(last, port.now() - patienceMilliseconds / 2);
        return answer;
      } catch (e) {
        if (!passing(e)) throw e;
        if (port.now() - last > patienceMilliseconds) throw new ApiError("form_line_lost", 503);
        onState(arrived, true);
        await port.wait(pauses[Math.min(failures++, pauses.length - 1)]! * 1000);
      }
    }
  }
  let at = await insist(() => port.progress(), 0),
    length = firstPiece;
  const fits = (n: number) => Math.max(at.min_piece_bytes, Math.min(at.max_piece_bytes, n));
  while (at.state === "received" && at.committed_offset < file.size) {
    const offset = at.committed_offset;
    onState(offset, false);
    length = fits(length);
    const data = new Uint8Array(await file.slice(offset, Math.min(file.size, offset + length)).arrayBuffer());
    const began = port.now();
    try {
      at = await port.piece(offset, data);
      const took = port.now() - began;
      if (took < 2000) length *= 2;
      else if (took > 8000) length /= 2;
      failures = 0;
      chances = 3;
      last = port.now();
    } catch (e) {
      const moved = e instanceof ApiError && e.code === "revision_conflict";
      if (!passing(e) && !moved) throw e;
      if (port.now() - last > patienceMilliseconds) throw new ApiError("form_line_lost", 503);
      if (!moved) length /= 4;
      onState(offset, true);
      await port.wait(pauses[Math.min(failures++, pauses.length - 1)]! * 1000);
      // The piece may have arrived although its answer did not.
      at = await insist(() => port.progress(), offset);
    } finally {
      data.fill(0);
    }
  }
  onState(file.size, false);
  return insist(() => port.complete(), file.size);
}

// The key under which this browser began to send exactly these answers and
// this file. Remembering it lets somebody who closed the page open the link
// again, choose the same file and go on where it stopped. What is kept is a
// digest and a random key for a day: no answer, no file name, no link.
const shelf = "freightctl-form-sends";
const keepMilliseconds = 24 * 60 * 60 * 1000;

export function sendingKey(meaning: string, storage: Storage | null, now: number): string {
  const digest = digestBytes(new TextEncoder().encode(meaning));
  const kept = readShelf(storage, now);
  const key = kept[digest]?.key ?? operationKey();
  kept[digest] = { key, at: kept[digest]?.at ?? now };
  writeShelf(storage, kept);
  return key;
}

export function forgetSending(meaning: string, storage: Storage | null, now: number): void {
  const kept = readShelf(storage, now);
  delete kept[digestBytes(new TextEncoder().encode(meaning))];
  writeShelf(storage, kept);
}

type Shelf = Record<string, { key: string; at: number }>;

function readShelf(storage: Storage | null, now: number): Shelf {
  const kept: Shelf = {};
  try {
    const raw: unknown = JSON.parse(storage?.getItem(shelf) ?? "{}");
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return kept;
    for (const [digest, v] of Object.entries(raw).slice(-50)) {
      const o = v as { key?: unknown; at?: unknown } | null;
      if (/^[0-9a-f]{64}$/.test(digest) && typeof o?.key === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(o.key) && typeof o.at === "number" && o.at <= now && now - o.at < keepMilliseconds)
        kept[digest] = { key: o.key, at: o.at };
    }
  } catch {
    // Storage may be switched off or hold something else. Then this page
    // still sends; it only cannot remember.
  }
  return kept;
}

function writeShelf(storage: Storage | null, kept: Shelf): void {
  try {
    if (Object.keys(kept).length === 0) storage?.removeItem(shelf);
    else storage?.setItem(shelf, JSON.stringify(kept));
  } catch {
    // As above.
  }
}

export function browserStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}
