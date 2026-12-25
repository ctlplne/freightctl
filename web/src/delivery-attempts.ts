import { ApiError } from "./types";

// How often a delivery is tried before it gives up, which takes about a day
// (internal/delivery MaxAttempts, migration 208).
export const maxDeliveryAttempts = 60;
// The number that a second person's consent named before migration 208. One
// given then still covers eight attempts and no more.
export const earlierAttemptLimit = 8;

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};

/** Reads why a delivery is where it is, and when it is tried again. */
export function asDeliveryProgress(o: Record<string, unknown>, state: string): { reason: string; next_at?: string } {
  const { reason, next_at: next } = o;
  if (typeof reason !== "string" || !/^[a-z0-9_]{0,64}$/.test(reason)) return bad();
  if ((next !== undefined) !== (state === "retry") || (next !== undefined && (typeof next !== "string" || Number.isNaN(Date.parse(next))))) return bad();
  return { reason, ...(next === undefined ? {} : { next_at: next as string }) };
}

const reasons: Record<string, string> = {
  receiver_connection_failed: "the partner’s server could not be reached",
  network_not_allowed: "this installation may not connect to that address; whoever runs it can allow it with freightctl networks",
  receiver_name_unknown: "the server’s name has no address right now",
  receiver_host_key_changed: "the server showed another host key than the pinned one; confirm the new key with the partner before you pin it",
  receiver_certificate_expired: "the server’s certificate has expired or is not valid yet",
  receiver_certificate_untrusted: "the server’s certificate comes from another authority than the pinned one",
  receiver_certificate_name_mismatch: "the server’s certificate names another server",
  attempt_budget_exhausted: "every attempt was used and none got as far as publishing the file",
  reserved_destination_exists_or_unreadable: "the partner already has a file with the name agreed for this delivery",
  attempt_time_exceeded: "the line was too slow for this file, or the partner’s server hardly moved",
  attempt_interrupted: "the worker was stopped while it was sending",
  receiver_stage_open_failed: "the partner’s server refused to create the temporary file; it may be read-only or full",
  receiver_stage_write_failed: "the connection broke, or the server refused more, while the file was on its way; nothing was published",
  receiver_stage_read_failed: "the connection broke while the file was read back for the check; nothing was published",
  receiver_stage_integrity_failed: "what arrived was not the file that was sent; it was thrown away and is sent again from the beginning",
  receiver_file_sync_failed: "the partner’s server did not confirm that it stored the file; nothing was published",
  dav_stage_occupied: "somebody else’s file is in the partner’s staging folder under this delivery’s name; it was not touched",
  retry_requested: "a new round of attempts was asked for",
  publication_outcome_uncertain: "the partner’s last answer was lost, so it may have the file already; this is looked up, never sent again",
  worker_lost_during_publication: "the worker stopped while the partner took the file, so it may have it already; this is looked up, never sent again",
};

/** Says a reason in words, or names the code where there are none. */
export function deliveryReasonWords(code: string): string {
  return reasons[code.endsWith("_receiver_unavailable") ? "receiver_connection_failed" : code] ?? code.replaceAll("_", " ");
}

/** To the minute in UTC, whatever offset the answer used. */
export const attemptTime = (iso: string) => new Date(iso).toISOString().slice(0, 16).replace("T", " ") + " UTC";

// Where one delivery stands, for its row and its own view. States that say
// everything by themselves get no more words.
export function deliveryProgressWords(d: { state: string; reason: string; next_at?: string }): string {
  if (d.state === "retry" && d.next_at) return `waits until ${attemptTime(d.next_at)}: ${deliveryReasonWords(d.reason)}`;
  return ["blocked", "ambiguous"].includes(d.state) && d.reason ? deliveryReasonWords(d.reason) : "";
}

// What "try again" can do something for: a delivery that waits, and one that
// used up its attempts. Neither published anything.
export function canTryAgain(d: { state: string; reason: string }): boolean {
  return d.state === "retry" || (d.state === "blocked" && d.reason === "attempt_budget_exhausted");
}
