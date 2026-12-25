import { ApiError, object } from "./types";

// A migration wave (docs/sftpgo-migration.md): one incumbent account's files
// copied into one folder here, then cut over (the incumbent and the copy
// compared identical, so the folder is in effect) or rolled back (what
// appeared since was carried back). Read here; copying, cutting over and
// rolling back are the operator's migration commands.
export interface MigrationWave {
  wave_id: string;
  source_address: string;
  source_user: string;
  source_host_fingerprint: string;
  source_root: string;
  target: string;
  manifest_sha256: string;
  copied: number;
  refused: number;
  bytes: number;
  state: "copied" | "cut_over" | "rolled_back";
  comparison_sha256?: string;
  returned?: number;
  rollback_sha256?: string;
  recorded_at: string;
  cut_over_at?: string;
  rolled_back_at?: string;
}
export interface MigrationWavePage {
  waves: MigrationWave[];
  next?: string;
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const hex64 = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && Number.isFinite(Date.parse(v));
const count = (v: unknown, hi: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= hi;
const text = (v: unknown, max: number) => typeof v === "string" && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);
const required = ["wave_id", "source_address", "source_user", "source_host_fingerprint", "source_root", "target", "manifest_sha256", "copied", "refused", "bytes", "state", "recorded_at"];
const optional = ["comparison_sha256", "returned", "rollback_sha256", "cut_over_at", "rolled_back_at"];

export function asMigrationWave(v: unknown): MigrationWave {
  const o = object(v);
  const keys = Object.keys(o);
  if (required.some((k) => !keys.includes(k)) || keys.some((k) => !required.includes(k) && !optional.includes(k))) bad();
  const cut = "cut_over_at" in o, back = "rolled_back_at" in o;
  if (
    !uuid(o.wave_id) || !text(o.source_address, 262) || !text(o.source_user, 64) || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(String(o.source_host_fingerprint)) ||
    !text(o.source_root, 1024) || !text(o.target, 768) || !hex64(o.manifest_sha256) || !count(o.copied, 1e9) || !count(o.refused, 1e9) ||
    !count(o.bytes, Number.MAX_SAFE_INTEGER) || !time(o.recorded_at) ||
    !["copied", "cut_over", "rolled_back"].includes(o.state as string) ||
    // The state says which steps happened; each step carries its own record.
    (o.state === "copied") !== !cut || ("comparison_sha256" in o) !== cut || (cut && (!time(o.cut_over_at) || !hex64(o.comparison_sha256))) ||
    (o.state === "rolled_back") !== back || ("rollback_sha256" in o) !== back || ("returned" in o) !== back ||
    (back && (!time(o.rolled_back_at) || !hex64(o.rollback_sha256) || !count(o.returned, 1e9)))
  )
    bad();
  return o as unknown as MigrationWave;
}

export function asMigrationWavePage(value: unknown): MigrationWavePage {
  const o = object(value);
  if (Object.keys(o).some((k) => k !== "waves" && k !== "next") || !Array.isArray(o.waves) || o.waves.length > 100 || ("next" in o && !uuid(o.next))) bad();
  return { waves: (o.waves as unknown[]).map(asMigrationWave), ...("next" in o ? { next: o.next as string } : {}) };
}

// An instant to the minute in UTC, whatever offset it was written with: a
// server outside UTC may answer "2026-12-20T02:34:00+05:30", which is
// 21:04 UTC, not 02:34.
export const utcMinute = (t: string) => new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const when = utcMinute;

// Where a wave stands, in plain words.
export function waveStateWords(w: MigrationWave): string {
  if (w.state === "rolled_back")
    return `rolled back on ${when(w.rolled_back_at!)}: ${w.returned} ${w.returned === 1 ? "file" : "files"} carried back to the old server`;
  if (w.state === "cut_over") return `in effect since ${when(w.cut_over_at!)}: the old server and the copy compared identical`;
  return `copied on ${when(w.recorded_at)}; not in effect until it is cut over`;
}

// How much a wave copied, in plain words.
export function waveCountWords(w: MigrationWave): string {
  const files = `${w.copied} ${w.copied === 1 ? "file" : "files"}`;
  const size = w.bytes < 1024 ? `${w.bytes} bytes` : w.bytes < 1024 * 1024 ? `${(w.bytes / 1024).toFixed(1)} KiB` : `${(w.bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${files}, ${size}${w.refused > 0 ? `; ${w.refused} refused` : ""}`;
}

// A recorded comparison of a wave (docs/sftpgo-migration.md, "Read each
// comparison"): one walk-through of the old server and the copy, either a
// check the operator ran or the last look a cut-over took. The counts say
// how many files matched and how many differed in each way; the differences
// themselves are read a page at a time.
export type DifferenceStatus = "source_changed" | "target_changed" | "new_at_source" | "gone_from_source" | "not_copied";
export const differenceStatuses: DifferenceStatus[] = ["source_changed", "target_changed", "new_at_source", "gone_from_source", "not_copied"];
export interface MigrationComparison {
  comparison_id: string;
  wave_id: string;
  purpose: "check" | "cut_over";
  report_sha256: string;
  identical: number;
  source_changed: number;
  target_changed: number;
  new_at_source: number;
  gone_from_source: number;
  not_copied: number;
  checked_at: string;
  recorded_at: string;
}
export interface MigrationComparisonPage {
  comparisons: MigrationComparison[];
  next?: string;
}
export interface MigrationDifference {
  ordinal: number;
  path: string;
  status: DifferenceStatus;
  source_sha256?: string;
  copied_sha256?: string;
}
export interface MigrationComparisonDetail {
  comparison: MigrationComparison;
  differences: MigrationDifference[];
  next?: number;
}

const comparisonKeys = ["comparison_id", "wave_id", "purpose", "report_sha256", "identical", ...differenceStatuses, "checked_at", "recorded_at"];

export function asMigrationComparison(v: unknown): MigrationComparison {
  const o = object(v);
  const keys = Object.keys(o);
  if (
    keys.length !== comparisonKeys.length || comparisonKeys.some((k) => !keys.includes(k)) || !uuid(o.comparison_id) || !uuid(o.wave_id) ||
    !["check", "cut_over"].includes(o.purpose as string) || !hex64(o.report_sha256) || !count(o.identical, 200000) ||
    differenceStatuses.some((k) => !count(o[k], 200000)) || !time(o.checked_at) || !time(o.recorded_at)
  )
    bad();
  return o as unknown as MigrationComparison;
}

export function asMigrationComparisonPage(value: unknown): MigrationComparisonPage {
  const o = object(value);
  if (Object.keys(o).some((k) => k !== "comparisons" && k !== "next") || !Array.isArray(o.comparisons) || o.comparisons.length > 100 || ("next" in o && !uuid(o.next)))
    bad();
  return { comparisons: (o.comparisons as unknown[]).map(asMigrationComparison), ...("next" in o ? { next: o.next as string } : {}) };
}

// A difference's path comes from the old server as it was named there, so
// it may hold any character; it is checked for size only and shown through
// visiblePath.
function asMigrationDifference(v: unknown): MigrationDifference {
  const o = object(v);
  const keys = Object.keys(o);
  const status = o.status as DifferenceStatus;
  if (
    keys.some((k) => !["ordinal", "path", "status", "source_sha256", "copied_sha256"].includes(k)) || !count(o.ordinal, 200000) || (o.ordinal as number) < 1 ||
    typeof o.path !== "string" || o.path.length === 0 || o.path.length > 65535 || !differenceStatuses.includes(status) ||
    // Only a file that changed at the old server has a new digest there, and
    // only a file that was copied has a copied digest.
    ("source_sha256" in o) !== (status === "source_changed") || ("source_sha256" in o && !hex64(o.source_sha256)) ||
    ("copied_sha256" in o) !== ["source_changed", "target_changed", "gone_from_source"].includes(status) || ("copied_sha256" in o && !hex64(o.copied_sha256))
  )
    bad();
  return o as unknown as MigrationDifference;
}

export function asMigrationComparisonDetail(value: unknown): MigrationComparisonDetail {
  const o = object(value);
  if (
    Object.keys(o).some((k) => !["comparison", "differences", "next"].includes(k)) || !Array.isArray(o.differences) || o.differences.length > 500 ||
    ("next" in o && (!count(o.next, 200000) || (o.next as number) < 1))
  )
    bad();
  const comparison = asMigrationComparison(o.comparison);
  const differences = (o.differences as unknown[]).map(asMigrationDifference);
  // Differences arrive in report order, one page after another.
  if (differences.some((d, i) => i > 0 && d.ordinal <= differences[i - 1]!.ordinal)) bad();
  return { comparison, differences, ...("next" in o ? { next: o.next as number } : {}) };
}

// Control characters in an old server's file name are shown as escapes, so
// a name cannot break a line or hide part of itself.
export function visiblePath(p: string): string {
  return p.replace(/[\u0000-\u001f\u007f]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

const statusWords: Record<DifferenceStatus, [string, string]> = {
  source_changed: ["changed at the old server", "decide which copy is right before cutting over"],
  target_changed: ["changed or gone here", "look at the folder here"],
  new_at_source: ["new at the old server", "copy it in a new wave"],
  gone_from_source: ["gone from the old server", "decide whether the copy should stay"],
  not_copied: ["not copied", "resolve why it was refused"],
};

// What a difference means, and the usual next step.
export function differenceWords(status: DifferenceStatus): { meaning: string; next: string } {
  const [meaning, next] = statusWords[status];
  return { meaning, next };
}

export function comparisonDifferences(c: MigrationComparison): number {
  return differenceStatuses.reduce((sum, k) => sum + c[k], 0);
}

// Which comparison this is: why it ran and when.
export function comparisonTitle(c: MigrationComparison): string {
  return `${c.purpose === "cut_over" ? "Compared to cut over" : "Checked"} on ${when(c.checked_at)}`;
}

// One comparison, in plain words.
export function comparisonWords(c: MigrationComparison): string {
  const different = comparisonDifferences(c);
  if (different === 0) return `${comparisonTitle(c)}: all ${c.identical} ${c.identical === 1 ? "file" : "files"} identical`;
  const parts = differenceStatuses.filter((k) => c[k] > 0).map((k) => `${c[k]} ${statusWords[k][0]}`);
  return `${comparisonTitle(c)}: ${c.identical} identical, ${different} different (${parts.join(", ")})`;
}

// A migration freeze window (docs/sftpgo-migration.md, "Freeze cut-overs for
// a while"): dates when no wave of the partner is cut over, like a shop not
// moving house in its busiest week. Account managers declare and cancel
// them; everyone sees them.
export type FreezeState = "upcoming" | "in_force" | "ended" | "cancelled";
export interface MigrationFreezeWindow {
  window_id: string;
  starts_at: string;
  ends_at: string;
  reason: string;
  state: FreezeState;
  declared_by: string;
  declared_at: string;
  cancelled_by?: string;
  cancelled_at?: string;
  replayed?: boolean;
}
export interface MigrationFreezePage {
  windows: MigrationFreezeWindow[];
  next?: string;
}

const freezeRequired = ["window_id", "starts_at", "ends_at", "reason", "state", "declared_by", "declared_at"];
const freezeOptional = ["cancelled_by", "cancelled_at", "replayed"];

export function asMigrationFreezeWindow(v: unknown): MigrationFreezeWindow {
  const o = object(v);
  const keys = Object.keys(o);
  const cancelled = o.state === "cancelled";
  if (
    freezeRequired.some((k) => !keys.includes(k)) || keys.some((k) => !freezeRequired.includes(k) && !freezeOptional.includes(k)) ||
    !uuid(o.window_id) || !time(o.starts_at) || !time(o.ends_at) || Date.parse(o.ends_at as string) <= Date.parse(o.starts_at as string) ||
    !text(o.reason, 500) || !["upcoming", "in_force", "ended", "cancelled"].includes(o.state as string) || !uuid(o.declared_by) || !time(o.declared_at) ||
    // A cancelled window names who ended it and when; no other does.
    ("cancelled_by" in o) !== cancelled || ("cancelled_at" in o) !== cancelled || (cancelled && (!uuid(o.cancelled_by) || !time(o.cancelled_at))) ||
    ("replayed" in o && o.replayed !== true)
  )
    bad();
  return o as unknown as MigrationFreezeWindow;
}

export function asMigrationFreezePage(value: unknown): MigrationFreezePage {
  const o = object(value);
  if (Object.keys(o).some((k) => k !== "windows" && k !== "next") || !Array.isArray(o.windows) || o.windows.length > 100 || ("next" in o && !uuid(o.next))) bad();
  return { windows: (o.windows as unknown[]).map(asMigrationFreezeWindow), ...("next" in o ? { next: o.next as string } : {}) };
}

// Where a freeze window stands, in plain words.
export function freezeWords(w: MigrationFreezeWindow): string {
  switch (w.state) {
    case "in_force":
      return `In force until ${utcMinute(w.ends_at)}: no wave is cut over until then`;
    case "upcoming":
      return `Starts ${utcMinute(w.starts_at)}, ends ${utcMinute(w.ends_at)}`;
    case "ended":
      return `Ended ${utcMinute(w.ends_at)}`;
    default:
      return `Cancelled ${utcMinute(w.cancelled_at!)}; it would have run until ${utcMinute(w.ends_at)}`;
  }
}

// A datetime-local value read as UTC ("2026-12-28T00:00" becomes
// "2026-12-28T00:00:00Z"), or "" when it is not one.
export function utcFromLocalInput(value: string): string {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value)) return "";
  const at = new Date(value + ":00Z");
  return Number.isFinite(at.getTime()) ? at.toISOString().replace(".000Z", "Z") : "";
}
