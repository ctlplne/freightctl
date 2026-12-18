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
    !uuid(o.wave_id) || !text(o.source_address, 64) || !text(o.source_user, 64) || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(String(o.source_host_fingerprint)) ||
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

const when = (t: string) => t.slice(0, 16).replace("T", " ") + " UTC";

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
