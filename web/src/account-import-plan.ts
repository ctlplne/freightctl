import { homeFolderName, type AccountTemplate } from "./account-template-types";

// Importing a list of people as accounts from one template. The browser and
// `freightctl account-import` read the list the same way and derive the
// same account ID and request key for each label, so running the same list
// again finds the accounts already made instead of making duplicates.
export const maxImportRows = 200;
export const maxImportBytes = 64 << 10;

export interface ImportRow {
  row: number;
  label: string;
  folder: string;
}
export interface ImportPlan {
  rows: ImportRow[];
  problems: string[];
}

const encoder = new TextEncoder();

// The server's account label rule: 1 to 128 bytes of NFC text with no
// surrounding spaces and no control characters.
export function validAccountLabel(s: string): boolean {
  return s !== "" && encoder.encode(s).length <= 128 && s.trim() === s && s.normalize("NFC") === s && !/[\u0000-\u001f\u007f-\u009f]/.test(s);
}

// RFC 4180 rows: quoted fields may hold commas, doubled quotes and line
// breaks. A quote inside an unquoted field, text after a closing quote or
// an unclosed quote makes the whole list unreadable (null).
export function csvRows(text: string): string[][] | null {
  const rows: string[][] = [];
  let row: string[] = [],
    field = "",
    quoted = false,
    closed = false,
    i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        quoted = false;
        closed = true;
        i++;
        continue;
      }
      field += c;
      i++;
      continue;
    }
    if (c === ",") {
      row.push(field);
      field = "";
      closed = false;
      i++;
      continue;
    }
    if (c === "\r" || c === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      closed = false;
      i += c === "\r" && text[i + 1] === "\n" ? 2 : 1;
      continue;
    }
    if (closed) return null;
    if (c === '"') {
      if (field !== "") return null;
      quoted = true;
      i++;
      continue;
    }
    field += c;
    i++;
  }
  if (quoted) return null;
  if (field !== "" || closed || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

export function importFolder(template: AccountTemplate, label: string): string {
  if (!template.home_folders) return template.namespace_root;
  const name = homeFolderName(label);
  return name === "" ? "" : `${template.namespace_root === "/" ? "" : template.namespace_root}/${name}`;
}

// The list may be one name per line, or a CSV whose header row names a
// "label" column. Blank rows are skipped; every other problem is reported
// with its row number and nothing is imported until the list is clean.
export function planImport(text: string, template: AccountTemplate, limit = maxImportRows): ImportPlan {
  if (encoder.encode(text).length > maxImportBytes) return { rows: [], problems: ["The list is larger than 64 KiB. Split it into smaller lists."] };
  const table = csvRows(text.replace(/^﻿/, ""));
  if (table === null) return { rows: [], problems: ["The list is not valid CSV: a quote is not closed, or a quoted name has text after its closing quote."] };
  const problems: string[] = [];
  const header = (table[0] ?? []).map((h) => h.trim().toLowerCase());
  let column = 0,
    start = 0;
  if (header.includes("label")) {
    column = header.indexOf("label");
    start = 1;
  } else if (header.length > 1) {
    return { rows: [], problems: ['A list with several columns needs a header row with a "label" column.'] };
  }
  const rows: ImportRow[] = [];
  const labels = new Map<string, number>(),
    folders = new Map<string, number>();
  for (let i = start; i < table.length; i++) {
    const cells = table[i]!;
    if (cells.every((c) => c.trim() === "")) continue;
    const row = i + 1;
    const label = (cells[column] ?? "").trim().normalize("NFC");
    if (!validAccountLabel(label)) {
      problems.push(`Row ${row}: a label must be 1 to 128 bytes of text without control characters.`);
      continue;
    }
    const folder = importFolder(template, label);
    if (folder === "") {
      problems.push(`Row ${row}: "${label}" cannot name a folder; use letters or digits, and not the reserved name freightctl.`);
      continue;
    }
    const sameLabel = labels.get(label);
    if (sameLabel !== undefined) {
      problems.push(`Row ${row}: "${label}" repeats row ${sameLabel}.`);
      continue;
    }
    const sameFolder = template.home_folders ? folders.get(folder) : undefined;
    if (sameFolder !== undefined) {
      problems.push(`Row ${row}: "${label}" would get the same folder ${folder} as row ${sameFolder}.`);
      continue;
    }
    labels.set(label, row);
    folders.set(folder, row);
    rows.push({ row, label, folder });
  }
  if (rows.length === 0 && problems.length === 0) problems.push("The list has no names.");
  if (rows.length > limit) problems.push(`The list has ${rows.length} names; the browser imports at most ${limit} at once. Split it, or use freightctl account-import for up to 1,000.`);
  return { rows, problems };
}

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

// The same version-8 UUID as store.AccountIDFor.
export async function derivedAccountID(name: string): Promise<string> {
  const b = (await sha256Hex("freightctl-derived-account\u0000" + name)).slice(0, 32).split("");
  b[12] = "8";
  b[16] = "89ab"[parseInt(b[16]!, 16) % 4]!;
  const s = b.join("");
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
}

export async function importAccountID(tenant: string, partner: string, templateID: string, label: string): Promise<string> {
  return derivedAccountID(`account-import:${tenant.toLowerCase()}/${partner.toLowerCase()}/${templateID.toLowerCase()}/${label}`);
}

export async function importRequestKey(templateID: string, label: string): Promise<string> {
  return "account-import-" + (await sha256Hex(`account-import\u0000${templateID.toLowerCase()}\u0000${label}`)).slice(0, 48);
}
