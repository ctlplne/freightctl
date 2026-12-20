import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

// Passkeys and security keys: a second way through two-step sign-in. The
// person's device keeps a private key and signs a fresh challenge; the server
// keeps only the public half. Decoders refuse anything but the exact server
// shapes, so an inconsistent reply is an error, not something to show.
export interface Passkey {
  id: string;
  label: string;
  rp_id: string;
  algorithm: -7 | -8 | -257;
  backup_eligible: boolean;
  created_at: string;
  state: "active" | "removed";
  revision: number;
  last_operation: "register" | "use" | "remove";
}
export interface PasskeyCeremony {
  challenge: string;
  rp_id: string;
  user_id?: string;
  user_name?: string;
  credential_ids: string[];
  timeout_ms: number;
}
export interface PasskeyResult {
  passkey: Passkey;
  replayed: boolean;
}

export const passkeyLimit = 10;
const rpID = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
const base64url = /^[A-Za-z0-9_-]+$/;
export const algorithmNames: Record<number, string> = { [-7]: "ES256", [-8]: "Ed25519", [-257]: "RS256" };

// The server's label rule: 1-64 printable characters, no surrounding spaces.
export function validPasskeyLabel(label: string): boolean {
  return label !== "" && label === label.trim() && [...label].length <= 64 && !/[\u0000-\u001f\u007f-\u009f]/.test(label);
}

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (required.some((k) => !Object.hasOwn(o, k)) || Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))) bad();
  return o;
}
function encoded(value: unknown, minimumBytes: number, maximumBytes: number): string {
  if (typeof value !== "string" || !base64url.test(value) || value.length % 4 === 1) bad();
  const bytes = Math.floor((value.length * 3) / 4);
  if (bytes < minimumBytes || bytes > maximumBytes) bad();
  return value;
}

export function asPasskey(value: unknown): Passkey {
  const o = exact(value, ["id", "label", "rp_id", "algorithm", "backup_eligible", "created_at", "state", "revision", "last_operation"]);
  if (typeof o.id !== "string" || !uuid(o.id) || typeof o.label !== "string" || !validPasskeyLabel(o.label) || typeof o.rp_id !== "string" || !rpID.test(o.rp_id)) bad();
  if (o.algorithm !== -7 && o.algorithm !== -8 && o.algorithm !== -257) bad();
  if (typeof o.backup_eligible !== "boolean" || (o.state !== "active" && o.state !== "removed")) bad();
  if (typeof o.revision !== "number" || !Number.isSafeInteger(o.revision) || o.revision < 1) bad();
  if (o.last_operation !== "register" && o.last_operation !== "use" && o.last_operation !== "remove") bad();
  if ((o.state === "removed") !== (o.last_operation === "remove") || (o.last_operation === "register") !== (o.revision === 1)) bad();
  let created: string;
  try {
    created = instant(o.created_at);
  } catch {
    bad();
  }
  return { id: o.id, label: o.label, rp_id: o.rp_id, algorithm: o.algorithm, backup_eligible: o.backup_eligible, created_at: created, state: o.state, revision: o.revision, last_operation: o.last_operation };
}
export function asPasskeyList(value: unknown): Passkey[] {
  const o = exact(value, ["passkeys"]);
  if (!Array.isArray(o.passkeys) || o.passkeys.length > passkeyLimit) bad();
  const list = o.passkeys.map(asPasskey);
  if (list.some((p) => p.state !== "active") || new Set(list.map((p) => p.id)).size !== list.length) bad();
  return list;
}
// A registration names the user handle and account; a sign-in names
// neither and lists at least one key that may answer.
export function asPasskeyCeremony(value: unknown, registration: boolean, account?: string): PasskeyCeremony {
  const o = registration ? exact(value, ["challenge", "rp_id", "user_id", "user_name", "credential_ids", "timeout_ms"]) : exact(value, ["challenge", "rp_id", "credential_ids", "timeout_ms"]);
  const c: PasskeyCeremony = { challenge: encoded(o.challenge, 32, 32), rp_id: "", credential_ids: [], timeout_ms: 0 };
  if (typeof o.rp_id !== "string" || !rpID.test(o.rp_id)) bad();
  c.rp_id = o.rp_id;
  if (!Array.isArray(o.credential_ids) || o.credential_ids.length > passkeyLimit || (!registration && o.credential_ids.length === 0)) bad();
  c.credential_ids = o.credential_ids.map((id) => encoded(id, 1, 1023));
  if (typeof o.timeout_ms !== "number" || !Number.isSafeInteger(o.timeout_ms) || o.timeout_ms < 1000 || o.timeout_ms > 300000) bad();
  c.timeout_ms = o.timeout_ms;
  if (registration) {
    c.user_id = encoded(o.user_id, 32, 32);
    if (typeof o.user_name !== "string" || !uuid(o.user_name) || (account !== undefined && o.user_name !== account)) bad();
    c.user_name = o.user_name;
  }
  return c;
}
export function asPasskeyResult(value: unknown, want: Passkey["state"]): PasskeyResult {
  const o = exact(value, ["passkey", "replayed"]);
  const passkey = asPasskey(o.passkey);
  if (typeof o.replayed !== "boolean" || passkey.state !== want) bad();
  return { passkey, replayed: o.replayed };
}

export function toBase64url(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let text = "";
  for (const b of view) text += String.fromCharCode(b);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
export function fromBase64url(value: string): Uint8Array<ArrayBuffer> {
  if (!base64url.test(value)) throw new ApiError("invalid_server_response", 502);
  const text = atob(value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (value.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(text.length));
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.get === "function";
}

// The browser's own refusals, in words that say what to do next.
function browserRefusal(error: unknown): never {
  if (error instanceof DOMException) {
    if (error.name === "AbortError") throw error;
    if (error.name === "InvalidStateError") throw new ApiError("passkey_already_added", 409);
    if (error.name === "NotAllowedError") throw new ApiError("passkey_cancelled", 400);
    if (error.name === "SecurityError") throw new ApiError("passkey_wrong_address", 400);
  }
  throw new ApiError("passkey_browser_refused", 400);
}

const parameters: PublicKeyCredentialParameters[] = [-7, -8, -257].map((alg) => ({ type: "public-key", alg }));

// Asks the browser to make a new passkey for this account at this address.
export async function createPasskey(c: PasskeyCeremony, signal: AbortSignal): Promise<{ client_data_json: string; attestation_object: string }> {
  if (!passkeysSupported() || c.user_id === undefined || c.user_name === undefined) throw new ApiError("passkey_browser_refused", 400);
  let credential: Credential | null;
  try {
    credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: c.rp_id, name: "freightctl" },
        user: { id: fromBase64url(c.user_id), name: c.user_name, displayName: c.user_name },
        challenge: fromBase64url(c.challenge),
        pubKeyCredParams: parameters,
        excludeCredentials: c.credential_ids.map((id) => ({ type: "public-key", id: fromBase64url(id) })),
        authenticatorSelection: { residentKey: "discouraged", userVerification: "preferred" },
        attestation: "none",
        timeout: c.timeout_ms,
      },
      signal,
    });
  } catch (error) {
    browserRefusal(error);
  }
  if (!(credential instanceof PublicKeyCredential) || !(credential.response instanceof AuthenticatorAttestationResponse)) throw new ApiError("passkey_browser_refused", 400);
  return { client_data_json: toBase64url(credential.response.clientDataJSON), attestation_object: toBase64url(credential.response.attestationObject) };
}

// Asks the browser to answer a sign-in challenge with one of the listed
// keys, and packs the answer for the X-Freightctl-MFA-Passkey header.
export async function answerPasskeySignIn(c: PasskeyCeremony, signal: AbortSignal): Promise<string> {
  if (!passkeysSupported()) throw new ApiError("passkey_browser_refused", 400);
  let credential: Credential | null;
  try {
    credential = await navigator.credentials.get({
      publicKey: {
        challenge: fromBase64url(c.challenge),
        rpId: c.rp_id,
        allowCredentials: c.credential_ids.map((id) => ({ type: "public-key", id: fromBase64url(id) })),
        userVerification: "preferred",
        timeout: c.timeout_ms,
      },
      signal,
    });
  } catch (error) {
    browserRefusal(error);
  }
  if (!(credential instanceof PublicKeyCredential) || !(credential.response instanceof AuthenticatorAssertionResponse)) throw new ApiError("passkey_browser_refused", 400);
  const r = credential.response;
  return [credential.rawId, r.authenticatorData, r.clientDataJSON, r.signature].map(toBase64url).join(".");
}
