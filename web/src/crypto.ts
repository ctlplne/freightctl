// Browser cryptography boundary: standard platform randomness and the pinned
// noble SHA-256 implementation. No keys or file bytes enter model context.
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

export function operationKey(): string {
  return crypto.randomUUID();
}
export function digestBytes(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes));
}

export async function hashFileSlices(
  file: File,
  progress: (bytes: number) => void,
): Promise<string> {
  const hash = sha256.create();
  try {
    for (let offset = 0; offset < file.size; offset += 1048576) {
      const bytes = new Uint8Array(
        await file
          .slice(offset, Math.min(file.size, offset + 1048576))
          .arrayBuffer(),
      );
      try {
        hash.update(bytes);
      } finally {
        bytes.fill(0);
      }
      progress(Math.min(file.size, offset + 1048576));
    }
    return bytesToHex(hash.digest());
  } finally {
    hash.destroy();
  }
}

export function digestFile(
  file: File,
  progress: (bytes: number) => void,
  signal: AbortSignal,
): Promise<string> {
  if (signal.aborted)
    return Promise.reject(new DOMException("Canceled", "AbortError"));
  return new Promise((resolve, reject) => {
    const worker = new Worker("/assets/hash-worker.js", { type: "module" });
    const finish = () => {
      worker.terminate();
      signal.removeEventListener("abort", abort);
    };
    const abort = () => {
      finish();
      reject(new DOMException("Canceled", "AbortError"));
    };
    signal.addEventListener("abort", abort, { once: true });
    worker.onmessage = (event: MessageEvent<unknown>) => {
      const value = event.data;
      if (typeof value !== "object" || value === null) {
        finish();
        reject(new Error("file_read_failed"));
        return;
      }
      const data = value as Record<string, unknown>;
      if (
        typeof data.progress === "number" &&
        Number.isSafeInteger(data.progress) &&
        data.progress >= 0 &&
        data.progress <= file.size
      )
        progress(data.progress);
      if (
        typeof data.digest === "string" &&
        /^[0-9a-f]{64}$/.test(data.digest)
      ) {
        finish();
        resolve(data.digest);
      }
      if (data.error === true) {
        finish();
        reject(new Error("file_read_failed"));
      }
    };
    worker.onerror = () => {
      finish();
      reject(new Error("file_read_failed"));
    };
    worker.postMessage(file);
  });
}

// Generate before enrollment so response loss cannot strand a credential.
// The returned buffer is cleared by the UI; browser/Blob copies are managed by
// the platform and cannot be promised to disappear immediately.
export function newAccountCredential(): {
  bytes: Uint8Array;
  fingerprint: string;
} {
  const entropy = crypto.getRandomValues(new Uint8Array(32));
  try {
    const bytes = new TextEncoder().encode(bytesToHex(entropy));
    return { bytes, fingerprint: digestBytes(bytes) };
  } finally {
    entropy.fill(0);
  }
}

// Sign-up proof of work (internal/api/signup_proof.go): find a nonce that
// makes SHA-256 over the form, a ten-minute window, the request's key and
// contents, and the nonce start with signupProofBits zero bits. Each field
// is a netstring (byte length, colon, bytes, comma). The search yields to
// the page every few thousand tries so it stays responsive.
export const signupProofBits = 16;
export function signupProofMessage(fields: string[]): Uint8Array {
  const encoder = new TextEncoder();
  let text = "";
  for (const f of ["freightctl-signup-proof-v1", ...fields]) text += `${encoder.encode(f).length}:${f},`;
  return encoder.encode(text);
}
function zeroBits(digest: Uint8Array): number {
  let bits = 0;
  for (const b of digest) {
    if (b === 0) {
      bits += 8;
      continue;
    }
    return bits + Math.clz32(b) - 24;
  }
  return bits;
}
// bits is how many leading zero bits the form asks for now (its proof_bits:
// 16, more under load, at most 22); each extra bit doubles the search.
export async function signupProof(form: string, key: string, input: { name: string; email: string; organization: string; message: string }, now = Date.now(), bits = signupProofBits): Promise<{ proof_window: number; proof_nonce: string }> {
  if (!Number.isInteger(bits) || bits < signupProofBits || bits > 22) throw new Error("invalid proof difficulty");
  const window = Math.floor(now / 1000 / 600);
  for (let n = 0; ; n++) {
    const nonce = n.toString(36);
    if (zeroBits(sha256(signupProofMessage([form, String(window), key, input.name, input.email, input.organization, input.message, nonce]))) >= bits) return { proof_window: window, proof_nonce: nonce };
    if (n % 4096 === 4095) await new Promise((resolve) => setTimeout(resolve, 0));
  }
}
