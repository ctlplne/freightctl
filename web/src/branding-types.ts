import { uuid } from "./types";
import { bad, count, exact, id, text, when } from "./package-types";
import { validFormText } from "./form-types";

// Partner branding: the sign on a partner's door. Decoders accept only the
// exact server shapes.
export interface Branding {
  display_name: string;
  accent: string;
  message: string;
  logo_sha256: string | null;
  revision: number;
  changed_by: string;
  changed_at: string;
}
export interface PublicBranding {
  display_name: string;
  accent: string;
  message: string;
  logo_sha256: string | null;
}
export interface BrandingInput {
  display_name: string;
  accent: string;
  message: string;
}

export const minAccentContrast = 4.5;
const accentPattern = /^#[0-9a-f]{6}$/;

// The WCAG contrast ratio of white text on the accent; the server applies
// the same arithmetic and refuses below 4.5.
export function accentContrast(accent: string): number {
  if (!accentPattern.test(accent)) return 0;
  const channel = (i: number) => {
    const c = parseInt(accent.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  const luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  return 1.05 / (luminance + 0.05);
}

export function validBrandingInput(b: BrandingInput): boolean {
  return b.display_name !== "" && b.display_name === b.display_name.trim() && validFormText(b.display_name, 64) && new TextEncoder().encode(b.display_name).length <= 128
    && accentPattern.test(b.accent) && accentContrast(b.accent) >= minAccentContrast && validFormText(b.message, 500, true);
}

function digest(value: unknown): string | null {
  if (value === null) return null;
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) bad();
  return value;
}
function message(value: unknown): string {
  if (typeof value !== "string" || !validFormText(value, 500, true)) bad();
  return value;
}
function accent(value: unknown): string {
  if (typeof value !== "string" || !accentPattern.test(value)) bad();
  return value;
}

export function asBranding(value: unknown): Branding {
  const o = exact(value, ["display_name", "accent", "message", "logo_sha256", "revision", "changed_by", "changed_at"]);
  return {
    display_name: text(o.display_name, 64),
    accent: accent(o.accent),
    message: message(o.message),
    logo_sha256: digest(o.logo_sha256),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    changed_by: id(o.changed_by),
    changed_at: when(o.changed_at),
  };
}

export function asPublicBranding(value: unknown): PublicBranding {
  const o = exact(value, ["display_name", "accent", "message", "logo_sha256"]);
  return { display_name: text(o.display_name, 64), accent: accent(o.accent), message: message(o.message), logo_sha256: digest(o.logo_sha256) };
}

// The logo is served from this origin only; the digest in the address makes
// a changed logo a new address.
export function brandingLogoURL(tenant: string, partner: string, sha256: string): string {
  if (!uuid(tenant) || !uuid(partner) || !/^[0-9a-f]{64}$/.test(sha256)) return "";
  return `/v1/shared/${tenant}/${partner}/branding/logo?v=${sha256}`;
}

// Buttons take the partner's accent through CSS custom properties set from
// script, which the page's style-src 'self' policy permits; hover is a
// fifth darker.
export function applyAccent(accent: string | null): void {
  const root = document.documentElement.style;
  if (!accent || !accentPattern.test(accent)) {
    root.removeProperty("--accent");
    root.removeProperty("--accent-hover");
    return;
  }
  const darker = "#" + [1, 3, 5].map((i) => Math.round(parseInt(accent.slice(i, i + 2), 16) * 0.8).toString(16).padStart(2, "0")).join("");
  root.setProperty("--accent", accent);
  root.setProperty("--accent-hover", darker);
}

// A partner's sign-in page: the ordinary sign-in form with the partner's
// workspace IDs filled in and its public branding above it. The IDs are not
// secrets and the link grants nothing; the credential file still signs in.
export interface SignInFragment {
  tenant: string;
  partner: string;
}
export function parseSignInFragment(hash: string): SignInFragment | null {
  const m = /^#sign-in=([0-9a-f-]{36})\/([0-9a-f-]{36})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!)) return null;
  return { tenant: m[1]!, partner: m[2]! };
}
export function signInLink(origin: string, tenant: string, partner: string): string {
  return `${origin}/#sign-in=${tenant}/${partner}`;
}
