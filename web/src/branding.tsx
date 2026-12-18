import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { accentContrast, applyAccent, brandingLogoURL, minAccentContrast, signInLink, validBrandingInput, type Branding, type PublicBranding } from "./branding-types";

export const brandingMessages: Record<string, string> = {
  invalid_branding: "That branding was not valid. Use a name of 1 to 64 characters, a colour like #176249, a message of at most 500 characters, and a PNG logo of at most 64 KiB and 16 to 512 pixels on each side.",
  branding_contrast_too_low: "White button text would be hard to read on that colour. Choose a darker colour; the contrast must be at least 4.5 to 1.",
  branding_not_set: "This partner has no branding yet.",
};

// The partner's sign at the top of a link page: its logo, name and welcome
// message, and its accent on the page's buttons. A partner with no branding
// shows nothing.
export function PartnerBrand({ tenant, partner }: { tenant: string; partner: string }) {
  const api = useRef(new Api()).current;
  const [brand, setBrand] = useState<PublicBranding | null>(null);
  useEffect(() => {
    const c = new AbortController();
    api.publicBranding(tenant, partner, c.signal).then((b) => {
      setBrand(b);
      applyAccent(b.accent);
    }).catch(() => undefined);
    return () => c.abort();
  }, [tenant, partner]);
  if (!brand) return null;
  const logo = brand.logo_sha256 ? brandingLogoURL(tenant, partner, brand.logo_sha256) : "";
  return (
    <section aria-label="Who you are exchanging with" className="partner-brand">
      {logo && <img src={logo} alt="" width={48} height={48} />}
      <div>
        <p className="partner-name">{brand.display_name}</p>
        {brand.message && <p className="pre-line help">{brand.message}</p>}
      </div>
    </section>
  );
}

async function base64Of(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

// The account manager's form for the partner's sign, in the Accounts tab.
export function BrandingSettings({ api, session, onError, onNotice, onSaved }: {
  api: Api;
  session: Session;
  onError: (error: unknown) => void;
  onNotice: (message: string) => void;
  onSaved: (b: Branding) => void;
}) {
  const [current, setCurrent] = useState<Branding | null>(null),
    [loaded, setLoaded] = useState(false),
    [name, setName] = useState(""),
    [accent, setAccent] = useState("#176249"),
    [message, setMessage] = useState(""),
    [logo, setLogo] = useState<File | null>(null),
    [removeLogo, setRemoveLogo] = useState(false),
    [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement | null>(null);
  const preview = useRef<HTMLSpanElement | null>(null);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current_ = () => api.session === session && owner.current === stamp;
  useEffect(() => {
    const c = new AbortController();
    api.branding(c.signal).then((b) => {
      if (!current_()) return;
      setCurrent(b);
      setName(b.display_name);
      setAccent(b.accent);
      setMessage(b.message);
    }).catch((e) => {
      if (current_() && !c.signal.aborted && !(e instanceof ApiError && e.code === "branding_not_set")) onError(e);
    }).finally(() => current_() && setLoaded(true));
    return () => c.abort();
  }, [api, session]);
  useEffect(() => {
    // The sample button shows the colour through the same custom property.
    preview.current?.style.setProperty("--accent", accent);
  }, [accent]);
  const input = { display_name: name.trim(), accent, message };
  const contrast = accentContrast(accent);
  const valid = validBrandingInput(input) && (!logo || (logo.size <= 64 << 10 && logo.type === "image/png"));
  async function save() {
    if (busy || !valid) return;
    setBusy(true);
    try {
      const choice = logo ? { base64: await base64Of(logo) } : removeLogo ? ("remove" as const) : ("keep" as const);
      const saved = await api.setBranding(input, current?.revision ?? 0, choice);
      if (!current_()) return;
      setCurrent(saved);
      setLogo(null);
      setRemoveLogo(false);
      if (fileInput.current) fileInput.current.value = "";
      onSaved(saved);
      onNotice(`Saved the branding as revision ${saved.revision}. Link pages and this workspace now show it.`);
    } catch (e) {
      if (current_()) onError(e);
    } finally {
      if (current_()) setBusy(false);
    }
  }
  if (!loaded) return null;
  const tenant = session.identity.tenant_id,
    partner = session.identity.partner_id;
  return (
    <section aria-label="Partner branding" className="panel">
      <h2>Partner branding</h2>
      <p className="help">
        The name, colour, welcome line and logo shown at the top of this partner's pages: share links, guest packages, invitations, sign-up and secure forms, and this workspace. Anyone holding one of those links sees it, so put nothing private here. A logo is a PNG of at most 64 KiB and 16 to 512 pixels a side; freightctl redraws it as plain pixels before keeping it.
      </p>
      <form aria-label="Partner branding" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <label>Display name<input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="organization" /></label>
        <label>Accent colour<input type="color" value={accent} onChange={(e) => setAccent(e.target.value.toLowerCase())} /></label>
        <p className="help" role="status">
          White text on {accent}: {contrast.toFixed(1)} to 1 {contrast >= minAccentContrast ? "(readable)" : `(too light; needs ${minAccentContrast} to 1)`}.{" "}
          <span ref={preview} className="branding-sample" aria-hidden="true">Sample button</span>
        </p>
        <label>Welcome message (optional)<textarea value={message} onChange={(e) => setMessage(e.target.value)} rows={3} maxLength={500} /></label>
        <label>Logo (PNG, optional)<input ref={fileInput} type="file" accept="image/png" onChange={(e) => { setLogo(e.target.files?.[0] ?? null); setRemoveLogo(false); }} /></label>
        {current?.logo_sha256 && (
          <p>
            Current logo: <img src={brandingLogoURL(tenant, partner, current.logo_sha256)} alt="Current partner logo" width={48} height={48} />{" "}
            <label className="schedule-checkbox"><input type="checkbox" checked={removeLogo} disabled={logo !== null} onChange={(e) => setRemoveLogo(e.target.checked)} />Remove the logo</label>
          </p>
        )}
        <button type="submit" className="primary" disabled={busy || !valid}>{current ? "Save branding" : "Set branding"}</button>
      </form>
      {current && <p className="help">Revision {current.revision}, changed {current.changed_at}.</p>}
      <label>Sign-in link for this partner<input readOnly value={signInLink(window.location.origin, tenant, partner)} onFocus={(e) => e.currentTarget.select()} spellCheck={false} /></label>
      <p className="help">
        Give this link to the people who sign in to this partner: it opens the sign-in page with the workspace IDs filled in and this branding on top. It is not a secret and grants nothing; each person still needs their own credential file.{" "}
        <button type="button" className="quiet" onClick={() => void navigator.clipboard.writeText(signInLink(window.location.origin, tenant, partner)).then(() => onNotice("Copied the sign-in link."), () => onNotice("Copying was not allowed here; select the link and copy it."))}>Copy sign-in link</button>
      </p>
    </section>
  );
}
