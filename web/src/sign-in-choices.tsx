import { useEffect, useState, type FormEvent } from "react";
import { Api } from "./api";
import { ApiError, asSession, type Session } from "./types";

// The ways in a server offers besides the account credential file, like the
// sign at a door listing which keys it takes, and whether a passkey may
// stand in for the two-step code. The answer names no tenant, partner,
// provider or address.
export interface SignInMethods {
  oidc: boolean;
  saml: boolean;
  ldap: boolean;
  radius: boolean;
  passkeys: boolean;
}

export function asSignInMethods(value: unknown): SignInMethods {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ApiError("invalid_server_response", 502);
  const o = value as Record<string, unknown>;
  const keys = ["oidc", "saml", "ldap", "radius", "passkeys"];
  if (Object.keys(o).length !== keys.length || !keys.every((k) => typeof o[k] === "boolean")) throw new ApiError("invalid_server_response", 502);
  return { oidc: o.oidc as boolean, saml: o.saml as boolean, ldap: o.ldap as boolean, radius: o.radius as boolean, passkeys: o.passkeys as boolean };
}

// The same rules the server applies before it contacts the directory.
export const directoryUsername = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/;
export function validDirectorySignIn(username: string, password: string): boolean {
  return directoryUsername.test(username) && password !== "" && !password.includes("\0") && new TextEncoder().encode(password).length <= 512;
}

// RADIUS sign-in takes two steps when the server asks a question (most
// often a code from an authenticator app): the password earns a one-time
// challenge token and the server's prompt, and the answer to that prompt
// earns the session. The token lives only in this page's memory.
export const radiusChallengeToken = /^[0-9a-f]{64}$/;
export function validRadiusSecret(value: string): boolean {
  return value !== "" && !value.includes("\0") && new TextEncoder().encode(value).length <= 128;
}
export function validRadiusSignIn(username: string, password: string): boolean {
  return directoryUsername.test(username) && validRadiusSecret(password);
}
export type RadiusStep =
  | { kind: "session"; session: Session }
  | { kind: "challenge"; challenge: string; prompt: string; expires_at: string };
export function asRadiusStep(value: unknown): RadiusStep {
  if (typeof value === "object" && value !== null && !Array.isArray(value) && "challenge" in value) {
    const o = value as Record<string, unknown>;
    if (
      Object.keys(o).length !== 3 ||
      typeof o.challenge !== "string" ||
      !radiusChallengeToken.test(o.challenge) ||
      typeof o.prompt !== "string" ||
      o.prompt.length > 256 ||
      !/^[\x20-\x7e]*$/.test(o.prompt) ||
      typeof o.expires_at !== "string" ||
      o.expires_at.length > 64 ||
      !Number.isFinite(Date.parse(o.expires_at))
    )
      throw new ApiError("invalid_server_response", 502);
    return { kind: "challenge", challenge: o.challenge, prompt: o.prompt, expires_at: o.expires_at };
  }
  return { kind: "session", session: asSession(value) };
}

// A refused identity-provider sign-in comes back to the sign-in page as
// #sign-in-refused=<code>. Only the fixed code shape is accepted; the page
// explains it and removes it from the address bar.
export function parseSignInRefusal(hash: string): string | null {
  const m = /^#sign-in-refused=([a-z0-9_]{1,64})$/.exec(hash);
  return m ? m[1]! : null;
}

export const signInMessages: Record<string, string> = {
  oidc_no_delegated_role: "Your organization's account is not in a group that may use this workspace. Ask your administrator to add you.",
  saml_no_delegated_role: "Your organization's account is not in a group that may use this workspace. Ask your administrator to add you.",
  oidc_state_invalid: "That sign-in took too long or was opened twice. Start again with the button below.",
  saml_state_invalid: "That sign-in took too long or was opened twice. Start again with the button below.",
  oidc_token_rejected: "Your organization's sign-in answer could not be verified. Start again; if it keeps happening, tell your administrator.",
  saml_mfa_required: "This workspace needs the extra sign-in step at your organization, such as a code from your authenticator app, and your organization did not confirm it. Start again and complete that step; if you were not asked for one, tell your administrator.",
  oidc_mfa_required: "This workspace needs the extra sign-in step at your organization, such as a code from your authenticator app, and your organization did not confirm it. Start again and complete that step; if you were not asked for one, tell your administrator.",
  saml_response_rejected: "Your organization's sign-in answer could not be verified. Start again; if it keeps happening, tell your administrator.",
  oidc_provider_unavailable: "Your organization's sign-in service did not answer. Try again in a few minutes, or use your account credential file.",
  account_revoked: "This account was turned off by an administrator. Ask them to restore it.",
  ldap_credentials_invalid: "That directory username and password were not accepted. Check them and try again; five wrong passwords lock that username for 15 minutes.",
  ldap_sign_in_throttled: "Too many wrong passwords for that username. Wait 15 minutes, then try again.",
  ldap_no_delegated_role: "Your directory account is not in a group that may use this workspace. Ask your administrator to add you.",
  ldap_directory_unavailable: "The directory did not answer. Try again in a few minutes, or use your account credential file.",
  ldap_sign_in_busy: "The server is busy with other sign-ins. Wait a few seconds and try again.",
  invalid_ldap_sign_in_request: "Type your directory username (letters, digits, . _ @ -) and your password.",
  radius_credentials_invalid: "That username, password or code was not accepted. Start again; five refusals lock that username for 15 minutes.",
  radius_challenge_unknown: "That code step expired or was already used. Start again with your password.",
  radius_sign_in_throttled: "Too many refused attempts for that username. Wait 15 minutes, then try again.",
  radius_sign_in_busy: "The server is busy with other sign-ins. Wait a few seconds and try again.",
  radius_server_unavailable: "Your organization's sign-in server did not answer. Try again in a few minutes, or use your account credential file.",
  radius_no_delegated_role: "Your organization's account is not in a group that may use this workspace. Ask your administrator to add you.",
  invalid_radius_sign_in_request: "Type your username (letters, digits, . _ @ -), your password and, when asked, the code.",
};

// RadiusSignIn is the two-step form: username and password, then the
// server's question. A refused answer starts again, because the server
// consumed the token whatever the outcome.
function RadiusSignIn({ api, disabled, onStart, onSession, onError }: {
  api: Api;
  disabled: boolean;
  onStart: () => void;
  onSession: (s: Session) => void;
  onError: (e: unknown) => void;
}) {
  const [username, setUsername] = useState(""),
    [password, setPassword] = useState(""),
    [code, setCode] = useState(""),
    [question, setQuestion] = useState<{ challenge: string; prompt: string } | null>(null),
    [busy, setBusy] = useState(false);
  async function step(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    onStart();
    try {
      const next = question ? await api.radiusAnswer(question.challenge, code) : await api.radiusSignIn(username.trim(), password);
      if (next.kind === "session") {
        setQuestion(null);
        onSession(next.session);
      } else setQuestion({ challenge: next.challenge, prompt: next.prompt });
    } catch (e) {
      setQuestion(null);
      onError(e);
    } finally {
      setBusy(false);
      setPassword("");
      setCode("");
    }
  }
  return (
    <form aria-label="Password and code sign-in" onSubmit={(e) => void step(e)}>
      {question ? (
        <>
          <p id="radius-prompt" role="status">
            {question.prompt || "Your organization asks one more question, such as a code from your authenticator app."}
          </p>
          <label htmlFor="radius-code">Code</label>
          <input id="radius-code" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" spellCheck={false} aria-describedby="radius-prompt" />
          <button className="secondary wide" type="submit" disabled={disabled || busy || !validRadiusSecret(code)}>
            {busy ? "Checking…" : "Send the code"}
          </button>
          <button className="quiet" type="button" disabled={busy} onClick={() => { setQuestion(null); setCode(""); }}>
            Start again
          </button>
        </>
      ) : (
        <>
          <label htmlFor="radius-username">Username</label>
          <input id="radius-username" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" spellCheck={false} />
          <label htmlFor="radius-password">Password</label>
          <input id="radius-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          <p className="help">Your password, and any code your organization then asks for, go only to this server, which checks them with your organization's sign-in server and keeps nothing of them.</p>
          <button className="secondary wide" type="submit" disabled={disabled || busy || !validRadiusSignIn(username.trim(), password)}>
            {busy ? "Signing in…" : "Sign in with password and code"}
          </button>
        </>
      )}
    </form>
  );
}

// SignInChoices shows a button for each identity provider and a form for
// the directory, only for what this server offers. A provider button is an
// ordinary link: the server sends the browser to the provider and back.
export function SignInChoices({ api, disabled, onStart, onSession, onError }: {
  api: Api;
  disabled: boolean;
  onStart: () => void;
  onSession: (s: Session) => void;
  onError: (e: unknown) => void;
}) {
  const [methods, setMethods] = useState<SignInMethods | null>(null),
    [username, setUsername] = useState(""),
    [password, setPassword] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const c = new AbortController();
    api.signInMethods(c.signal).then(setMethods).catch(() => !c.signal.aborted && setMethods(null));
    return () => c.abort();
  }, [api]);
  async function directory(event: FormEvent) {
    event.preventDefault();
    if (busy || !validDirectorySignIn(username.trim(), password)) return;
    setBusy(true);
    onStart();
    try {
      onSession(await api.directorySignIn(username.trim(), password));
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
      setPassword("");
    }
  }
  if (!methods || !(methods.oidc || methods.saml || methods.ldap || methods.radius)) return null;
  return (
    <section aria-label="Other ways to sign in" className="sign-in-choices">
      <h2>Or sign in with your organization</h2>
      {methods.oidc && (
        <p>
          <a className="button secondary wide" href="/v1/oidc/start">Sign in with your organization's account</a>
        </p>
      )}
      {methods.saml && (
        <p>
          <a className="button secondary wide" href="/v1/saml/start">Sign in with single sign-on (SAML)</a>
        </p>
      )}
      {methods.ldap && (
        <form aria-label="Directory sign-in" onSubmit={(e) => void directory(e)}>
          <label htmlFor="directory-username">Directory username</label>
          <input id="directory-username" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" spellCheck={false} />
          <label htmlFor="directory-password">Directory password</label>
          <input id="directory-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          <p className="help">Your directory password goes only to this server, which checks it with your organization's directory and keeps nothing of it.</p>
          <button className="secondary wide" type="submit" disabled={disabled || busy || !validDirectorySignIn(username.trim(), password)}>
            {busy ? "Signing in…" : "Sign in with the directory"}
          </button>
        </form>
      )}
      {methods.radius && <RadiusSignIn api={api} disabled={disabled} onStart={onStart} onSession={onSession} onError={onError} />}
    </section>
  );
}
