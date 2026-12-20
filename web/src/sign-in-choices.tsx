import { useEffect, useState, type FormEvent } from "react";
import { Api } from "./api";
import { ApiError, type Session } from "./types";

// The ways in a server offers besides the account credential file, like the
// sign at a door listing which keys it takes. The answer names no tenant,
// partner, provider or address.
export interface SignInMethods {
  oidc: boolean;
  saml: boolean;
  ldap: boolean;
  radius: boolean;
}

export function asSignInMethods(value: unknown): SignInMethods {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ApiError("invalid_server_response", 502);
  const o = value as Record<string, unknown>;
  const keys = ["oidc", "saml", "ldap", "radius"];
  if (Object.keys(o).length !== keys.length || !keys.every((k) => typeof o[k] === "boolean")) throw new ApiError("invalid_server_response", 502);
  return { oidc: o.oidc as boolean, saml: o.saml as boolean, ldap: o.ldap as boolean, radius: o.radius as boolean };
}

// The same rules the server applies before it contacts the directory.
export const directoryUsername = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/;
export function validDirectorySignIn(username: string, password: string): boolean {
  return directoryUsername.test(username) && password !== "" && !password.includes("\0") && new TextEncoder().encode(password).length <= 512;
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
  saml_response_rejected: "Your organization's sign-in answer could not be verified. Start again; if it keeps happening, tell your administrator.",
  oidc_provider_unavailable: "Your organization's sign-in service did not answer. Try again in a few minutes, or use your account credential file.",
  account_revoked: "This account was turned off by an administrator. Ask them to restore it.",
  ldap_credentials_invalid: "That directory username and password were not accepted. Check them and try again; five wrong passwords lock that username for 15 minutes.",
  ldap_sign_in_throttled: "Too many wrong passwords for that username. Wait 15 minutes, then try again.",
  ldap_no_delegated_role: "Your directory account is not in a group that may use this workspace. Ask your administrator to add you.",
  ldap_directory_unavailable: "The directory did not answer. Try again in a few minutes, or use your account credential file.",
  ldap_sign_in_busy: "The server is busy with other sign-ins. Wait a few seconds and try again.",
  invalid_ldap_sign_in_request: "Type your directory username (letters, digits, . _ @ -) and your password.",
};

// SignInChoices shows a button for each identity provider and a form for
// the directory, only for what this server offers. A provider button is an
// ordinary link: the server sends the browser to the provider and back.
export function SignInChoices({ api, disabled, onSession, onError }: {
  api: Api;
  disabled: boolean;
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
    try {
      onSession(await api.directorySignIn(username.trim(), password));
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
      setPassword("");
    }
  }
  if (!methods || !(methods.oidc || methods.saml || methods.ldap)) return null;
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
    </section>
  );
}
