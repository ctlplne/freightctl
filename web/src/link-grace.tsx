import { useEffect, useState } from "react";
import { Api } from "./api";
import { asLinkGrace, asLinkGraceResult, linkGraceWords, maxGraceDays, minGraceDays, validGraceDays, type LinkGraceRule } from "./link-grace-types";
import { ApiError } from "./types";

// The partner's link rule (docs/link-grace.md). Each save names the revision
// shown, so a rule another manager changed meanwhile is read again instead of
// overwritten.
export function LinkGracePanel({ api, refresh, onNotice }: { api: Api; refresh: number; onNotice: (m: string) => void }) {
  const [rule, setRule] = useState<LinkGraceRule | null>(null),
    [days, setDays] = useState(""),
    [busy, setBusy] = useState(false),
    [loads, setLoads] = useState(0);
  const n = Number(days);
  const valid = /^\d{1,2}$/.test(days) && validGraceDays(n);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/link-grace`, {}, asLinkGrace)
      .then((r) => {
        if (!live) return;
        setRule(r);
        setDays((d) => d || String(r.grace_days ?? 7));
      })
      .catch(() => live && onNotice("The link rule could not be read."));
    return () => {
      live = false;
    };
  }, [api, loads, refresh]);
  async function save(next: number | null) {
    if (rule === null) return;
    setBusy(true);
    try {
      const r = await api.request(
        `${api.prefix}/link-grace`,
        { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ grace_days: next, expected_revision: rule.revision }) },
        asLinkGraceResult,
      );
      setRule(r.rule);
      onNotice(next === null ? "Link rule turned off." : `Link rule saved: ${next === 1 ? "1 day" : `${next} days`}.`);
    } catch (e) {
      onNotice(
        e instanceof ApiError && e.code === "revision_conflict"
          ? "Another manager changed the rule since it was shown. It has been read again; check it and save again."
          : "The link rule was not saved.",
      );
      setLoads((v) => v + 1);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="link-grace-title" className="inactivity-rule">
      <h3 id="link-grace-title">Links after sign-in</h3>
      <p className="help">Share links, packages, secure forms, sign-up forms, invitations and guests borrow the access of the person who made them.</p>
      <p role="status">{rule === null ? "Reading the link rule…" : linkGraceWords(rule)}</p>
      {rule !== null && (
        <form
          aria-label="Link rule"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) void save(n);
          }}
        >
          <label>
            Keep them working after a sign-in for (days)
            <input type="number" inputMode="numeric" min={minGraceDays} max={maxGraceDays} value={days} disabled={busy} onChange={(e) => setDays(e.target.value)} aria-describedby="link-grace-help" />
          </label>
          <p id="link-grace-help" className="help">
            {valid ? "Counts at once, also for links that exist already. Revoking an account, or changing what it may do, still ends its links at once." : `Enter a number of days from ${minGraceDays} to ${maxGraceDays}.`}
          </p>
          <button type="submit" className="primary" disabled={busy || !valid || rule.grace_days === n}>
            {rule.grace_days === null ? "Turn on" : "Save days"}
          </button>
          {rule.grace_days !== null && (
            <button type="button" className="quiet" disabled={busy} onClick={() => void save(null)}>
              Turn off
            </button>
          )}
        </form>
      )}
    </section>
  );
}
