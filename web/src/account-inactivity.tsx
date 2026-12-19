import { useEffect, useRef, useState } from "react";
import { NoticeSettingsPanel } from "./account-notices";
import { Api } from "./api";
import { ApiError } from "./types";
import {
  asInactivityResult,
  asInactivityView,
  maxInactiveDays,
  minInactiveDays,
  previewWords,
  ruleWords,
  validInactiveDays,
  type InactivityPreview,
  type InactivityRule,
} from "./account-inactivity-types";

// The partner's inactivity rule (docs/account-inactivity.md): shown in
// words, with a preview of what saving a number of days would stop at once
// before it is saved. Each save names the revision shown, so a rule another
// manager changed meanwhile is reloaded instead of overwritten.
export function InactivityRulePanel({ api, refresh, onChanged, onNotice }: { api: Api; refresh: number; onChanged: () => void; onNotice: (m: string) => void }) {
  const [rule, setRule] = useState<InactivityRule | null>(null),
    [days, setDays] = useState(""),
    [preview, setPreview] = useState<InactivityPreview | null>(null),
    [busy, setBusy] = useState(false),
    [loads, setLoads] = useState(0);
  const asked = useRef(0);
  const n = Number(days);
  const valid = /^\d{1,4}$/.test(days) && validInactiveDays(n);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/account-inactivity`, {}, asInactivityView)
      .then((v) => {
        if (!live) return;
        setRule(v.rule);
        setDays((d) => d || String(v.rule.inactive_days ?? 90));
      })
      .catch(() => live && onNotice("The inactivity rule could not be read."));
    return () => {
      live = false;
    };
  }, [api, loads, refresh]);
  useEffect(() => {
    setPreview(null);
    if (!valid || rule === null) return;
    // Only the answer to the latest number is shown.
    const ticket = ++asked.current;
    api
      .request(`${api.prefix}/account-inactivity?preview_days=${n}`, {}, asInactivityView)
      .then((v) => ticket === asked.current && setPreview(v.preview ?? null))
      .catch(() => undefined);
  }, [api, days, rule]);
  async function save(next: number | null) {
    if (rule === null) return;
    setBusy(true);
    try {
      const r = await api.request(
        `${api.prefix}/account-inactivity`,
        { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ inactive_days: next, expected_revision: rule.revision }) },
        asInactivityResult,
      );
      setRule(r.rule);
      onNotice(next === null ? "Inactivity rule turned off." : `Inactivity rule saved: ${next} days.`);
      onChanged();
    } catch (e) {
      onNotice(
        e instanceof ApiError && e.code === "revision_conflict"
          ? "Another manager changed the rule since it was shown. It has been read again; check it and save again."
          : "The inactivity rule was not saved.",
      );
      setLoads((v) => v + 1);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="inactivity-title" className="inactivity-rule">
      <h3 id="inactivity-title">Unused accounts</h3>
      <p role="status">{rule === null ? "Reading the inactivity rule…" : ruleWords(rule)}</p>
      {rule !== null && (
        <form
          aria-label="Inactivity rule"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) void save(n);
          }}
        >
          <label>
            Stop accounts unused for (days)
            <input type="number" inputMode="numeric" min={minInactiveDays} max={maxInactiveDays} value={days} disabled={busy} onChange={(e) => setDays(e.target.value)} aria-describedby="inactivity-preview" />
          </label>
          <p id="inactivity-preview" className="help">
            {!valid ? `Enter a number of days from ${minInactiveDays} to ${maxInactiveDays}.` : preview ? previewWords(rule, preview) : "Checking what this would stop…"}
          </p>
          <button type="submit" className="primary" disabled={busy || !valid || (rule.inactive_days === n)}>
            {rule.inactive_days === null ? "Turn on" : "Save days"}
          </button>
          {rule.inactive_days !== null && (
            <button type="button" className="quiet" disabled={busy} onClick={() => void save(null)}>
              Turn off
            </button>
          )}
        </form>
      )}
      <NoticeSettingsPanel api={api} onNotice={onNotice} />
    </section>
  );
}
