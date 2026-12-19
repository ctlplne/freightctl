import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError } from "./types";
import {
  asGroupInactivityResult,
  asGroupInactivityView,
  groupRuleWords,
  maxInactiveDays,
  minInactiveDays,
  previewWords,
  validInactiveDays,
  type GroupInactivityRule,
  type InactivityPreview,
} from "./account-inactivity-types";

// One group's own unused-accounts rule (docs/account-inactivity.md): its
// members stop at the earliest date the partner's rule or any of their
// groups' rules gives, so this can only make things stricter. Shown in
// words with a preview before saving; each save names the revision shown.
export function GroupInactivityPanel({ api, group, label, onNotice }: { api: Api; group: string; label: string; onNotice: (m: string) => void }) {
  const [rule, setRule] = useState<GroupInactivityRule | null>(null),
    [days, setDays] = useState(""),
    [preview, setPreview] = useState<InactivityPreview | null>(null),
    [busy, setBusy] = useState(false),
    [loads, setLoads] = useState(0);
  const asked = useRef(0);
  const n = Number(days);
  const valid = /^\d{1,4}$/.test(days) && validInactiveDays(n);
  const path = `${api.prefix}/account-groups/${encodeURIComponent(group)}/inactivity`;
  useEffect(() => {
    let live = true;
    setRule(null);
    api
      .request(path, {}, (v) => asGroupInactivityView(v, group))
      .then((v) => {
        if (!live) return;
        setRule(v.rule);
        setDays((d) => d || String(v.rule.inactive_days ?? 30));
      })
      .catch(() => live && onNotice(`The unused-accounts rule of ${label} could not be read.`));
    return () => {
      live = false;
    };
  }, [api, group, loads]);
  useEffect(() => {
    setPreview(null);
    if (!valid || rule === null) return;
    const ticket = ++asked.current;
    api
      .request(`${path}?preview_days=${n}`, {}, (v) => asGroupInactivityView(v, group))
      .then((v) => ticket === asked.current && setPreview(v.preview ?? null))
      .catch(() => undefined);
  }, [api, days, rule]);
  async function save(next: number | null) {
    if (rule === null) return;
    setBusy(true);
    try {
      const r = await api.request(
        path,
        { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ inactive_days: next, expected_revision: rule.revision }) },
        (v) => asGroupInactivityResult(v, group),
      );
      setRule(r.rule);
      onNotice(next === null ? `The unused-accounts rule of ${label} is off.` : `The unused-accounts rule of ${label} is saved: ${next} days.`);
    } catch (e) {
      onNotice(
        e instanceof ApiError && e.code === "revision_conflict"
          ? "Another manager changed this group's rule since it was shown. It has been read again; check it and save again."
          : `The unused-accounts rule of ${label} was not saved.`,
      );
      setLoads((v) => v + 1);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby={`group-inactivity-${group}`} className="inactivity-rule">
      <h3 id={`group-inactivity-${group}`}>Unused accounts in {label}</h3>
      <p role="status">{rule === null ? "Reading the group's rule…" : groupRuleWords(rule)}</p>
      {rule !== null && (
        <form
          aria-label={`Unused-accounts rule of ${label}`}
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) void save(n);
          }}
        >
          <label>
            Stop members unused for (days)
            <input type="number" inputMode="numeric" min={minInactiveDays} max={maxInactiveDays} value={days} disabled={busy} onChange={(e) => setDays(e.target.value)} aria-describedby={`group-inactivity-preview-${group}`} />
          </label>
          <p id={`group-inactivity-preview-${group}`} className="help">
            {!valid ? `Enter a number of days from ${minInactiveDays} to ${maxInactiveDays}.` : preview ? previewWords(rule, preview) : "Checking what this would stop…"}
          </p>
          <button type="submit" className="primary" disabled={busy || !valid || rule.inactive_days === n}>
            {rule.inactive_days === null ? "Turn on for this group" : "Save group days"}
          </button>
          {rule.inactive_days !== null && (
            <button type="button" className="quiet" disabled={busy} onClick={() => void save(null)}>
              Turn off for this group
            </button>
          )}
        </form>
      )}
    </section>
  );
}
