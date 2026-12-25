import { useState } from "react";
import { Api } from "./api";
import { ApiError } from "./types";
import type { ConfigApplied, ConfigPlan } from "./partner-config-types";

const actionWords: Record<string, string> = { create: "Create", update: "Change", retire: "Retire", draft: "Draft a new version for approval", unchanged: "No change" };
const resourceWords: Record<string, string> = { folder: "Folder", account_group: "Account group", account_template: "Account template", retention: "Retention policy", account_inactivity: "Unused accounts rule", account_group_inactivity: "Group unused accounts rule", link_grace: "Links after sign-in", branding: "Branding", workflow: "Workflow", schedule: "Schedule" };

// Declarative partner configuration in the browser: paste or choose a
// freightctl-partner-config/v1 file, read the plan (every declared thing,
// what would change and the revision found), and apply exactly that plan.
// Editing the file or reading it again discards the plan.
export function PartnerConfiguration({ api, onError, onNotice, onApplied }: { api: Api; onError: (e: unknown) => void; onNotice: (m: string) => void; onApplied: () => void }) {
  const [text, setText] = useState(""),
    [plan, setPlan] = useState<ConfigPlan | null>(null),
    [applied, setApplied] = useState<ConfigApplied | null>(null),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false);
  function edit(next: string) {
    setText(next);
    setPlan(null);
    setApplied(null);
    setProblem("");
  }
  async function choose(file: File | undefined) {
    if (!file) return;
    if (file.size > 256 << 10) return setProblem("The file is larger than 256 KiB.");
    edit(await file.text());
  }
  function refusal(e: unknown) {
    if (e instanceof ApiError && e.code === "invalid_partner_configuration") setProblem(`The configuration was refused: ${e.detail || "check its format"}.`);
    else if (e instanceof ApiError && e.code === "plan_changed") {
      setPlan(null);
      setProblem("The partner changed since this plan was made, so nothing was applied. Plan again and review the new plan.");
    } else if (e instanceof ApiError && e.code === "permission_denied") setProblem("This account may not read or change everything the file names.");
    else onError(e);
  }
  async function makePlan() {
    setBusy(true);
    setProblem("");
    setApplied(null);
    try {
      setPlan(await api.planConfiguration(text));
    } catch (e) {
      setPlan(null);
      refusal(e);
    } finally {
      setBusy(false);
    }
  }
  async function apply() {
    if (!plan) return;
    setBusy(true);
    setProblem("");
    try {
      const r = await api.applyConfiguration(text, plan.plan_sha256);
      setApplied(r);
      setPlan(null);
      onNotice(`Applied ${r.outcomes.length} ${r.outcomes.length === 1 ? "change" : "changes"}; ${r.pending_after === 0 ? "the partner now matches the file." : `${r.pending_after} still differ.`}`);
      onApplied();
    } catch (e) {
      refusal(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-label="Partner configuration" className="panel">
      <h2>Partner configuration</h2>
      <p className="help">
        A configuration file is a floor plan for this partner: its folders and their modes, account groups and templates, retention policy, unused-accounts rule and branding. Planning lists every change needed to match it and the revision each thing has now; applying makes exactly that plan and is refused if anything changed in between. Nothing the file does not name is changed or deleted. The format is in docs/partner-config.md; <code>freightctl config-plan</code> and <code>config-apply</code> do the same.
      </p>
      <label>Configuration (JSON)<textarea value={text} rows={8} spellCheck={false} disabled={busy} onChange={(e) => edit(e.target.value)} /></label>
      <label>Or choose a configuration file<input type="file" accept=".json,application/json" disabled={busy} onChange={(e) => void choose(e.target.files?.[0])} /></label>
      <button type="button" disabled={busy || text.trim() === ""} onClick={() => void makePlan()}>Plan</button>
      {problem && <p role="alert">{problem}</p>}
      {plan && (
        <>
          <p role="status">{plan.pending === 0 ? "The partner already matches this file." : `${plan.pending} ${plan.pending === 1 ? "change" : "changes"} to make. Plan ${plan.plan_sha256.slice(0, 12)}.`}</p>
          <table aria-label="Configuration plan">
            <thead><tr><th scope="col">What</th><th scope="col">Name</th><th scope="col">Change</th><th scope="col">Revision now</th><th scope="col">From</th><th scope="col">To</th></tr></thead>
            <tbody>
              {plan.changes.map((c, i) => (
                <tr key={i}>
                  <td>{resourceWords[c.resource]}</td>
                  <td><code>{c.key}</code></td>
                  <td>{actionWords[c.action]}</td>
                  <td>{c.expected_revision === 0 ? "None yet" : c.expected_revision}</td>
                  <td>{c.from && <code>{c.from}</code>}</td>
                  <td>{c.to && <code>{c.to}</code>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {plan.pending > 0 && <button type="button" className="primary" disabled={busy} onClick={() => void apply()}>Apply these {plan.pending} {plan.pending === 1 ? "change" : "changes"}</button>}
        </>
      )}
      {applied && (
        <table aria-label="Applied changes">
          <thead><tr><th scope="col">What</th><th scope="col">Name</th><th scope="col">Change</th><th scope="col">Result</th></tr></thead>
          <tbody>
            {applied.outcomes.map((o) => (
              <tr key={o.index}><td>{resourceWords[o.resource]}</td><td><code>{o.key}</code></td><td>{actionWords[o.action]}</td><td>{o.result === "applied" ? `Done, now revision ${o.revision}` : `Already done, revision ${o.revision}`}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
