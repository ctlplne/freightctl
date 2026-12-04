import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { ApiError, asAccount, object } from "./types";
import {
  asAgentJobPage,
  asAgentJobResult,
  asAgentPage,
  healthText,
  jobKinds,
  jobSummary,
  validJobInput,
  type Agent,
  type AgentJob,
  type AgentJobInput,
} from "./agent-types";

// A reviewed command: what the manager saw when they asked for it, and the
// idempotency key that makes a retry after a lost answer the same command.
type AgentCommand =
  | { kind: "job"; input: AgentJobInput; key: string }
  | { kind: "cancel"; job: AgentJob; key: string }
  | { kind: "rotate"; agent: Agent; next: string; key: string }
  | { kind: "revoke"; agent: Agent; key: string };

const kindText: Record<AgentJob["kind"], string> = {
  collect:
    "Collect: upload every file in an agent folder into a custody folder",
  deliver: "Deliver: download one custody file into an agent folder",
  update: "Update: install a signed agent release",
};

export function Agents({
  api,
  refresh,
  onError,
}: {
  api: Api;
  refresh: number;
  onError: (e: unknown) => void;
}) {
  const [page, setPage] = useState<{ agents: Agent[]; next?: string }>({
    agents: [],
  });
  const [after, setAfter] = useState(""),
    [reload, setReload] = useState(0),
    [target, setTarget] = useState<Agent | null>(null),
    [jobs, setJobs] = useState<AgentJob[]>([]),
    [notice, setNotice] = useState(""),
    [failure, setFailure] = useState(""),
    [busy, setBusy] = useState(false),
    [pending, setPending] = useState<AgentCommand | null>(null);
  const [kind, setKind] = useState<AgentJob["kind"]>("collect"),
    [folder, setFolder] = useState(""),
    [remote, setRemote] = useState("/"),
    [lease, setLease] = useState(120),
    [attempts, setAttempts] = useState(3);
  const dialog = useRef<HTMLDialogElement>(null),
    alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  useEffect(() => {
    const c = new AbortController();
    api
      .request(
        `${api.prefix}/agents?limit=50${after ? `&after=${after}` : ""}`,
        { signal: c.signal },
        asAgentPage,
      )
      .then((p) => {
        if (c.signal.aborted) return;
        setPage(p);
        setTarget((t) => (t ? (p.agents.find((a) => a.id === t.id) ?? t) : t));
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    return () => c.abort();
  }, [api, after, reload, refresh]);
  useEffect(() => {
    if (!target) {
      setJobs([]);
      return;
    }
    const c = new AbortController();
    api
      .request(
        `${api.prefix}/agent-jobs?agent_id=${target.id}&limit=50`,
        { signal: c.signal },
        asAgentJobPage,
      )
      .then((p) => {
        if (!c.signal.aborted)
          setJobs(p.jobs.filter((j) => j.agent_id === target.id));
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    return () => c.abort();
  }, [api, target?.id, reload, refresh]);
  useEffect(() => {
    if (pending) dialog.current?.showModal();
    else dialog.current?.close();
  }, [pending]);

  const select = (a: Agent) => {
    setTarget(a);
    setNotice("");
  };
  const reviewJob = () => {
    if (!target) return;
    const input: AgentJobInput = {
      agent_id: target.id,
      kind,
      remote_path: remote,
      lease_seconds: lease,
      max_attempts: attempts,
    };
    if (kind !== "update") input.folder = folder;
    if (!validJobInput(input)) {
      setNotice(
        kind === "update"
          ? "Name the signed release manifest as the agent sees it, for example /releases/2/release.json."
          : "Name a folder the agent host offers (lowercase letters, digits and dashes) and a custody path as the agent sees it, starting with /.",
      );
      return;
    }
    setFailure("");
    setPending({ kind: "job", input, key: operationKey() });
  };
  const cancel = () => {
    if (!busy) setPending(null);
  };
  const apply = async () => {
    if (!pending || busy || !target) return;
    setBusy(true);
    setFailure("");
    const post = {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "browser-agent-" + pending.key,
      },
    };
    try {
      let message = "";
      if (pending.kind === "job") {
        const r = await api.request(
          `${api.prefix}/agent-jobs`,
          { ...post, body: JSON.stringify(pending.input) },
          (v) => asAgentJobResult(v),
        );
        message = `Queued ${r.job.kind} job ${r.job.id}${r.replayed ? " (already queued by this review)" : ""}.`;
      } else if (pending.kind === "cancel") {
        const r = await api.request(
          `${api.prefix}/agent-jobs/${pending.job.id}/cancel`,
          post,
          (v) => asAgentJobResult(v, pending.job.id),
        );
        message = `Job ${r.job.id} is ${r.job.state}.`;
      } else {
        const r = await api.request(
          `${api.prefix}/agents/${pending.agent.id}/${pending.kind}`,
          pending.kind === "rotate"
            ? {
                ...post,
                body: JSON.stringify({ next_credential_sha256: pending.next }),
              }
            : post,
          (v) => asAccount(object(v).account),
        );
        message =
          pending.kind === "rotate"
            ? `Rotated ${pending.agent.label} to the credential it proposed (account revision ${r.revision}). The agent switches at its next check-in.`
            : `Revoked ${pending.agent.label}. Its waiting and running jobs were cancelled and it stops at its next check-in.`;
      }
      if (!alive.current) return;
      setPending(null);
      setNotice(message);
      setReload((v) => v + 1);
    } catch (e) {
      if (!alive.current) return;
      setFailure(
        e instanceof ApiError && e.status === 409
          ? e.code === "agent_proposal_mismatch"
            ? "The agent proposed a different next credential since this review. Cancel, refresh and review again."
            : "The job or agent changed since this review. Cancel and refresh."
          : "The change was not confirmed. Retry this reviewed command to recover its receipt, or cancel and refresh.",
      );
      onError(e);
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const active = target?.state === "active";
  return (
    <section className="panel" aria-label="Remote agents">
      <p>
        A remote agent is a small freightctl process on another host that
        collects files from and delivers files into folders its operator named,
        under its own account inside one namespace folder. Enroll agents with{" "}
        <code>freightctl agent-enrollment-create</code>; the one-time code never
        passes through this page.
      </p>
      {notice && <p role="status">{notice}</p>}
      <div className="actions">
        <button onClick={() => setReload((v) => v + 1)}>Refresh</button>
        <button disabled={!after} onClick={() => setAfter("")}>
          First page
        </button>
        <button disabled={!page.next} onClick={() => setAfter(page.next ?? "")}>
          Next page
        </button>
      </div>
      <table>
        <caption>Agents in this partner</caption>
        <thead>
          <tr>
            <th scope="col">Agent</th>
            <th scope="col">Health</th>
            <th scope="col">Last check-in</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          {page.agents.length === 0 && (
            <tr>
              <td colSpan={4}>No agents are enrolled.</td>
            </tr>
          )}
          {page.agents.map((a) => (
            <tr key={a.id}>
              <td>
                {a.label}
                <br />
                <code>{a.namespace_root}</code>
              </td>
              <td>{healthText[a.health]}</td>
              <td>
                {a.presence
                  ? `${a.presence.reported_at} · ${a.presence.version} on ${a.presence.platform}`
                  : "None"}
              </td>
              <td>
                <button
                  onClick={() => select(a)}
                  aria-label={`Open agent ${a.label}`}
                >
                  Open
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {target && (
        <section aria-label={`Agent ${target.label}`}>
          <h2>{target.label}</h2>
          <dl>
            <dt>Agent ID</dt>
            <dd>
              <code>{target.id}</code>
            </dd>
            <dt>Health</dt>
            <dd>{healthText[target.health]}</dd>
            <dt>Namespace folder</dt>
            <dd>
              <code>{target.namespace_root}</code>
            </dd>
            <dt>Permissions</dt>
            <dd>{target.permissions.join(", ")}</dd>
            <dt>Jobs at once</dt>
            <dd>
              {target.presence?.running_jobs ?? 0} running of at most{" "}
              {target.max_jobs}
            </dd>
            {target.presence && (
              <>
                <dt>Release</dt>
                <dd>
                  {target.presence.version} on {target.presence.platform},
                  checking in every {target.presence.interval_seconds} seconds
                </dd>
                <dt>Last check-in</dt>
                <dd>{target.presence.reported_at}</dd>
                <dt>Last error the agent reported</dt>
                <dd>{target.presence.last_error || "None"}</dd>
              </>
            )}
          </dl>
          <div className="actions">
            <button
              disabled={!active || !target.presence?.next_credential_sha256}
              onClick={() => {
                setFailure("");
                setPending({
                  kind: "rotate",
                  agent: target,
                  next: target.presence?.next_credential_sha256 ?? "",
                  key: operationKey(),
                });
              }}
            >
              Review credential rotation
            </button>
            <button
              disabled={!active}
              onClick={() => {
                setFailure("");
                setPending({
                  kind: "revoke",
                  agent: target,
                  key: operationKey(),
                });
              }}
            >
              Review revocation
            </button>
          </div>
          {active && !target.presence?.next_credential_sha256 && (
            <p>
              Rotation is available after the agent checks in and proposes its
              next credential.
            </p>
          )}
          <table>
            <caption>Jobs for {target.label}, newest first</caption>
            <thead>
              <tr>
                <th scope="col">Job</th>
                <th scope="col">Outcome</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 && (
                <tr>
                  <td colSpan={3}>No jobs yet.</td>
                </tr>
              )}
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td>
                    {j.kind}
                    {j.kind !== "update" && (
                      <>
                        {" "}
                        · folder <code>{j.folder}</code>
                      </>
                    )}{" "}
                    · <code>{j.remote_path}</code>
                    <br />
                    <code>{j.id}</code>
                  </td>
                  <td>
                    {jobSummary(j)}
                    {j.result && j.result.files.length > 0 && (
                      <ul aria-label={`Files of job ${j.id}`}>
                        {j.result.files.slice(0, 10).map((f) => (
                          <li key={f.name}>
                            {f.name}: {f.outcome}, {f.size} bytes
                          </li>
                        ))}
                        {j.result.files.length > 10 && (
                          <li>and {j.result.files.length - 10} more</li>
                        )}
                      </ul>
                    )}
                  </td>
                  <td>
                    {(j.state === "queued" || j.state === "leased") && (
                      <button
                        aria-label={`Cancel job ${j.id}`}
                        onClick={() => {
                          setFailure("");
                          setPending({
                            kind: "cancel",
                            job: j,
                            key: operationKey(),
                          });
                        }}
                      >
                        Cancel
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              reviewJob();
            }}
          >
            <h3>Queue a job</h3>
            <fieldset disabled={!active || busy}>
              <legend>Job for {target.label}</legend>
              <label>
                Kind
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value as AgentJob["kind"])}
                >
                  {jobKinds.map((k) => (
                    <option key={k} value={k}>
                      {kindText[k]}
                    </option>
                  ))}
                </select>
              </label>
              {kind !== "update" && (
                <label>
                  Agent folder name (as the agent host's operator named it)
                  <input
                    value={folder}
                    maxLength={32}
                    onChange={(e) => setFolder(e.target.value)}
                  />
                </label>
              )}
              <label>
                {kind === "collect"
                  ? "Custody folder, as the agent sees it"
                  : kind === "deliver"
                    ? "Custody file, as the agent sees it"
                    : "Signed release manifest, as the agent sees it"}
                <input
                  required
                  value={remote}
                  maxLength={1024}
                  onChange={(e) => setRemote(e.target.value)}
                />
              </label>
              <label>
                Lease seconds (30 to 900)
                <input
                  type="number"
                  min={30}
                  max={900}
                  value={lease}
                  onChange={(e) => setLease(Number(e.target.value))}
                />
              </label>
              <label>
                Attempts (1 to 10)
                <input
                  type="number"
                  min={1}
                  max={10}
                  value={attempts}
                  onChange={(e) => setAttempts(Number(e.target.value))}
                />
              </label>
              <button type="submit">Review job</button>
            </fieldset>
            {!active && <p>This agent is {target.state}; it takes no jobs.</p>}
          </form>
        </section>
      )}
      <dialog
        ref={dialog}
        aria-labelledby="agent-review-title"
        onCancel={(e) => {
          e.preventDefault();
          cancel();
        }}
      >
        {failure && <p role="alert">{failure}</p>}
        <h2 id="agent-review-title">
          {pending?.kind === "job"
            ? "Review new job"
            : pending?.kind === "cancel"
              ? "Review job cancellation"
              : pending?.kind === "rotate"
                ? "Review credential rotation"
                : "Review revocation"}
        </h2>
        {pending?.kind === "job" && (
          <p>
            {kindText[pending.input.kind]}.
            <br />
            Agent: {target?.label} (<code>{pending.input.agent_id}</code>)
            {pending.input.folder !== undefined && (
              <>
                <br />
                Agent folder: <code>{pending.input.folder}</code>
              </>
            )}
            <br />
            Custody path: <code>{pending.input.remote_path}</code>
            <br />
            Lease {pending.input.lease_seconds} seconds, at most{" "}
            {pending.input.max_attempts} attempts.
            {pending.input.kind === "update" && (
              <>
                <br />
                The agent installs the release only if the key its host pinned
                signed it and it is newer than the installed one.
              </>
            )}
          </p>
        )}
        {pending?.kind === "cancel" && (
          <p>
            Cancel {pending.job.kind} job <code>{pending.job.id}</code> (
            {jobSummary(pending.job)}). A running attempt's later report is
            refused; files it already moved stay where they are.
          </p>
        )}
        {pending?.kind === "rotate" && (
          <p>
            Switch {pending.agent.label}'s account to the next credential it
            proposed, fingerprint <code>{pending.next}</code>. Its current
            credential stops working; the agent notices and continues with the
            next one. If you suspect the agent host was compromised, revoke
            instead.
          </p>
        )}
        {pending?.kind === "revoke" && (
          <p>
            Revoke {pending.agent.label}. Both of its credentials stop working,
            its waiting and running jobs are cancelled, and it stops at its next
            check-in. Revocation is permanent: the host needs a new enrollment
            code.
          </p>
        )}
        <div className="actions">
          <button disabled={busy} onClick={cancel}>
            Cancel
          </button>
          <button disabled={busy} onClick={() => void apply()}>
            {busy ? "Saving…" : "Apply reviewed change"}
          </button>
        </div>
      </dialog>
    </section>
  );
}
