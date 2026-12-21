import { useEffect, useRef, useState } from "react";
import { PartnerBrand } from "./branding";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { operationKey } from "./crypto";
import { mailDomain, validMailAddress, validPasscode } from "./share-types";
import { mailWords, shareMessages } from "./shares";
import { approvalWords, maxPackageMembers, packageLink, validPackageInput, type GuestPackage, type PackageApprovalRule, type PackageApproverList, type PackageAdmission, type PackageContents, type PackageFile, type PackageFragment, type PackageIssue } from "./package-types";
import { FilePicker } from "./file-picker";

// Refusals only packages return, in words that say what to do next. The
// share-link refusals (expired, used up, recalled, locked, wrong passcode,
// ticket) mean the same here.
export const packageMessages: Record<string, string> = {
  invalid_package_command: "That package request was not valid. Check the approver's account ID, each file ID, that every saved name is one name with no slashes and is used once, and the limits.",
  package_not_found: "This package does not exist, or it is not yours to see. Check that you copied the whole link.",
  package_awaiting_approval: "This package is waiting for the sender's approver. Try again after it is approved.",
  package_rejected: "The approver rejected this package. Ask the sender for a new one.",
  package_already_decided: "This package was already approved, rejected or recalled.",
  package_manifest_changed: "This package is not the one you reviewed. Open it again and review the current list.",
  package_reviewer_not_eligible: "That approver cannot approve: they need read, inspect and workflow approval at the partner root, must be someone other than you, and must be able to read every file.",
  package_second_approver_required: "This partner needs two different approvers for every package. Choose a second approver.",
  package_awaiting_other_approver: "You already approved this package. It opens when the other approver approves it too.",
  package_approval_rule_changed: "This partner now needs more approvers than this package names, so it can no longer be approved or opened. Ask the sender for a new package.",
  invalid_package_approval_rule: "Choose one or two approvers.",
};

export function packagesAllowed(session: Session): boolean {
  const p = session.identity.permissions;
  return p.includes("read") && (p.includes("deliver") || (p.includes("inspect") && p.includes("workflow_approve")));
}
const canSend = (session: Session) => ["read", "deliver"].every((p) => session.identity.permissions.includes(p));
// The server also requires the partner root; the form is only offered here.
const canSetRule = (session: Session) => ["admin", "accounts_manage"].every((p) => session.identity.permissions.includes(p));

const lifetimes: [string, number][] = [["1 hour", 3600], ["1 day", 86400], ["7 days", 7 * 86400], ["30 days", 30 * 86400]];
const statusWords: Record<GuestPackage["status"], string> = {
  awaiting_approval: "Waiting for approval",
  available: "Available",
  expired: "Expired",
  used_up: "All downloads used",
  rejected: "Rejected",
  locked: "Locked (wrong passcodes)",
  recalled: "Recalled",
};
const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / (1 << 20)).toFixed(1)} MiB`);

// Guest packages: a sealed box of exact file versions for someone without an
// account, which opens only after a named colleague approves its exact list.
// A file row's "Guest package" in Files opens this with that file chosen;
// each file can also be chosen by browsing Files instead of typing its ID.
export function GuestPackages({ api, session, initialFile, onError, onNotice }: { api: Api; session: Session; initialFile?: { id: string; name: string } | undefined; onError: (error: unknown) => void; onNotice: (message: string) => void }) {
  const [list, setList] = useState<GuestPackage[]>([]),
    [mailDomains, setMailDomains] = useState<string[]>([]),
    [approvers, setApprovers] = useState<PackageApproverList | null>(null),
    [mailTo, setMailTo] = useState(""),
    [recipient, setRecipient] = useState(""),
    [reviewer, setReviewer] = useState(""),
    [second, setSecond] = useState(""),
    [rule, setRule] = useState<PackageApprovalRule | null>(null),
    [ruleChoice, setRuleChoice] = useState<1 | 2>(1),
    [files, setFiles] = useState<PackageFile[]>([{ file_id: initialFile?.id ?? "", file_name: initialFile?.name ?? "" }]),
    [picking, setPicking] = useState<number | null>(null),
    [lifetime, setLifetime] = useState(86400),
    [max, setMax] = useState(1),
    [issued, setIssued] = useState<PackageIssue | null>(null),
    [detail, setDetail] = useState<GuestPackage | null>(null),
    [busy, setBusy] = useState(false),
    [reload, setReload] = useState(0);
  const nonce = useRef(operationKey());
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  async function run<T>(work: () => Promise<T>, done: (value: T) => void) {
    if (busy) return;
    setBusy(true);
    try {
      const value = await work();
      if (current()) done(value);
    } catch (error) {
      if (current()) onError(error);
    } finally {
      if (current()) setBusy(false);
    }
  }
  useEffect(() => {
    const c = new AbortController();
    api.packages(c.signal).then((a) => {
      if (!current()) return;
      setList(a.packages);
      setMailDomains(a.mail_domains);
    }).catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  // The partner's rule: how many different approvers each package needs.
  // Without it (an older server, a refusal) one approver is assumed and the
  // server still checks.
  useEffect(() => {
    const c = new AbortController();
    api.packageApprovalRule(c.signal).then((r) => {
      if (!current()) return;
      setRule(r);
      setRuleChoice(r.approvers);
    }).catch(() => current() && setRule(null));
    return () => c.abort();
  }, [api, session, reload]);
  // Colleagues who could approve, so the sender picks one instead of typing
  // an account ID. Without the list (an older server, a refusal) the ID box
  // still works.
  useEffect(() => {
    if (!canSend(session)) return;
    const c = new AbortController();
    api.packageApprovers(c.signal).then((a) => current() && setApprovers(a)).catch(() => current() && setApprovers(null));
    return () => c.abort();
  }, [api, session]);
  const mailing = mailTo.trim() !== "";
  const mailOK = !mailing || (validMailAddress(mailTo.trim()) && mailDomains.includes(mailDomain(mailTo.trim())));
  const two = rule?.approvers === 2;
  const input = { recipient, reviewer_id: reviewer, ...(two ? { second_reviewer_id: second } : {}), expires_in_seconds: lifetime, max_downloads: max, files, ...(mailing ? { mail_to: mailTo.trim() } : {}) };
  const valid = validPackageInput(input) && mailOK;
  const setFile = (i: number, change: Partial<PackageFile>) => setFiles(files.map((f, j) => (j === i ? { ...f, ...change } : f)));
  function create() {
    void run(() => api.createPackage(input, nonce.current), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setMailTo("");
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That package was already proposed. Its link and passcode were shown once and cannot be shown again; recall it and propose a new one if they were lost."
        : issue.package.mail?.state === "sent" ? `Package proposed and its link emailed to ${issue.package.mail.address}. It opens once the approver approves it. Give them the passcode another way, for example by phone: it is not in the email. It is shown only once.`
        : "Package proposed. Copy the link and passcode now. The link works only after your approver approves the exact list.");
    });
  }
  function inspect(p: GuestPackage) {
    void run(() => api.packageStatus(p.id), setDetail);
  }
  function recall(p: GuestPackage) {
    void run(() => api.recallPackage(p.id, p.revision), (r) => {
      setDetail(detail && detail.id === p.id ? r.package : detail);
      setReload((v) => v + 1);
      onNotice(`Recalled the package for ${p.recipient}. It no longer opens, and a download in progress stops.`);
    });
  }
  function decide(p: GuestPackage, approve: boolean) {
    void run(() => api.decidePackage(p.id, approve, p.manifest_sha256), (r) => {
      setDetail(r.package);
      setReload((v) => v + 1);
      onNotice(!approve ? `Rejected the package for ${p.recipient}. Its link will never open.`
        : r.package.state === "pending" ? `You approved the package for ${p.recipient}. It opens when the other approver approves it too.`
        : `Approved the package for ${p.recipient}. Its link now works until it expires or is used up.`);
    });
  }
  function saveRule() {
    if (!rule) return;
    void run(() => api.setPackageApprovalRule(rule.revision, ruleChoice), (r) => {
      setRule(r.rule);
      setReload((v) => v + 1);
      onNotice(r.rule.approvers === 2 ? "Every new package now needs two different approvers. A package that names one approver can no longer be approved or opened." : "Every new package now needs one approver.");
    });
  }
  const me = session.identity.actor_id;
  const fragment: PackageFragment | null = issued?.link_secret ? { tenant: session.identity.tenant_id, partner: session.identity.partner_id, package: issued.package.id, secret: issued.link_secret } : null;
  return (
    <section aria-label="Guest packages" className="panel">
      <h2>Guest packages</h2>
      <p className="help">
        Send someone without an account a fixed set of exact file versions. A colleague you name must approve the exact list before the link opens. The recipient sees this package's list and nothing else. Each file can be downloaded a set number of times. Send the link and the passcode by different routes.
      </p>
      {two && <p className="help">This partner's rule needs two different approvers for every package: name two colleagues, and the link opens only after both approve.</p>}
      {canSetRule(session) && rule && (
        <form aria-label="Package approval rule" onSubmit={(e) => { e.preventDefault(); saveRule(); }}>
          <fieldset>
            <legend>Approvers each package needs</legend>
            <label><input type="radio" name="package-approvers" checked={ruleChoice === 1} onChange={() => setRuleChoice(1)} /> One approver</label>
            <label><input type="radio" name="package-approvers" checked={ruleChoice === 2} onChange={() => setRuleChoice(2)} /> Two different approvers</label>
          </fieldset>
          <p className="help">Like a vault that opens only with two keys held by two people. Packages already proposed keep the approvers they name; one that names fewer than the rule needs can no longer be approved or opened. Rule revision {rule.revision}.</p>
          <button type="submit" disabled={busy || ruleChoice === rule.approvers}>Save approval rule</button>
        </form>
      )}
      {canSend(session) && (
        <form aria-label="Propose a guest package" onSubmit={(e) => { e.preventDefault(); if (valid) create(); }}>
          <label>Recipient<input value={recipient} onChange={(e) => setRecipient(e.target.value)} placeholder="Acme receiving desk" autoComplete="off" /></label>
          {approvers && approvers.approvers.length > 0 && (
            <label>
              Choose an approver
              <select value={approvers.approvers.some((a) => a.account_id === reviewer) ? reviewer : ""} onChange={(e) => setReviewer(e.target.value)}>
                <option value="">Pick a colleague</option>
                {approvers.approvers.map((a) => (
                  <option key={a.account_id} value={a.account_id}>{a.label ? `${a.label} (${a.account_id.slice(0, 8)})` : a.account_id}</option>
                ))}
              </select>
            </label>
          )}
          {approvers && approvers.approvers.length === 0 && <p className="help">No colleague can approve packages yet: an approver needs read, inspect and workflow approval at the partner root. Ask an administrator.</p>}
          {approvers?.truncated && <p className="help">Showing the first 200 approvers by name; type the account ID of anyone else.</p>}
          <label>Approver account ID<input value={reviewer} onChange={(e) => setReviewer(e.target.value.trim())} spellCheck={false} autoComplete="off" /></label>
          {two && approvers && approvers.approvers.length > 1 && (
            <label>
              Choose a second approver
              <select value={approvers.approvers.some((a) => a.account_id === second) ? second : ""} onChange={(e) => setSecond(e.target.value)}>
                <option value="">Pick another colleague</option>
                {approvers.approvers.filter((a) => a.account_id !== reviewer).map((a) => (
                  <option key={a.account_id} value={a.account_id}>{a.label ? `${a.label} (${a.account_id.slice(0, 8)})` : a.account_id}</option>
                ))}
              </select>
            </label>
          )}
          {two && <label>Second approver account ID<input value={second} onChange={(e) => setSecond(e.target.value.trim())} spellCheck={false} autoComplete="off" /></label>}
          <fieldset>
            <legend>Files ({files.length} of {maxPackageMembers})</legend>
            {files.map((f, i) => (
              <div key={i}>
                <div className="row">
                  <label>File {i + 1} ID<input value={f.file_id} onChange={(e) => setFile(i, { file_id: e.target.value.trim() })} spellCheck={false} autoComplete="off" /></label>
                  <label>File {i + 1} saves as<input value={f.file_name} onChange={(e) => setFile(i, { file_name: e.target.value })} placeholder="report.csv" autoComplete="off" /></label>
                  <button type="button" className="secondary" aria-expanded={picking === i} onClick={() => setPicking(picking === i ? null : i)}>
                    Choose file {i + 1} from Files
                  </button>
                  {files.length > 1 && <button type="button" className="quiet" onClick={() => { setFiles(files.filter((_, j) => j !== i)); setPicking(null); }} aria-label={`Remove file ${i + 1}`}>Remove</button>}
                </div>
                {picking === i && (
                  <FilePicker
                    api={api}
                    label={`Choose file ${i + 1}`}
                    start="/"
                    onPick={(picked) => {
                      // The file's own name is the saved name until it is changed.
                      setFile(i, { file_id: picked.id, file_name: picked.name });
                      setPicking(null);
                    }}
                    onClose={() => setPicking(null)}
                  />
                )}
              </div>
            ))}
            {files.length < maxPackageMembers && <button type="button" className="secondary" onClick={() => setFiles([...files, { file_id: "", file_name: "" }])}>Add a file</button>}
          </fieldset>
          <label>Expires after
            <select value={lifetime} onChange={(e) => setLifetime(Number(e.target.value))}>
              {lifetimes.map(([label, seconds]) => <option key={seconds} value={seconds}>{label}</option>)}
            </select>
          </label>
          <label>Downloads allowed per file<input type="number" min={1} max={20} value={max} onChange={(e) => setMax(Number(e.target.value))} /></label>
          {mailDomains.length > 0 && (
            <>
              <label>Email the link to (optional)<input type="email" value={mailTo} onChange={(e) => setMailTo(e.target.value)} placeholder={"name@" + mailDomains[0]} autoComplete="off" spellCheck={false} aria-describedby="package-mail-help" /></label>
              <p id="package-mail-help" className="help">
                freightctl emails the link, never the passcode, and only to addresses at {mailDomains.join(", ")}. The package opens once the mail server has taken the email and the approver has approved it; if the mail server refuses, the package is recalled.
              </p>
              {mailing && !mailOK && <p role="status">Use an address at {mailDomains.join(", ")}.</p>}
            </>
          )}
          <button type="submit" disabled={busy || !valid}>Propose package</button>
        </form>
      )}
      {issued && fragment && (
        <section aria-label="New guest package" className="notice-box">
          <h3>Copy these now</h3>
          <p>They are shown only once. freightctl keeps only their fingerprints. The link opens after approval.</p>
          <p>Link: <code aria-label="Package link">{packageLink(window.location.origin, fragment)}</code></p>
          <p>Passcode: <code aria-label="Package passcode">{issued.passcode}</code></p>
          <button type="button" className="quiet" onClick={() => setIssued(null)}>I copied them</button>
        </section>
      )}
      <table aria-label="Your guest packages">
        <thead><tr><th>Your part</th><th>Recipient</th><th>Files</th><th>Status</th><th>Downloads</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {list.map((p) => (
            <tr key={p.id}>
              <td>{p.role === "sender" ? "Sender" : "Approver"}</td>
              <td>{p.recipient}</td>
              <td>{p.member_count} ({bytes(p.total_size)})</td>
              <td>{statusWords[p.status]}{approvalWords(p, me) && ` (${approvalWords(p, me)})`}{p.mail && `, ${mailWords(p.mail)}`}</td>
              <td>{p.downloads} of {p.max_downloads * p.member_count} used</td>
              <td>{p.expires_at}</td>
              <td>
                <button type="button" className="quiet" disabled={busy} onClick={() => inspect(p)} aria-label={`${p.role === "reviewer" && p.status === "awaiting_approval" && p.first_approver_id !== me ? "Review" : "Details for"} package for ${p.recipient}`}>{p.role === "reviewer" && p.status === "awaiting_approval" && p.first_approver_id !== me ? "Review" : "Details"}</button>
                {p.role === "sender" && ["pending", "active", "locked"].includes(p.state) && <button type="button" className="secondary" disabled={busy} onClick={() => recall(p)} aria-label={`Recall package for ${p.recipient}`}>Recall</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.length === 0 && <p>No guest packages yet.</p>}
      {detail && (
        <section aria-label="Guest package details">
          <h3>{detail.recipient}: {detail.member_count} {detail.member_count === 1 ? "file" : "files"}</h3>
          <p>{statusWords[detail.status]}. List fingerprint (SHA-256) <code aria-label="Manifest SHA-256">{detail.manifest_sha256}</code>. Wrong passcodes since the last download: {detail.passcode_failures}.</p>
          <table aria-label="Files in this package">
            <thead><tr><th>#</th><th>Saves as</th><th>Size</th><th>SHA-256</th><th>Downloads</th></tr></thead>
            <tbody>
              {(detail.members ?? []).map((m) => (
                <tr key={m.ordinal}><td>{m.ordinal}</td><td>{m.file_name}</td><td>{bytes(m.file_size)}</td><td><code>{m.file_sha256}</code></td><td>{m.downloads} of {detail.max_downloads} used, {m.completed_retrievals} completed</td></tr>
              ))}
            </tbody>
          </table>
          {detail.approvals_required === 2 && <p>Approvers: two, and the link opens only after both approve{approvalWords(detail, me) && ` (${approvalWords(detail, me)})`}.</p>}
          {detail.role === "reviewer" && detail.status === "awaiting_approval" && (
            <div role="group" aria-label="Decide on this package">
              {detail.first_approver_id === me ? (
                <p className="help">You approved this exact list. It opens when the other approver approves it too. You can still reject it until then.</p>
              ) : (
                <>
                  <p className="help">You are deciding on exactly this list, for this recipient, with these limits. Approving lets anyone holding the link and passcode download these files until the package expires. It gives no one any other access.</p>
                  <button type="button" disabled={busy} onClick={() => decide(detail, true)}>Approve this exact list</button>
                </>
              )}
              <button type="button" className="secondary" disabled={busy} onClick={() => decide(detail, false)}>Reject</button>
            </div>
          )}
          <p className="help">Approved is not received. Each download is listed below: "completed" means freightctl sent every byte, not that the recipient kept the file.</p>
          <ol aria-label="Package download attempts">
            {(detail.retrievals ?? []).map((r) => (
              <li key={r.id}>{detail.members?.[r.member - 1]?.file_name}: {r.state === "completed" ? "Completed" : r.state === "interrupted" ? `Interrupted after ${bytes(r.bytes_sent)}` : r.state === "started" ? "Started, outcome not recorded" : "Passcode accepted, download never requested"}{r.resumes ? `, resumed ${r.resumes === 1 ? "once" : `${r.resumes} times`} (${bytes(r.bytes_total ?? 0)} streamed in all)` : ""} ({r.admitted_at})</li>
            ))}
          </ol>
          {(detail.retrievals ?? []).length === 0 && <p>Not downloaded yet.</p>}
        </section>
      )}
    </section>
  );
}

// The recipient's page. It reads the link from the URL fragment, removes it
// from the address bar and history, asks for the passcode, shows this one
// package's list, and saves each file as an ordinary browser download.
export function PackageRecipient({ fragment }: { fragment: PackageFragment }) {
  const api = useRef(new Api()).current;
  const [passcode, setPasscode] = useState(""),
    [contents, setContents] = useState<PackageContents | null>(null),
    [admission, setAdmission] = useState<PackageAdmission | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const accepted = useRef("");
  const anchor = useRef<HTMLAnchorElement | null>(null);
  useEffect(() => {
    history.replaceState(null, "", "/");
  }, []);
  useEffect(() => {
    if (admission) anchor.current?.click();
  }, [admission]);
  const explain = (e: unknown) => setError(e instanceof ApiError ? packageMessages[e.code] ?? shareMessages[e.code] ?? "That did not work. Try again." : "That did not work. Try again.");
  async function open() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const code = passcode.trim();
      setContents(await api.packageContents(fragment, code));
      accepted.current = code;
      setPasscode("");
    } catch (e) {
      explain(e);
    } finally {
      setBusy(false);
    }
  }
  async function download(member: number) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setAdmission(null);
      const a = await api.admitPackageMember(fragment, accepted.current, member);
      setAdmission(a);
      setContents((c) => c && { ...c, members: c.members.map((m) => (m.ordinal === member ? a.member : m)) });
    } catch (e) {
      explain(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>Download a package</h1>
      <p className="help">Someone sent you this link and a separate passcode. Enter the passcode to see the files in this package. Each file you download uses one of its downloads.</p>
      {error && <p role="alert">{error}</p>}
      {!contents && (
        <form aria-label="Open package with passcode" onSubmit={(e) => { e.preventDefault(); void open(); }}>
          <label>Passcode<input value={passcode} onChange={(e) => setPasscode(e.target.value)} autoComplete="one-time-code" spellCheck={false} /></label>
          <button type="submit" className="primary" disabled={busy || !validPasscode(passcode.trim())}>Open package</button>
        </form>
      )}
      {contents && (
        <section aria-label="Package contents">
          <h2>For {contents.recipient}</h2>
          <p className="help">Available until {contents.expires_at}. To check a file, compare its SHA-256 with the one listed here.</p>
          <table aria-label="Files you can download">
            <thead><tr><th>File</th><th>Size</th><th>SHA-256</th><th>Downloads left</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {contents.members.map((m) => (
                <tr key={m.ordinal}>
                  <td>{m.file_name}</td>
                  <td>{bytes(m.file_size)}</td>
                  <td><code>{m.file_sha256}</code></td>
                  <td>{m.downloads_remaining}</td>
                  <td><button type="button" disabled={busy || m.downloads_remaining === 0} onClick={() => void download(m.ordinal)} aria-label={`Download ${m.file_name}`}>Download</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {admission && (
        <section aria-label="Download started" role="status">
          <p>Saving <strong>{admission.member.file_name}</strong> ({bytes(admission.member.file_size)}). Downloads left for this file: {admission.member.downloads_remaining}.</p>
          <a ref={anchor} href={admission.download} download={admission.member.file_name} hidden>Save {admission.member.file_name}</a>
        </section>
      )}
    </main>
  );
}
