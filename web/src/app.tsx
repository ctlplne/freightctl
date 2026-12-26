import { ArtifactExchanges } from "./artifact-exchanges";
import {
  Notifications,
  notificationMessages,
  notificationsAllowed,
} from "./notifications";
import { ArtifactSend } from "./artifact-send";
import { ArtifactOnward } from "./artifact-onward";
import { AuditHistory } from "./audit-history";
import { Attention } from "./attention";
import { Retention, retentionAllowed, retentionMessages } from "./retention";
import { sharedRefusalMessages } from "./shared-refusals";
import { TwoStepSignIn, mfaMessages } from "./mfa";
import { passkeyMessages } from "./passkeys";
import { answerPasskeySignIn, passkeysSupported } from "./passkey-types";
import { SignInChoices, parseSignInRefusal, signInMessages } from "./sign-in-choices";
import {
  ShareLinks,
  ShareRecipient,
  shareMessages,
  sharesAllowed,
} from "./shares";
import { parseShareFragment } from "./share-types";
import { FileTooLarge, fileTooLargeMessage } from "./upload-limits";
import {
  GuestPackages,
  PackageRecipient,
  packageMessages,
  packagesAllowed,
} from "./packages";
import { parsePackageFragment } from "./package-types";
import {
  GuestAccounts,
  InvitationRedeem,
  guestMessages,
  guestsAllowed,
} from "./guests";
import { parseInvitationFragment } from "./guest-types";
import { BatchUpload } from "./batch-upload";
import { FileSearch } from "./file-search";
import { NewFolder, SelectionActions, moveDropped } from "./file-manager";
import { dropAllowed } from "./file-manager-plan";
import { PartnerConfiguration } from "./partner-config";
import { AccountGroups, groupMessages } from "./account-groups";
import { SFTPLoginNames, loginNameMessages } from "./sftp-aliases";
import { SSHKeys, sshKeyMessages } from "./ssh-keys";
import { BrandingSettings, PartnerBrand, brandingMessages } from "./branding";
import { AccountTemplates, templateMessages } from "./account-templates";
import { applyAccent, parseSignInFragment, type Branding, type SignInFragment } from "./branding-types";
import { GuestSignUp, GuestSignUpRequest, registrationMessages } from "./guest-registration";
import { parseRegistrationFragment, parseRequestFragment } from "./guest-registration-types";
import { FormSubmit, SecureForms, formMessages, formsAllowed } from "./forms";
import { parseFormFragment } from "./form-types";
import { auditHistoryAllowed } from "./audit-history-types";
import type { ExchangeSourceExpectation } from "./artifact-exchanges-types";
import { ArtifactEndpointAdmin } from "./artifact-endpoint-admin";
import { ArtifactOutgoing } from "./artifact-outgoing";
import { FileRechecks } from "./rechecks";
import { ProcessingWorkflows } from "./processing";
import { processingStamp } from "./processing-types";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { Api } from "./api";
import { Accounts } from "./accounts";
import { Agents } from "./agents";
import { ConnectionProvisioning } from "./connection-provisioning";
import { connectionProvisionAllowed } from "./connection-provisioning-types";
import { IntakePolicyEditor } from "./intake-policy";
import { OutputPolicies } from "./output-policies";
import { outputPolicyAllowed } from "./output-policy-api";
import { Partners } from "./partners";
import { Schedules } from "./schedules";
import { WorkflowRuns } from "./runs";
import { AuditExport } from "./audit-export";
import { Collections } from "./collections";
import { OutboundDispatchApprovals } from "./outbound-approvals";
import { OnboardingApprovals } from "./onboarding-approvals";
import { Onboarding } from "./onboarding";
import { CheckEvidence } from "./check-evidence";
import { CheckRecovery } from "./check-recovery";
import { WorkspaceReference } from "./workspace-reference";
import { UploadTicket } from "./upload-ticket";
import { MigrationWaves } from "./migration-waves";
import { NoticeAddressEditor } from "./account-notices";
import { digestBytes, digestFile, operationKey } from "./crypto";
import {
  ApiError,
  type Session,
  type Upload,
  type UploadPage,
  type Entry,
  type EntryPage,
  type CheckPage,
  type CheckView,
} from "./types";
import "./style.css";

const api = new Api();
const emptyUploads: UploadPage = {
  uploads: [],
  blocked_by_access_change: false,
};
const bytes = (n: number) =>
  n < 1024
    ? `${n} B`
    : n < 1048576
      ? `${(n / 1024).toFixed(1)} KiB`
      : `${(n / 1048576).toFixed(1)} MiB`;
const short = (s: string) => s.slice(0, 8);
const name = (path: string) => path.split("/").at(-1) || "/";
const aborted = (error: unknown) =>
  error instanceof DOMException && error.name === "AbortError";
const messages: Record<string, string> = {
  ...retentionMessages,
  ...mfaMessages,
  ...passkeyMessages,
  ...shareMessages,
  ...notificationMessages,
  ...packageMessages,
  ...guestMessages,
  ...registrationMessages,
  ...brandingMessages,
  ...templateMessages,
  ...groupMessages,
  ...loginNameMessages,
  ...sshKeyMessages,
  ...formMessages,
  ...signInMessages,
  // Shared refusals sit where the inline words were, so feature words for
  // other codes stay as they were and these win for the shared codes.
  ...sharedRefusalMessages,
  invalid_attention_horizon:
    "Choose a look-ahead of one hour to 90 days in whole seconds.",
  invalid_activity_report:
    "Name one to sixteen event types and a UTC range of at most 31 days. From must precede Until; optional actor and resource IDs must be exact.",
  invalid_activity_report_schedule:
    "Choose a saved report, a whole-second UTC first due time such as 2026-12-04T08:00:00Z, a repeat of 60 seconds to 366 days, and a late grace shorter than the repeat and at most one day.",
  invalid_activity_report_schedule_result:
    "Enter the exact whole-second UTC due time of one scheduled run, such as 2026-12-04T08:00:00Z.",
  activity_report_definition_not_loaded:
    "Load saved reports first. The signed result is checked against its saved definition before it is offered.",
  invalid_exchange_recovery:
    "Choose the saved offer recovery JSON from this server and account, at most 24 KiB. Changed credentials, scope, fields or request meaning cannot adopt the old review.",
  invalid_artifact_exchange_contract:
    "Review the exact registered endpoint and exchange identifiers, revision, fingerprint and expiry.",
  artifact_exchange_unavailable:
    "Artifact exchange is disabled or its deployment settings are unavailable. Ask the operator to review the exchange configuration.",
  context_changed:
    "Your workspace or account authority changed. Reconnect and reopen the exchange review or receive endpoint.",
  invalid_onboarding_command:
    "Review the draft name, responsible contacts and exchange requirements. Each requirement must name a contact in this draft; keep credentials out of notes.",
  invalid_partner_command:
    "Review the partner name, first administrator, credential fingerprint and permitted grants. The first administrator needs admin and accounts_manage.",
  partner_exists:
    "That partner ID is already enrolled. Refresh the tenant directory and inspect its original enrollment.",
  invalid_account_command:
    "Review the account label, permissions, existing virtual root and future expiry timestamp. Create or rotate with a new credential fingerprint; other actions must not include one.",
  invalid_credential_file:
    "Choose the credential file provided for this account. It must contain the enrolled 64-character token.",
  invalid_search_query:
    "Type 2 to 100 characters of a name to search for.",
  invalid_workflow_collection:
    "Review the registered source, ready-manifest filename, local target and file limits, then preview again.",
  invalid_typed_workflow:
    "Review the source, registered delivery steps, loop variables and routing rules, then preview again. Each selected path needs a delivery or an explicit local outcome.",
  workflow_routing_decision_required:
    "The approved rules give this file no complete outcome. Inspect its exact file facts and rule path. This job keeps its original workflow revision.",
  collection_authority_input_or_lease_required:
    "Inspect the collection’s current authority, cutoff, intake receipts and worker lease before retrying.",
  invalid_workflow_schedule:
    "Check the source folder, approved workflow, calendar rules and processing bounds, then preview again.",
  schedule_authority_or_deadline_required:
    "Scheduled sending is blocked. Inspect the active schedule revision, account authority, cutoff and existing receipts before preparing new work.",
  dispatch_approval_required:
    "Inspect the exact delivery’s current independent approval in Approvals before sending.",
  connection_timeout:
    "The request timed out. The server may have saved progress. Resume reads its confirmed position before sending more.",
  upload_expired:
    "This upload expired before it was finished, so the server removed its pieces. Choose the file again to send it from the start.",
  scanner_unavailable:
    "The scanner is unavailable or unverified. The file remains held.",
  network_not_allowed:
    "This installation may not connect to that address, so nothing was opened. Whoever runs the installation can allow it with freightctl networks.",
  scanner_name_unknown:
    "The scanner’s name has no address right now, so the file was not scanned and remains held.",
  scanner_detected: "The scanner reported a detection. The file remains held.",
  scanner_blocked:
    "The scanner could not clear this file. Review its limits or encrypted-content policy.",
  invalid_signature_file:
    "Choose one detached OpenPGP signature (.sig or .asc), no larger than 32 KiB, created for this complete file.",
  signature_invalid:
    "The signature does not verify under the selected signer policy. The file remains held.",
  invalid_csv:
    "The file does not meet its CSV contract. The file remains held.",
};
function explain(error: unknown): string {
  if (error instanceof FileTooLarge)
    return fileTooLargeMessage(error.size, error.max);
  if (error instanceof ApiError)
    return (
      messages[error.code] ??
      `The server refused this operation (${error.code}). Refresh its current state before retrying.`
    );
  if (error instanceof Error && error.message === "source_mismatch")
    return "Choose the original complete file. Its size and SHA-256 must match this saved upload.";
  if (error instanceof Error && error.message === "file_read_failed")
    return "The browser could not read the selected file. Select it again and retry.";
  return "The connection was interrupted. Saved progress may be ahead of this screen; reconnect and resume to read the server’s confirmed position.";
}
function Badge({ state }: { state: string }) {
  return (
    <span
      className={`badge ${["completed", "released", "passed"].includes(state) ? "good" : ["failed", "rejected", "aborted", "expired"].includes(state) ? "bad" : "neutral"}`}
    >
      {state === "passed"
        ? "Passed · release required"
        : state === "completed"
          ? "Accepted"
          : state}
    </span>
  );
}

function App({ signIn }: { signIn: SignInFragment | null }) {
  const [session, setSession] = useState<Session | null>(null),
    [starting, setStarting] = useState(true);
  const [tenant, setTenant] = useState(signIn?.tenant ?? ""),
    [partner, setPartner] = useState(signIn?.partner ?? ""),
    [credential, setCredential] = useState<File | null>(null),
    [mfaNeeded, setMfaNeeded] = useState(false),
    [mfaCode, setMfaCode] = useState(""),
    [passkeysOffered, setPasskeysOffered] = useState(false);
  const [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [signingIn, setSigningIn] = useState(false);
  const [brand, setBrand] = useState<Branding | null>(null);
  const [tab, setTab] = useState<
      | "receive"
      | "audit"
      | "attention"
      | "security"
      | "shares"
      | "notifications"
      | "packages"
      | "guests"
      | "forms"
      | "retention"
      | "migration"
      | "send"
      | "onward"
      | "sent"
      | "endpoints"
      | "files"
      | "uploads"
      | "checks"
      | "policy"
      | "accounts"
      | "agents"
      | "connections"
      | "partners"
      | "onboarding"
      | "approvals"
      | "schedules"
      | "runs"
      | "collections"
      | "processing"
    >("files"),
    [refresh, setRefresh] = useState(0);
  const [folder, setFolder] = useState("/"),
    [files, setFiles] = useState<EntryPage>({ entries: [] }),
    [picked, setPicked] = useState<Map<string, Entry>>(new Map()),
    // The folder a drag is over, and what is being dragged.
    [dropTarget, setDropTarget] = useState(""),
    [fileAfter, setFileAfter] = useState("");
  const [processingRequest, setProcessingRequest] = useState<{
    id: string;
    stamp: string;
  } | null>(null);
  const [sendSource, setSendSource] = useState<{
    id: string;
    context: string;
    expected?: ExchangeSourceExpectation;
  } | null>(null);
  const sendContext = session
    ? JSON.stringify([
        session.identity.tenant_id,
        session.identity.partner_id,
        session.identity.actor_id,
        session.identity.authority_revision,
        session.identity.root_policy_digest,
        session.session.id,
      ])
    : "";
  const initialSendFile =
    sendSource?.context === sendContext ? sendSource.id : "";
  // A file row's "Share link" opens Share links with that exact file
  // chosen, for this session only.
  const [shareSource, setShareSource] = useState<{
    id: string;
    name: string;
    context: string;
  } | null>(null);
  const initialShare =
    shareSource?.context === sendContext ? shareSource : null;
  // A file row's "Guest package" opens Guest packages with that exact file
  // as the first file, for this session only.
  const [packageSource, setPackageSource] = useState<{
    id: string;
    name: string;
    context: string;
  } | null>(null);
  const initialPackage =
    packageSource?.context === sendContext ? packageSource : null;
  const [uploads, setUploads] = useState<UploadPage>(emptyUploads),
    [uploadAfter, setUploadAfter] = useState("");
  const [checks, setChecks] = useState<CheckPage>({ checks: [] }),
    [checkAfter, setCheckAfter] = useState(""),
    [allChecks, setAllChecks] = useState(false),
    [view, setView] = useState<CheckView | null>(null);
  const [releaseError, setReleaseError] = useState(""),
    [releaseBlocked, setReleaseBlocked] = useState(false);
  const [approval, setApproval] = useState<CheckView | null>(null),
    [acting, setActing] = useState(false),
    [signingOut, setSigningOut] = useState(false),
    [signature, setSignature] = useState<File | null>(null);
  const [selected, setSelected] = useState<Upload | null>(null),
    [file, setFile] = useState<File | null>(null),
    [destination, setDestination] = useState("");
  const [phase, setPhase] = useState("idle"),
    [hashed, setHashed] = useState(0),
    [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null),
    dragged = useRef<Entry[] | null>(null),
    epoch = useRef(0),
    intent = useRef<{
      path: string;
      size: number;
      hash: string;
      key: string;
    } | null>(null);
  const alert = useRef<HTMLDivElement>(null),
    dialog = useRef<HTMLDialogElement>(null),
    releaseTitle = useRef<HTMLHeadingElement>(null),
    credentialInput = useRef<HTMLInputElement>(null),
    fileInput = useRef<HTMLInputElement>(null);
  const allowed = (grant: string) =>
    session?.identity.permissions.includes(grant) ?? false;
  const canOnward =
    allowed("workflow_execute") &&
    allowed("read") &&
    allowed("deliver") &&
    session?.identity.root_policy_digest ===
      digestBytes(new TextEncoder().encode("/"));
  const canProvisionConnection =
    !!session && connectionProvisionAllowed(session);
  const resetWork = () => {
    setTab("files");
    setSendSource(null);
    setShareSource(null);
    setPackageSource(null);
    dialog.current?.close();
    setSignature(null);
    active.current?.abort();
    active.current = null;
    setBusy(false);
    setSelected(null);
    setFile(null);
    setDestination("");
    setHashed(0);
    setPhase("idle");
    intent.current = null;
    setFiles({ entries: [] });
    setUploads(emptyUploads);
    setChecks({ checks: [] });
    setView(null);
    setApproval(null);
    setReleaseError("");
    setReleaseBlocked(false);
    setFolder("/");
    setFileAfter("");
    setUploadAfter("");
    setCheckAfter("");
    setAllChecks(false);
  };
  const reportError = (e: unknown) => {
    if (aborted(e)) return;
    setError(explain(e));
    if (e instanceof ApiError && e.status === 401) {
      setNotice("");
      epoch.current++;
      api.clear();
      resetWork();
      setSession(null);
    }
  };
  useEffect(() => {
    // A provider that refused the person sends them back here with the
    // reason; say it in words and take it out of the address bar.
    const refused = parseSignInRefusal(window.location.hash);
    if (refused) {
      setError(explain(new ApiError(refused, 403)));
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    const c = new AbortController();
    api
      .restore(c.signal)
      .then((s) => {
        if (!c.signal.aborted) setSession(s);
      })
      .catch((e) => {
        if (!(e instanceof ApiError && e.status === 401) && !aborted(e))
          setError(explain(e));
      })
      .finally(() => {
        if (!c.signal.aborted) setStarting(false);
      });
    // Whether a passkey may stand in for the code: the server must offer it
    // and this browser must be able to ask a key.
    api
      .signInMethods(c.signal)
      .then((m) => {
        if (!c.signal.aborted) setPasskeysOffered(m.passkeys && passkeysSupported());
      })
      .catch(() => {
        if (!c.signal.aborted) setPasskeysOffered(false);
      });
    return () => c.abort();
  }, []);
  // The partner's sign: its name in the header and its accent on buttons.
  useEffect(() => {
    setBrand(null);
    applyAccent(null);
    if (!session) return;
    const c = new AbortController();
    api
      .branding(c.signal)
      .then((b) => {
        if (c.signal.aborted) return;
        setBrand(b);
        applyAccent(b.accent);
      })
      .catch(() => undefined);
    return () => c.abort();
  }, [session]);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  // A selection belongs to one page of one folder. After a refresh it keeps
  // only items still listed, with the revisions just read, so an item
  // refused by an action can be retried and one that moved away drops out.
  useEffect(() => setPicked(new Map()), [folder, fileAfter]);
  useEffect(() => {
    setPicked((prev) => {
      if (prev.size === 0) return prev;
      const next = new Map<string, Entry>();
      for (const e of files.entries) if (prev.has(e.id)) next.set(e.id, e);
      return next;
    });
  }, [files]);
  useEffect(() => {
    if (approval && dialog.current && !dialog.current.open) {
      dialog.current.showModal();
      releaseTitle.current?.focus();
    }
  }, [approval]);
  useEffect(() => {
    if (!session) return;
    const c = new AbortController();
    const generation = epoch.current;
    if (tab === "files" && allowed("list"))
      api
        .entries(folder, fileAfter, c.signal)
        .then((v) => {
          if (!c.signal.aborted && generation === epoch.current) setFiles(v);
        })
        .catch(reportError);
    if (tab === "uploads" && allowed("write"))
      api
        .uploads(uploadAfter, c.signal)
        .then((v) => {
          if (!c.signal.aborted && generation === epoch.current) setUploads(v);
        })
        .catch(reportError);
    if (
      tab === "checks" &&
      (allowed("write") || allowed("check_run") || allowed("check_release"))
    )
      api
        .checks(checkAfter, allChecks, c.signal)
        .then((v) => {
          if (!c.signal.aborted && generation === epoch.current) setChecks(v);
        })
        .catch(reportError);
    if (tab === "checks" && view)
      api
        .check(view.check.file_id, c.signal)
        .then((v) => {
          if (!c.signal.aborted && generation === epoch.current) setView(v);
        })
        .catch(reportError);
    return () => c.abort();
  }, [
    session,
    tab,
    folder,
    fileAfter,
    uploadAfter,
    checkAfter,
    allChecks,
    refresh,
    view?.check.file_id,
  ]);

  async function login(event: FormEvent) {
    event.preventDefault();
    await connect(false);
  }
  // Connect with the credential file, plus the second step when the account
  // uses one: the typed code, or (withPasskey) the browser's passkey prompt.
  async function connect(withPasskey: boolean) {
    if (!credential || signingIn) return;
    const c = new AbortController();
    active.current = c;
    setSigningIn(true);
    setError("");
    let keep = false;
    try {
      const s = await api.login(
        tenant.trim().toLowerCase(),
        partner.trim().toLowerCase(),
        credential,
        c.signal,
        mfaNeeded && !withPasskey ? mfaCode.trim() : "",
        withPasskey ? answerPasskeySignIn : undefined,
      );
      if (!c.signal.aborted) {
        epoch.current++;
        resetWork();
        setMfaNeeded(false);
        setSession(s);
        setNotice(
          "Connected. Access and intake rules are checked by your server.",
        );
      }
    } catch (e) {
      // A second-step refusal keeps the chosen credential file so the person
      // only types the code; every other outcome forgets it.
      if (
        e instanceof ApiError &&
        ["mfa_required", "mfa_code_rejected", "invalid_mfa_code", "passkey_rejected", "passkey_not_found", "passkey_cancelled", "passkey_wrong_address", "passkey_browser_refused", "passkey_challenge_limit"].includes(
          e.code,
        )
      ) {
        keep = true;
        setMfaNeeded(true);
      }
      reportError(e);
    } finally {
      setSigningIn(false);
      setMfaCode("");
      if (!keep) {
        setCredential(null);
        if (credentialInput.current) credentialInput.current.value = "";
      }
    }
  }
  async function logout() {
    if (signingOut) return;
    active.current?.abort();
    api.abortAll();
    setSigningOut(true);
    setError("");
    try {
      await api.logout();
      epoch.current++;
      resetWork();
      setSession(null);
      setNotice("Signed out. The server revoked this browser session.");
    } catch (e) {
      reportError(e);
    } finally {
      setSigningOut(false);
    }
  }
  function selectUpload(upload: Upload | null) {
    active.current?.abort();
    setBusy(false);
    intent.current = null;
    setSelected(upload);
    setDestination(upload?.path ?? "");
    setFile(null);
    setHashed(0);
    setPhase(upload?.state === "completed" ? "accepted" : "idle");
    if (fileInput.current) fileInput.current.value = "";
    setError("");
    setNotice("");
    setTab("uploads");
  }
  async function transfer(event: FormEvent, prepareOnly = false) {
    event.preventDefault();
    if (!session || !file || busy || acting || (prepareOnly && selected))
      return;
    if (selected?.segment_size !== undefined) {
      setError(
        "This accelerated upload takes segments in any order, which this page cannot send. Finish it from the sending machine with freightctl accelerated-upload --resume " +
          selected.id +
          ".",
      );
      return;
    }
    const c = new AbortController();
    active.current = c;
    const generation = epoch.current;
    setBusy(true);
    setError("");
    setNotice("");
    setPhase("hashing");
    setHashed(0);
    try {
      if (file.size > session.limits.max_file_bytes)
        throw new FileTooLarge(file.size, session.limits.max_file_bytes);
      let upload = selected ? await api.upload(selected.id, c.signal) : null;
      if (upload?.expired) throw new ApiError("upload_expired", 410);
      if (upload && upload.state !== "open")
        throw new ApiError("operation_state_conflict", 409);
      const digest = await digestFile(
        file,
        (n) => {
          if (generation === epoch.current && !c.signal.aborted) setHashed(n);
        },
        c.signal,
      );
      if (c.signal.aborted) throw new DOMException("Canceled", "AbortError");
      if (
        upload &&
        (upload.expected_size !== file.size ||
          upload.expected_sha256 !== digest)
      )
        throw new Error("source_mismatch");
      if (!upload) {
        const path = destination.trim().normalize("NFC");
        const previous = intent.current;
        if (
          !previous ||
          previous.path !== path ||
          previous.size !== file.size ||
          previous.hash !== digest
        )
          intent.current = {
            path,
            size: file.size,
            hash: digest,
            key: operationKey(),
          };
        const plan = intent.current;
        if (!plan) throw new Error("missing_upload_intent");
        setPhase("creating");
        upload = (
          await api.createUpload(
            plan.path,
            plan.size,
            plan.hash,
            plan.key,
            c.signal,
          )
        ).upload;
      }
      if (generation !== epoch.current || c.signal.aborted)
        throw new DOMException("Canceled", "AbortError");
      setSelected(upload);
      setDestination(upload.path);
      if (prepareOnly) {
        setPhase("idle");
        setFile(null);
        if (fileInput.current) fileInput.current.value = "";
        setNotice(
          "Transfer ticket prepared. No file bytes were sent. Use its SFTP or FTPS path, then refresh the saved progress or acceptance record.",
        );
        setRefresh((v) => v + 1);
        return;
      }
      setPhase("sending");
      const chunkSize = Math.max(
        session.limits.min_chunk_bytes,
        Math.min(1048576, session.limits.max_chunk_bytes),
      );
      while (upload.committed_offset < file.size) {
        if (c.signal.aborted) throw new DOMException("Canceled", "AbortError");
        const data: Uint8Array<ArrayBuffer> = new Uint8Array(
          await file
            .slice(
              upload.committed_offset,
              Math.min(file.size, upload.committed_offset + chunkSize),
            )
            .arrayBuffer(),
        );
        const oldOffset = upload.committed_offset;
        try {
          upload = (await api.append(upload, data, digestBytes(data), c.signal))
            .upload;
        } finally {
          data.fill(0);
        }
        if (upload.committed_offset <= oldOffset)
          throw new ApiError("invalid_server_response", 502);
        if (generation !== epoch.current || c.signal.aborted)
          throw new DOMException("Canceled", "AbortError");
        setSelected(upload);
      }
      setPhase("completing");
      const result = await api.complete(upload.id, c.signal);
      if (generation === epoch.current && !c.signal.aborted) {
        setSelected(result.upload);
        setPhase("accepted");
        setFile(null);
        if (fileInput.current) fileInput.current.value = "";
        setNotice(
          result.acceptance === "durable-held-pending-checks-and-release"
            ? "Accepted and held. Run the required checks, then approve release separately."
            : "Accepted with exact size and SHA-256 verified. The server’s current policy controls availability.",
        );
        setRefresh((v) => v + 1);
      }
    } catch (e) {
      if (generation === epoch.current) {
        setPhase(aborted(e) ? "paused" : "interrupted");
        if (aborted(e))
          setNotice(
            "Paused. Resume will read the server’s saved position before sending more.",
          );
        else reportError(e);
      }
    } finally {
      if (generation === epoch.current) setBusy(false);
    }
  }
  async function refreshUpload() {
    if (!selected || busy || acting) return;
    const c = new AbortController(),
      generation = epoch.current;
    active.current = c;
    setActing(true);
    setError("");
    setNotice("");
    try {
      const current = await api.upload(selected.id, c.signal);
      if (generation !== epoch.current || c.signal.aborted) return;
      if (
        current.path !== selected.path ||
        current.expected_size !== selected.expected_size ||
        current.expected_sha256 !== selected.expected_sha256
      )
        throw new ApiError("invalid_server_response", 502);
      setSelected(current);
      setPhase(current.state === "completed" ? "accepted" : "idle");
      if (current.state !== "open") {
        setFile(null);
        if (fileInput.current) fileInput.current.value = "";
      }
      setNotice(
        current.state === "completed"
          ? "Recovered the server’s saved acceptance record. Inspect its file ID and required checks before sending again."
          : "Refreshed the server’s committed position. Uncommitted bytes are not counted.",
      );
      setRefresh((v) => v + 1);
    } catch (e) {
      if (generation === epoch.current && !aborted(e)) reportError(e);
    } finally {
      if (generation === epoch.current) setActing(false);
      if (active.current === c) active.current = null;
    }
  }
  async function abortUpload() {
    if (!selected || busy) return;
    setActing(true);
    try {
      const r = await api.abortUpload(selected.id);
      setSelected(r.upload);
      setNotice(
        "Upload stopped and its saved pieces removed. To send the file after all, start a new upload.",
      );
      setRefresh((v) => v + 1);
    } catch (e) {
      reportError(e);
    } finally {
      setActing(false);
    }
  }
  async function inspect(id: string) {
    const generation = epoch.current;
    setSignature(null);
    setActing(true);
    setError("");
    try {
      const v = await api.check(id);
      if (generation === epoch.current) {
        setView(v);
        setTab("checks");
      }
    } catch (e) {
      reportError(e);
    } finally {
      setActing(false);
    }
  }
  async function runCheck() {
    if (!view || acting) return;
    const generation = epoch.current;
    setActing(true);
    setError("");
    try {
      const updated = await api.runCheck(view);
      if (generation === epoch.current) {
        setView(updated);
        setRefresh((v) => v + 1);
      }
    } catch (e) {
      reportError(e);
    } finally {
      setActing(false);
    }
  }
  async function release() {
    if (!approval || acting) return;
    const generation = epoch.current;
    const frozen = approval;
    setActing(true);
    setError("");
    setReleaseError("");
    try {
      const updated = await api.release(frozen);
      if (generation !== epoch.current) return;
      setView(updated);
      setApproval(null);
      dialog.current?.close();
      setNotice(
        "Released. Normal path permissions and current intake rules still apply.",
      );
      setRefresh((v) => v + 1);
    } catch (e) {
      if (generation !== epoch.current) return;
      const definitive =
        e instanceof ApiError && e.status >= 400 && e.status < 500;
      setReleaseBlocked(definitive);
      setReleaseError(
        definitive
          ? "The server refused this reviewed change. Cancel, refresh the current state and review again."
          : "Release was not confirmed. Retry this same reviewed command to recover its saved receipt, or cancel and refresh current state.",
      );
      reportError(e);
    } finally {
      setActing(false);
    }
  }

  async function attachSignature() {
    if (!view || !signature || acting) return;
    const generation = epoch.current;
    setActing(true);
    setError("");
    try {
      const updated = await api.attachSignature(view, signature);
      if (generation === epoch.current) {
        setView(updated);
        setSignature(null);
        setRefresh((v) => v + 1);
      }
    } catch (e) {
      reportError(e);
    } finally {
      setActing(false);
    }
  }

  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="top">
        <a className="brand" href="/">
          <span className="brand-mark" aria-hidden="true">
            ↗
          </span>
          freightctl
        </a>
        <span className="build-label">Self-hosted file exchange</span>
        {session && brand && <span className="partner-label">{brand.display_name}</span>}
        {session && (
          <div className="top-account">
            <span className="connected">Connected</span>
            <button
              className="quiet"
              onClick={() => void logout()}
              disabled={signingOut}
            >
              {signingOut ? "Signing out…" : "Sign out"}
            </button>
          </div>
        )}
      </header>
      {session && (
        <aside className="sidebar">
          <p className="eyebrow">WORKSPACE</p>
          <p className="scope-line">
            Tenant{" "}
            <code title={session.identity.tenant_id}>
              {short(session.identity.tenant_id)}
            </code>
          </p>
          <p className="scope-line">
            Partner{" "}
            <code title={session.identity.partner_id}>
              {short(session.identity.partner_id)}
            </code>
          </p>
          <p className="scope-line">
            Account{" "}
            <code title={session.identity.actor_id}>
              {short(session.identity.actor_id)}
            </code>
          </p>
          <nav aria-label="Workspace">
            <button
              aria-current={tab === "attention" ? "page" : undefined}
              onClick={() => setTab("attention")}
            >
              Attention
            </button>
            <button
              aria-current={tab === "security" ? "page" : undefined}
              onClick={() => setTab("security")}
            >
              Sign-in security
            </button>
            {sharesAllowed(session) && (
              <button
                aria-current={tab === "shares" ? "page" : undefined}
                onClick={() => setTab("shares")}
              >
                Share links
              </button>
            )}
            {notificationsAllowed(session) && (
              <button
                aria-current={tab === "notifications" ? "page" : undefined}
                onClick={() => setTab("notifications")}
              >
                File notifications
              </button>
            )}
            {packagesAllowed(session) && (
              <button
                aria-current={tab === "packages" ? "page" : undefined}
                onClick={() => setTab("packages")}
              >
                Guest packages
              </button>
            )}
            {guestsAllowed(session) && (
              <button
                aria-current={tab === "guests" ? "page" : undefined}
                onClick={() => setTab("guests")}
              >
                Guests
              </button>
            )}
            {formsAllowed(session) && (
              <button
                aria-current={tab === "forms" ? "page" : undefined}
                onClick={() => setTab("forms")}
              >
                Forms
              </button>
            )}
            {retentionAllowed(session) && (
              <button
                aria-current={tab === "retention" ? "page" : undefined}
                onClick={() => setTab("retention")}
              >
                Retention
              </button>
            )}
            {allowed("write") && (
              <button aria-current={tab === "migration" ? "page" : undefined} onClick={() => setTab("migration")}>
                Migration
              </button>
            )}
            {auditHistoryAllowed(session.identity) && (
              <button
                aria-current={tab === "audit" ? "page" : undefined}
                onClick={() => setTab("audit")}
              >
                Audit history
              </button>
            )}
            <button
              aria-current={tab === "files" ? "page" : undefined}
              onClick={() => setTab("files")}
            >
              Files
            </button>
            <button
              aria-current={tab === "uploads" ? "page" : undefined}
              onClick={() => setTab("uploads")}
            >
              Uploads
            </button>
            <button
              aria-current={tab === "checks" ? "page" : undefined}
              onClick={() => setTab("checks")}
            >
              Intake checks
            </button>
            {allowed("admin") && allowed("intake_manage") && (
              <button
                aria-current={tab === "policy" ? "page" : undefined}
                onClick={() => setTab("policy")}
              >
                Intake policy
              </button>
            )}
            {allowed("read") && allowed("list") && (
              <button
                aria-current={tab === "receive" ? "page" : undefined}
                onClick={() => setTab("receive")}
              >
                Receive artifacts
              </button>
            )}
            {allowed("read") && allowed("deliver") && (
              <button
                aria-current={tab === "send" ? "page" : undefined}
                onClick={() => setTab("send")}
              >
                Send artifacts
              </button>
            )}
            {allowed("read") && allowed("deliver") && allowed("list") && (
              <button
                aria-current={tab === "sent" ? "page" : undefined}
                onClick={() => setTab("sent")}
              >
                Sent artifacts
              </button>
            )}
            {canOnward && (
              <button
                aria-current={tab === "onward" ? "page" : undefined}
                onClick={() => setTab("onward")}
              >
                Onward delivery
              </button>
            )}
            {allowed("admin") &&
              allowed("accounts_manage") &&
              session.identity.root_policy_digest ===
                digestBytes(new TextEncoder().encode("/")) && (
                <button
                  aria-current={tab === "endpoints" ? "page" : undefined}
                  onClick={() => setTab("endpoints")}
                >
                  Receive endpoints
                </button>
              )}
            {allowed("admin") && allowed("accounts_manage") && (
              <button
                aria-current={tab === "accounts" ? "page" : undefined}
                onClick={() => setTab("accounts")}
              >
                Accounts
              </button>
            )}
            {allowed("admin") && allowed("accounts_manage") && (
              <button
                aria-current={tab === "agents" ? "page" : undefined}
                onClick={() => setTab("agents")}
              >
                Remote agents
              </button>
            )}
            {canProvisionConnection && (
              <button
                aria-current={tab === "connections" ? "page" : undefined}
                onClick={() => setTab("connections")}
              >
                SFTP routes
              </button>
            )}
            {allowed("admin") && allowed("accounts_manage") && (
              <button
                aria-current={tab === "onboarding" ? "page" : undefined}
                onClick={() => setTab("onboarding")}
              >
                Onboarding
              </button>
            )}
            {(allowed("workflow_manage") ||
              allowed("workflow_approve") ||
              allowed("workflow_execute")) && (
              <button
                aria-current={tab === "processing" ? "page" : undefined}
                onClick={() => setTab("processing")}
              >
                Record processing
              </button>
            )}
            {(allowed("workflow_manage") ||
              allowed("workflow_approve") ||
              allowed("workflow_execute")) && (
              <button
                aria-current={tab === "schedules" ? "page" : undefined}
                onClick={() => setTab("schedules")}
              >
                Schedules
              </button>
            )}
            {allowed("read") &&
              (allowed("workflow_manage") ||
                allowed("workflow_approve") ||
                allowed("workflow_execute")) && (
                <button
                  aria-current={tab === "runs" ? "page" : undefined}
                  onClick={() => setTab("runs")}
                >
                  Runs
                </button>
              )}
            {(allowed("workflow_manage") ||
              allowed("workflow_approve") ||
              allowed("workflow_execute")) && (
              <button
                aria-current={tab === "collections" ? "page" : undefined}
                onClick={() => setTab("collections")}
              >
                Collections
              </button>
            )}
            {((allowed("read") && allowed("deliver")) ||
              allowed("workflow_manage") ||
              allowed("workflow_approve") ||
              allowed("accounts_manage")) && (
              <button
                aria-current={tab === "approvals" ? "page" : undefined}
                onClick={() => setTab("approvals")}
              >
                Approvals
              </button>
            )}
            {session.identity.tenant_administration && (
              <button
                aria-current={tab === "partners" ? "page" : undefined}
                onClick={() => setTab("partners")}
              >
                Partners
              </button>
            )}
          </nav>
          <div className="session-note">
            <p className="eyebrow">BROWSER SESSION</p>
            <p>
              Expires{" "}
              {new Date(session.session.expires_at).toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit",
              })}
            </p>
            <small>Sign in again after expiry to resume saved work.</small>
          </div>
        </aside>
      )}
      <main id="main" className={session ? "workspace" : "welcome"}>
        <div
          ref={alert}
          className="alert error"
          role="alert"
          tabIndex={-1}
          hidden={!error}
        >
          {error}
        </div>
        <div className="notice" role="status" aria-live="polite">
          {notice}
        </div>
        {starting ? (
          <p role="status">Checking your browser session…</p>
        ) : !session ? (
          <section className="login-card">
            {signIn && <PartnerBrand tenant={signIn.tenant} partner={signIn.partner} />}
            <p className="eyebrow">YOUR SERVER. YOUR FILES.</p>
            <h1>Connect to your workspace</h1>
            <p>
              {signIn
                ? "Your sign-in link filled in the two workspace IDs. Choose the enrolled credential file your administrator gave you. Your server checks access before each file action."
                : "Your administrator provides two workspace IDs and an enrolled credential file. Your server checks access before each file action."}
            </p>
            <form onSubmit={(e) => void login(e)}>
              <WorkspaceReference
                disabled={signingIn}
                onSelected={(tenant, partner) => {
                  setTenant(tenant);
                  setPartner(partner);
                }}
              />
              <label htmlFor="tenant">Tenant ID</label>
              <input
                id="tenant"
                required
                value={tenant}
                onChange={(e) => setTenant(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              />
              <label htmlFor="partner">Partner ID</label>
              <input
                id="partner"
                required
                value={partner}
                onChange={(e) => setPartner(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              />
              <label htmlFor="credential">Account credential file</label>
              <input
                id="credential"
                ref={credentialInput}
                type="file"
                required
                onChange={(e) => setCredential(e.target.files?.[0] ?? null)}
                aria-describedby="credential-help"
              />
              <p id="credential-help" className="help">
                The account credential is used only in memory to establish a
                short-lived session. That session uses a protected cookie.
              </p>
              {mfaNeeded && (
                <>
                  <label htmlFor="mfa-code">Authentication code</label>
                  <input
                    id="mfa-code"
                    required
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    autoComplete="one-time-code"
                    maxLength={19}
                    spellCheck={false}
                    aria-describedby="mfa-help"
                  />
                  <p id="mfa-help" className="help">
                    Six digits from your authenticator app, or one unused
                    recovery code. Each code works once.
                  </p>
                  {passkeysOffered && (
                    <button
                      type="button"
                      className="wide"
                      disabled={signingIn || !credential}
                      onClick={() => void connect(true)}
                    >
                      Use a passkey or security key
                    </button>
                  )}
                </>
              )}
              <button
                className="primary wide"
                type="submit"
                disabled={signingIn || !credential}
              >
                {signingIn ? "Connecting…" : "Connect"}
              </button>
            </form>
            <SignInChoices
              api={api}
              disabled={signingIn}
              onStart={() => setError("")}
              onSession={(s) => {
                epoch.current++;
                resetWork();
                setMfaNeeded(false);
                setSession(s);
                setNotice("Connected. Access and intake rules are checked by your server.");
              }}
              onError={reportError}
            />
            <details>
              <summary>Need an account?</summary>
              <p>
                An administrator enrolls your identity and gives it the file
                permissions it needs. When this server is connected to your
                organization's sign-in or directory, use those choices above
                instead. A partner can also send you a guest sign-up link.
              </p>
            </details>
          </section>
        ) : (
          <>
            <div className="heading">
              <div>
                <p className="eyebrow">
                  {tab === "partners"
                    ? "TENANT DIRECTORY"
                    : "PARTNER WORKSPACE"}
                </p>
                <h1>
                  {tab === "processing"
                    ? "Record processing"
                    : tab === "attention"
                      ? "Needs attention"
                      : tab === "security"
                        ? "Sign-in security"
                        : tab === "shares"
                          ? "Share links"
                          : tab === "notifications"
                            ? "File notifications"
                            : tab === "packages"
                              ? "Guest packages"
                              : tab === "retention"
                                ? "Retention and legal holds"
                                : tab === "migration"
                                  ? "Migration"
                                : tab === "audit"
                                  ? "Audit history"
                                  : tab === "onward"
                                    ? "Onward delivery"
                                    : tab === "endpoints"
                                      ? "Receive endpoints"
                                      : tab === "sent"
                                        ? "Sent artifacts"
                                        : tab === "send"
                                          ? "Send artifacts"
                                          : tab === "receive"
                                            ? "Receive artifacts"
                                            : tab === "files"
                                              ? "Files"
                                              : tab === "uploads"
                                                ? "Uploads"
                                                : tab === "partners"
                                                  ? "Partners"
                                                  : tab === "collections"
                                                    ? "Remote collection"
                                                    : tab === "schedules"
                                                      ? "Workflow schedules"
                                                      : tab === "approvals"
                                                        ? "Independent approvals"
                                                        : tab === "onboarding"
                                                          ? "Onboarding plans"
                                                          : tab === "policy"
                                                            ? "Intake policy"
                                                            : tab === "accounts"
                                                              ? "Accounts"
                                                              : tab === "agents"
                                                                ? "Remote agents"
                                                                : tab ===
                                                                    "connections"
                                                                  ? "SFTP routes"
                                                                  : "Intake checks"}
                </h1>
                <p>
                  {tab === "processing"
                    ? "Review approved column mappings,held outputs and separate release outcomes."
                    : tab === "attention"
                      ? "Expiring credentials, stalled reports, undecided deliveries and held files you are allowed to see."
                      : tab === "security"
                        ? "Turn on two-step sign-in for your account, add the SSH keys with which you use SFTP, and reset two-step sign-in for someone who lost their app."
                        : tab === "shares"
                          ? "Send one exact file version to someone without an account, with a passcode, a download limit and an expiry."
                          : tab === "notifications"
                            ? "See which folders ring a receiver when a file arrives, what was sent and how it was answered, and switch one off."
                            : tab === "packages"
                              ? "Send a set of exact file versions to someone without an account, after a colleague approves the exact list."
                              : tab === "retention"
                                ? "How long files are kept, which are frozen for a case, and deleting stored bytes while keeping the evidence."
                                : tab === "migration"
                                  ? "Where each wave of files moved from an old server stands: copied, in effect, or rolled back."
                                : tab === "audit"
                                  ? "Search recorded action metadata under your current audit permission."
                                  : tab === "onward"
                                    ? "Review an owned artifact and an already approved workflow, then queue and work through ordinary transfer controls."
                                    : tab === "endpoints"
                                      ? "Approve exact participant bindings and versioned receive endpoint changes."
                                      : tab === "sent"
                                        ? "Inspect original offer receipts and current access state; receiver outcomes stay explicit."
                                        : tab === "send"
                                          ? "Review an exact source and approved recipient before offering access."
                                          : tab === "receive"
                                            ? "Discover and retrieve exact artifacts under current receive permissions."
                                            : tab === "files"
                                              ? "Published paths. Retrieval checks your current access and intake policy."
                                              : tab === "uploads"
                                                ? "Send one exact file. Continue from the last server-confirmed checkpoint."
                                                : tab === "partners"
                                                  ? "Enroll partners under explicit tenant authority; review each administrator credential and grants."
                                                  : tab === "collections"
                                                    ? "Review ready manifests, exact input receipts, intake holds and separate downstream decisions."
                                                    : tab === "schedules"
                                                      ? "Review calendar rules, complete source revisions, deadlines and ordinary transfer receipts."
                                                      : tab === "approvals"
                                                        ? "Review exact production effects under the partner’s approval policy."
                                                        : tab === "onboarding"
                                                          ? "Record responsible contacts and exact exchange requirements as versioned drafts."
                                                          : tab === "policy"
                                                            ? "Review expected columns, processing limits and exact policy versions before activation or revocation."
                                                            : tab === "accounts"
                                                              ? "Review scoped access, credential rotation, expiry and revocation."
                                                              : tab === "agents"
                                                                ? "Watch remote agents check in, queue and cancel their jobs, rotate and revoke them."
                                                                : tab ===
                                                                    "connections"
                                                                  ? "Assign an exact registered connection to a receiving account, or withdraw a route you assigned."
                                                                  : "Held files need their required checks and a separate release decision."}
                </p>
              </div>
              <button
                className="secondary"
                onClick={() => {
                  setError("");
                  setRefresh((v) => v + 1);
                }}
              >
                Refresh
              </button>
            </div>
            {(allowed("workflow_manage") ||
              allowed("workflow_approve") ||
              allowed("workflow_execute")) && (
              <div hidden={tab !== "processing"}>
                <ProcessingWorkflows
                  key={processingStamp(session)}
                  api={api}
                  session={session}
                  active={tab === "processing"}
                  refresh={refresh}
                  onError={reportError}
                  onOutput={(id) => void inspect(id)}
                  {...(processingRequest?.stamp === processingStamp(session)
                    ? { requestedRun: processingRequest.id }
                    : {})}
                />
              </div>
            )}
            {tab === "security" && (
              <TwoStepSignIn
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
                onSignedOut={(message) => {
                  epoch.current++;
                  api.clear();
                  resetWork();
                  setSession(null);
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "security" && (
              <SSHKeys
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "security" && <NoticeAddressEditor api={api} accountId={session.identity.actor_id} own />}
            {tab === "shares" && sharesAllowed(session) && (
              <ShareLinks
                key={sendContext + ":" + (initialShare?.id ?? "")}
                api={api}
                session={session}
                initialFileID={initialShare?.id ?? ""}
                initialFileName={initialShare?.name ?? ""}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "notifications" && notificationsAllowed(session) && (
              <Notifications
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "packages" && packagesAllowed(session) && (
              <GuestPackages
                key={sendContext + ":" + (initialPackage?.id ?? "")}
                api={api}
                session={session}
                initialFile={
                  initialPackage
                    ? { id: initialPackage.id, name: initialPackage.name }
                    : undefined
                }
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "guests" && guestsAllowed(session) && (
              <GuestAccounts
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "forms" && formsAllowed(session) && (
              <SecureForms
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "migration" && allowed("write") && <MigrationWaves api={api} refresh={refresh} manager={allowed("admin") && allowed("accounts_manage")} />}
            {tab === "retention" && retentionAllowed(session) && (
              <Retention
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "attention" && (
              <Attention
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
              />
            )}
            {tab === "audit" && auditHistoryAllowed(session.identity) && (
              <AuditHistory
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
              />
            )}
            {tab === "audit" && auditHistoryAllowed(session.identity) && (
              <AuditExport api={api} session={session} />
            )}
            {tab === "receive" && allowed("read") && allowed("list") && (
              <ArtifactExchanges
                key={
                  session.session.id + ":" + session.identity.authority_revision
                }
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
              />
            )}
            {tab === "send" && allowed("read") && allowed("deliver") && (
              <ArtifactSend
                key={sendContext + ":" + initialSendFile}
                api={api}
                session={session}
                initialFileID={initialSendFile}
                initialSourceExpectation={
                  sendSource?.context === sendContext
                    ? sendSource.expected
                    : undefined
                }
                onError={reportError}
              />
            )}
            {tab === "onward" && canOnward && (
              <ArtifactOnward
                key={sendContext}
                api={api}
                session={session}
                onError={reportError}
                onConfirmed={() => setError("")}
              />
            )}
            {tab === "sent" &&
              allowed("read") &&
              allowed("deliver") &&
              allowed("list") && (
                <ArtifactOutgoing
                  key={sendContext}
                  api={api}
                  session={session}
                  refresh={refresh}
                  onError={reportError}
                />
              )}
            {tab === "partners" && session.identity.tenant_administration && (
              <Partners
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
                onConfirmed={() => {
                  setError("");
                  setNotice(
                    "Partner enrolled. Use the saved credential and workspace IDs to sign in as its administrator.",
                  );
                }}
              />
            )}
            {tab === "onboarding" &&
              allowed("admin") &&
              allowed("accounts_manage") && (
                <Onboarding
                  api={api}
                  session={session}
                  refresh={refresh}
                  onError={reportError}
                  onConfirmed={(message) => {
                    setError("");
                    setNotice(
                      message ??
                        "Onboarding draft saved. Tests, approval and activation remain required.",
                    );
                  }}
                />
              )}
            {tab === "collections" && (
              <Collections
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
                onConfirmed={() => setError("")}
                onArtifactReview={
                  allowed("read") && allowed("deliver") && !busy && !acting
                    ? (expected) => {
                        setSendSource({
                          id: expected.file_revision_id,
                          context: sendContext,
                          expected: { ...expected },
                        });
                        setTab("send");
                      }
                    : undefined
                }
              />
            )}
            {tab === "schedules" && (
              <Schedules
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
                onProcessingRun={(id) => {
                  setProcessingRequest({ id, stamp: processingStamp(session) });
                  setTab("processing");
                }}
              />
            )}
            {tab === "runs" && (
              <WorkflowRuns
                api={api}
                refresh={refresh}
                canCancel={allowed("workflow_execute") && allowed("read")}
                canRetry={allowed("workflow_execute") && allowed("read") && allowed("deliver")}
                onError={reportError}
              />
            )}
            {tab === "approvals" &&
              (allowed("workflow_manage") ||
                allowed("workflow_approve") ||
                allowed("accounts_manage")) && (
                <OnboardingApprovals
                  api={api}
                  session={session}
                  refresh={refresh}
                  onError={reportError}
                />
              )}
            {tab === "approvals" &&
              ((allowed("read") && allowed("deliver")) ||
                (allowed("inspect") && allowed("workflow_approve")) ||
                (allowed("admin") && allowed("accounts_manage"))) && (
                <OutboundDispatchApprovals
                  api={api}
                  session={session}
                  refresh={refresh}
                  onError={reportError}
                />
              )}
            {tab === "policy" &&
              allowed("admin") &&
              allowed("intake_manage") && (
                <>
                  <IntakePolicyEditor
                    api={api}
                    refresh={refresh}
                    onError={reportError}
                  />
                  {outputPolicyAllowed(session) && (
                    <OutputPolicies
                      key={processingStamp(session)}
                      api={api}
                      session={session}
                      onError={reportError}
                    />
                  )}
                </>
              )}
            {tab === "endpoints" &&
              allowed("admin") &&
              allowed("accounts_manage") &&
              session.identity.root_policy_digest ===
                digestBytes(new TextEncoder().encode("/")) && (
                <ArtifactEndpointAdmin
                  key={sendContext}
                  api={api}
                  session={session}
                  onError={reportError}
                />
              )}
            {tab === "accounts" && (
              <Accounts
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "accounts" && session && (
              <AccountTemplates
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
                onCreated={() => setRefresh((v) => v + 1)}
              />
            )}
            {tab === "accounts" && session && (
              <BrandingSettings
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
                onSaved={(b) => {
                  setBrand(b);
                  applyAccent(b.accent);
                }}
              />
            )}
            {tab === "accounts" && session && (
              <AccountGroups
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "accounts" && session && (
              <SFTPLoginNames
                api={api}
                session={session}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
              />
            )}
            {tab === "accounts" && session && (
              <PartnerConfiguration
                api={api}
                onError={reportError}
                onNotice={(message) => {
                  setError("");
                  setNotice(message);
                }}
                onApplied={() => setRefresh((v) => v + 1)}
              />
            )}
            {tab === "agents" &&
              allowed("admin") &&
              allowed("accounts_manage") && (
                <Agents api={api} refresh={refresh} onError={reportError} />
              )}
            {tab === "connections" && canProvisionConnection && (
              <ConnectionProvisioning
                key={sendContext}
                api={api}
                session={session}
                refresh={refresh}
                onError={reportError}
              />
            )}
            {tab === "files" && (
              <section className="panel">
                <div className="panel-heading">
                  <div className="breadcrumbs">
                    <button
                      onClick={() => {
                        setFolder("/");
                        setFileAfter("");
                      }}
                      aria-label="Workspace root"
                    >
                      Workspace
                    </button>
                    {folder !== "/" && (
                      <>
                        <span aria-hidden="true">/</span>
                        <span>{folder}</span>
                      </>
                    )}
                  </div>
                  {allowed("write") && (
                    <button
                      className="primary"
                      onClick={() => selectUpload(null)}
                    >
                      Upload file
                    </button>
                  )}
                </div>
                {allowed("write") && session && (
                  <BatchUpload
                    api={api}
                    session={session}
                    folder={folder}
                    messages={messages}
                    onDone={() => setRefresh((v) => v + 1)}
                  />
                )}
                {!allowed("list") ? (
                  <p className="empty">
                    This account cannot list files. Use Uploads for its
                    permitted sending actions.
                  </p>
                ) : (
                  <>
                    <FileSearch
                      api={api}
                      folder={folder}
                      canRead={allowed("read")}
                      messages={messages}
                      onOpenFolder={(path) => {
                        setFolder(path);
                        setFileAfter("");
                      }}
                    />
                    {allowed("write") && (
                      <NewFolder
                        api={api}
                        folder={folder}
                        onDone={() => setRefresh((v) => v + 1)}
                        onNotice={(message) => {
                          setError("");
                          setNotice(message);
                        }}
                      />
                    )}
                    {picked.size > 0 && (
                      <SelectionActions
                        api={api}
                        folder={folder}
                        selected={[...picked.values()]}
                        admin={allowed("admin")}
                        onClear={() => setPicked(new Map())}
                        onDone={() => setRefresh((v) => v + 1)}
                        onNotice={(message) => {
                          setError("");
                          setNotice(message);
                        }}
                      />
                    )}
                    <div className="table-scroll">
                      <table>
                        <caption className="sr-only">
                          Published files in {folder}
                        </caption>
                        <thead>
                          <tr>
                            {allowed("manage_paths") && (
                              <th scope="col">
                                <input
                                  type="checkbox"
                                  aria-label="Select everything on this page"
                                  checked={files.entries.length > 0 && files.entries.every((e) => picked.has(e.id))}
                                  onChange={(e) =>
                                    setPicked(e.target.checked ? new Map(files.entries.map((x) => [x.id, x])) : new Map())
                                  }
                                />
                              </th>
                            )}
                            <th scope="col">Name</th>
                            <th scope="col">Size</th>
                            <th scope="col">Revision</th>
                            <th scope="col">Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {files.entries.map((entry) => (
                            <tr
                              key={entry.id}
                              draggable={allowed("manage_paths")}
                              className={dropTarget === entry.path ? "drop-target" : undefined}
                              onDragStart={(e) => {
                                dragged.current = picked.has(entry.id) ? [...picked.values()] : [entry];
                                e.dataTransfer.setData("text/plain", dragged.current.map((x) => x.path).join("\n"));
                                e.dataTransfer.effectAllowed = "move";
                              }}
                              onDragEnd={() => {
                                dragged.current = null;
                                setDropTarget("");
                              }}
                              onDragOver={(e) => {
                                if (!dropAllowed(dragged.current, entry)) return;
                                e.preventDefault();
                                e.dataTransfer.dropEffect = "move";
                                setDropTarget(entry.path);
                              }}
                              onDragLeave={() => setDropTarget((t) => (t === entry.path ? "" : t))}
                              onDrop={(e) => {
                                const items = dragged.current;
                                if (!items || !dropAllowed(items, entry)) return;
                                e.preventDefault();
                                dragged.current = null;
                                setDropTarget("");
                                void moveDropped(api, items, entry.path).then(({ done, refused }) => {
                                  setError("");
                                  setNotice(`Moved ${done} of ${items.length} to ${entry.path}.${refused.length ? " Not moved: " + refused.join("; ") : ""}`);
                                  setPicked(new Map());
                                  setRefresh((v) => v + 1);
                                });
                              }}
                            >
                              {allowed("manage_paths") && (
                                <td>
                                  <input
                                    type="checkbox"
                                    aria-label={`Select ${name(entry.path)}`}
                                    checked={picked.has(entry.id)}
                                    onChange={(e) =>
                                      setPicked((prev) => {
                                        const next = new Map(prev);
                                        if (e.target.checked) next.set(entry.id, entry);
                                        else next.delete(entry.id);
                                        return next;
                                      })
                                    }
                                  />
                                </td>
                              )}
                              <td>
                                {entry.kind === "dir" ? (
                                  <button
                                    className="file-link"
                                    onClick={() => {
                                      setFolder(entry.path);
                                      setFileAfter("");
                                    }}
                                  >
                                    {name(entry.path)}
                                    <span className="sr-only"> folder</span>
                                  </button>
                                ) : (
                                  <span className="filename">
                                    {name(entry.path)}
                                  </span>
                                )}
                              </td>
                              <td>
                                {entry.kind === "dir"
                                  ? "Folder"
                                  : bytes(entry.size_bytes)}
                              </td>
                              <td>{entry.revision}</td>
                              <td>
                                {entry.kind === "file" && allowed("read") && (
                                  <a
                                    className="download"
                                    href={`${api.prefix}/namespace/file?${new URLSearchParams({ path: entry.path })}`}
                                  >
                                    Download
                                    <span className="sr-only">
                                      {" "}
                                      {name(entry.path)}
                                    </span>
                                  </a>
                                )}
                                {entry.kind === "file" &&
                                  entry.file_id &&
                                  allowed("read") &&
                                  allowed("deliver") && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSendSource({
                                          id: entry.file_id!,
                                          context: sendContext,
                                        });
                                        setTab("send");
                                      }}
                                    >
                                      Send artifact
                                      <span className="sr-only">
                                        {" "}
                                        {name(entry.path)}
                                      </span>
                                    </button>
                                  )}
                                {entry.kind === "file" &&
                                  entry.file_id &&
                                  sharesAllowed(session) && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setShareSource({
                                          id: entry.file_id!,
                                          name: name(entry.path),
                                          context: sendContext,
                                        });
                                        setTab("shares");
                                      }}
                                    >
                                      Share link
                                      <span className="sr-only">
                                        {" "}
                                        {name(entry.path)}
                                      </span>
                                    </button>
                                  )}
                                {entry.kind === "file" &&
                                  entry.file_id &&
                                  packagesAllowed(session) &&
                                  allowed("read") &&
                                  allowed("deliver") && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setPackageSource({
                                          id: entry.file_id!,
                                          name: name(entry.path),
                                          context: sendContext,
                                        });
                                        setTab("packages");
                                      }}
                                    >
                                      Guest package
                                      <span className="sr-only">
                                        {" "}
                                        {name(entry.path)}
                                      </span>
                                    </button>
                                  )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {files.entries.length === 0 && (
                      <div className="empty">
                        <h2>No published files here</h2>
                        <p>
                          New uploads may be held until their required checks
                          and release are complete.
                        </p>
                      </div>
                    )}
                    <Pagination
                      next={files.next}
                      first={() => setFileAfter("")}
                      more={() => setFileAfter(files.next ?? "")}
                    />
                  </>
                )}
              </section>
            )}
            {tab === "uploads" && (
              <>
                <section className="panel upload-panel">
                  <div className="panel-heading">
                    <div>
                      <h2>
                        {selected?.state === "completed"
                          ? "Upload receipt"
                          : selected
                            ? "Saved upload"
                            : "New upload"}
                      </h2>
                      <p className="help">
                        Files stay unavailable until the server finishes
                        acceptance and any required release.
                      </p>
                    </div>
                    {selected && !busy && (
                      <button
                        className="quiet"
                        disabled={acting}
                        onClick={() => selectUpload(null)}
                      >
                        Start a new upload
                      </button>
                    )}
                  </div>
                  {allowed("write") ? (
                    <form onSubmit={(e) => void transfer(e)}>
                      {(!selected || selected.state === "open") && (
                        <>
                          <label htmlFor="upload-file">
                            {selected
                              ? "Original complete file"
                              : "File to send"}
                          </label>
                          <input
                            id="upload-file"
                            ref={fileInput}
                            type="file"
                            disabled={
                              busy || selected?.state === "completed" || acting
                            }
                            onChange={(e) => {
                              const chosen = e.target.files?.[0] ?? null;
                              setFile(chosen);
                              if (!selected && chosen)
                                setDestination(
                                  `${folder === "/" ? "" : folder}/${chosen.name}`,
                                );
                            }}
                          />
                        </>
                      )}
                      <label htmlFor="destination">Destination path</label>
                      <input
                        id="destination"
                        value={destination}
                        readOnly={selected !== null}
                        disabled={busy || acting}
                        onChange={(e) => setDestination(e.target.value)}
                        required
                        placeholder="/inbox/report.csv"
                        aria-describedby="destination-help"
                      />
                      <p className="help" id="destination-help">
                        A saved upload keeps its original destination. Existing
                        files require a separately reviewed replacement.
                      </p>
                      {!selected && (
                        <p className="help" id="ticket-prepare-help">
                          Preparing a transfer ticket reads the chosen file to
                          fix its size and SHA-256, then saves its destination.
                          It sends no file bytes; your transfer client sends
                          them later.
                        </p>
                      )}
                      {selected && (
                        <UploadTicket
                          upload={selected}
                          onReview={
                            allowed("read") &&
                            allowed("deliver") &&
                            !busy &&
                            !acting
                              ? (expected) => {
                                  setSendSource({
                                    id: expected.file_revision_id,
                                    context: sendContext,
                                    expected,
                                  });
                                  setTab("send");
                                }
                              : undefined
                          }
                        />
                      )}
                      {(busy || selected) && (
                        <div className="progress-box">
                          <p className="progress-label">
                            {phase === "hashing"
                              ? "Computing the file fingerprint"
                              : phase === "completing"
                                ? "Verifying and accepting complete bytes"
                                : selected?.state === "completed"
                                  ? "Upload accepted"
                                  : "Server-confirmed progress"}
                          </p>
                          <progress
                            aria-label={
                              phase === "hashing"
                                ? "File fingerprint progress"
                                : "Confirmed upload progress"
                            }
                            max={Math.max(
                              1,
                              file?.size ?? selected?.expected_size ?? 1,
                            )}
                            value={
                              phase === "hashing"
                                ? hashed
                                : (selected?.committed_offset ?? 0)
                            }
                          />
                          <p className="help">
                            {phase === "hashing"
                              ? bytes(hashed)
                              : bytes(selected?.committed_offset ?? 0)}{" "}
                            of{" "}
                            {bytes(file?.size ?? selected?.expected_size ?? 0)}
                            {selected && (
                              <>
                                {" "}
                                · Upload <code>{selected.id}</code>
                              </>
                            )}
                          </p>
                        </div>
                      )}
                      <div className="actions">
                        {!selected && !busy && (
                          <button
                            type="button"
                            className="secondary"
                            aria-describedby="ticket-prepare-help"
                            disabled={!file || acting}
                            onClick={(event) => void transfer(event, true)}
                          >
                            Prepare transfer ticket
                          </button>
                        )}
                        {selected && !busy && (
                          <button
                            type="button"
                            className="secondary"
                            disabled={acting}
                            onClick={() => void refreshUpload()}
                          >
                            Refresh upload status
                          </button>
                        )}
                        {busy ? (
                          <button
                            key="pause-upload"
                            type="button"
                            className="secondary"
                            onClick={(event) => {
                              event.preventDefault();
                              active.current?.abort();
                            }}
                          >
                            Pause upload
                          </button>
                        ) : (
                          (!selected ||
                            (selected.state === "open" &&
                              selected.segment_size === undefined)) && (
                            <button
                              key="submit-upload"
                              type="submit"
                              className="primary"
                              disabled={
                                !file ||
                                acting ||
                                Boolean(selected && selected.state !== "open")
                              }
                            >
                              {selected ? "Resume upload" : "Start upload"}
                            </button>
                          )
                        )}
                        {selected?.state === "open" && !busy && (
                          <button
                            type="button"
                            className="quiet danger"
                            onClick={() => void abortUpload()}
                            disabled={acting}
                          >
                            Stop upload
                          </button>
                        )}
                        {selected?.state === "completed" &&
                          selected.acceptance ===
                            "durable-local-integrity-only" &&
                          allowed("list") && (
                            <button
                              type="button"
                              className="secondary"
                              onClick={() => {
                                setFolder(
                                  selected.path.slice(
                                    0,
                                    selected.path.lastIndexOf("/"),
                                  ) || "/",
                                );
                                setFileAfter("");
                                setTab("files");
                              }}
                            >
                              Show published path
                            </button>
                          )}
                        {selected?.file_id &&
                          selected.acceptance ===
                            "durable-held-pending-checks-and-release" && (
                            <button
                              type="button"
                              className="secondary"
                              onClick={() =>
                                void inspect(selected.file_id ?? "")
                              }
                              disabled={acting}
                            >
                              Inspect intake check
                            </button>
                          )}
                      </div>
                    </form>
                  ) : (
                    <p>This account does not have upload permission.</p>
                  )}
                </section>
                <section className="panel">
                  <div className="panel-heading">
                    <h2>Saved uploads</h2>
                    <span className="help">Private to this account</span>
                  </div>
                  {uploads.blocked_by_access_change && (
                    <p className="inline-warning">
                      Older open uploads use access settings that have changed.
                      Ask an administrator to review them.
                    </p>
                  )}
                  <div className="table-scroll">
                    <table>
                      <caption className="sr-only">
                        Saved uploads for this account
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Destination</th>
                          <th scope="col">Saved bytes</th>
                          <th scope="col">Upload state</th>
                          <th scope="col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {uploads.uploads.map((u) => (
                          <tr key={u.id}>
                            <td>
                              <span className="filename">{u.path}</span>
                              <small>
                                <code>{u.id}</code>
                              </small>
                            </td>
                            <td>
                              {bytes(u.committed_offset)} /{" "}
                              {bytes(u.expected_size)}
                              {u.segment_size !== undefined && (
                                <small>
                                  accelerated, received in any order
                                </small>
                              )}
                            </td>
                            <td>
                              <Badge state={u.expired ? "expired" : u.state} />
                              {u.state === "open" &&
                                u.expires_at !== undefined && (
                                  <small>expires {u.expires_at}</small>
                                )}
                            </td>
                            <td>
                              <button
                                className="file-link"
                                disabled={busy || acting}
                                onClick={() => selectUpload(u)}
                              >
                                {u.state === "open" &&
                                u.segment_size === undefined
                                  ? "Resume"
                                  : "Inspect upload"}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {uploads.uploads.length === 0 && (
                    <p className="empty">
                      No saved uploads under your current access settings.
                    </p>
                  )}
                  <Pagination
                    next={uploads.next}
                    first={() => setUploadAfter("")}
                    more={() => setUploadAfter(uploads.next ?? "")}
                  />
                </section>
              </>
            )}
            {tab === "checks" && (
              <>
                {[
                  "admin",
                  "read",
                  "write",
                  "intake_manage",
                  "check_run",
                  "check_release",
                ].every(allowed) && (
                  <FileRechecks
                    key={session.session.id + (view?.check.file_id ?? "lookup")}
                    api={api}
                    sourceId={view?.check.file_id ?? ""}
                    path={view?.check.path ?? ""}
                    onError={reportError}
                    onCopied={(id) => {
                      void inspect(id);
                      setRefresh((v) => v + 1);
                    }}
                  />
                )}
                <section className="panel">
                  <div className="panel-heading">
                    <h2>Held revisions and results</h2>
                    {allowed("intake_manage") &&
                    session.identity.root_policy_digest ===
                      digestBytes(new TextEncoder().encode("/")) ? (
                      <label className="check-scope">
                        <input
                          type="checkbox"
                          checked={allChecks}
                          onChange={(e) => {
                            setAllChecks(e.target.checked);
                            setCheckAfter("");
                          }}
                          disabled={acting}
                        />{" "}
                        Files of all accounts
                      </label>
                    ) : (
                      <span className="help">Private to this account</span>
                    )}
                  </div>
                  <div className="table-scroll">
                    <table>
                      <caption className="sr-only">Intake checks</caption>
                      <thead>
                        <tr>
                          <th scope="col">File</th>
                          {allChecks && <th scope="col">Account</th>}
                          <th scope="col">State</th>
                          <th scope="col">Result</th>
                          <th scope="col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {checks.checks.map((c) => (
                          <tr key={c.file_id}>
                            <td>{c.path || <code>{c.file_id}</code>}</td>
                            {allChecks && (
                              <td>
                                {c.account_id === session.identity.actor_id ? (
                                  "This account"
                                ) : (
                                  <code>{c.account_id}</code>
                                )}
                              </td>
                            )}
                            <td>
                              <Badge state={c.state} />
                            </td>
                            <td>{c.code || "Awaiting check"}</td>
                            <td>
                              <button
                                className="file-link"
                                onClick={() => void inspect(c.file_id)}
                                disabled={acting}
                              >
                                Inspect check
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {checks.checks.length === 0 && (
                    <p className="empty">
                      {allChecks
                        ? "No account of this workspace has a held file."
                        : "No controlled intake revisions are visible to this account."}
                    </p>
                  )}
                  <Pagination
                    next={checks.next}
                    first={() => setCheckAfter("")}
                    more={() => setCheckAfter(checks.next ?? "")}
                  />
                </section>
                {view && (
                  <section className="panel check-detail">
                    <div className="panel-heading">
                      <h2>Exact revision</h2>
                      <Badge state={view.check.state} />
                    </div>
                    <p className="filename">
                      {view.check.path || view.check.file_id}
                    </p>
                    <p>
                      {messages[view.check.code] ??
                        (view.check.state === "passed"
                          ? "Validation passed. These bytes remain held until you approve release."
                          : view.check.state === "released"
                            ? "Released under this intake policy. Current access and policy checks still apply."
                            : "The server keeps this revision held while its required work is incomplete.")}
                    </p>
                    {!view.current && (
                      <p className="inline-warning">
                        Access or policy changed. An administrator must review
                        this revision before further action.
                      </p>
                    )}
                    {view.accountID && (
                      <p className="help">
                        This file belongs to another account. What you do here
                        is recorded under both names, and the file stays theirs.
                      </p>
                    )}
                    <dl className="facts">
                      <dt>File revision</dt>
                      <dd>
                        <code>{view.check.file_id}</code>
                      </dd>
                      {view.accountID && (
                        <>
                          <dt>Received by account</dt>
                          <dd>
                            <code>{view.accountID}</code>
                          </dd>
                        </>
                      )}
                      <dt>Source SHA-256</dt>
                      <dd>
                        <code>{view.check.source_sha256}</code>
                      </dd>
                      <dt>Policy SHA-256</dt>
                      <dd>
                        <code>{view.check.policy_hash}</code>
                      </dd>
                      <dt>Report SHA-256</dt>
                      <dd>
                        <code>
                          {view.check.report_hash || "No passing report"}
                        </code>
                      </dd>
                      <dt>Attempts</dt>
                      <dd>{view.check.attempts} of 3</dd>
                    </dl>
                    <CheckEvidence view={view} />
                    <CheckRecovery
                      key={session.identity.actor_id + view.check.file_id}
                      view={view}
                      api={api}
                      onError={reportError}
                      onUpdated={(updated) => {
                        setView(updated);
                        setRefresh((v) => v + 1);
                      }}
                    />
                    {view.requirements?.signature && (
                      <div className="signature-box">
                        <h3>Detached signature</h3>
                        <p className="help">
                          The server verifies a public signature beside this
                          exact file using the signer selected by its intake
                          policy.
                        </p>
                        {view.signatureAttached ? (
                          <p>
                            Signature attached. Its validity is determined by
                            the required check.
                          </p>
                        ) : (
                          view.current &&
                          !view.accountID &&
                          view.check.state === "held" &&
                          view.check.attempts === 0 &&
                          allowed("write") && (
                            <>
                              <label htmlFor="signature-file">
                                Public signature file
                              </label>
                              <input
                                id="signature-file"
                                type="file"
                                accept=".sig,.asc"
                                onChange={(e) =>
                                  setSignature(e.target.files?.[0] ?? null)
                                }
                                disabled={acting}
                              />
                              <button
                                className="secondary"
                                disabled={!signature || acting}
                                onClick={() => void attachSignature()}
                              >
                                Attach signature
                              </button>
                            </>
                          )
                        )}
                      </div>
                    )}
                    <div className="actions">
                      {allowed("check_run") && allowed("read") && (
                        <button
                          className="primary"
                          disabled={
                            acting ||
                            !view.current ||
                            !["held", "failed"].includes(view.check.state) ||
                            view.check.attempts >= 3 ||
                            Boolean(
                              view.requirements?.signature &&
                              !view.signatureAttached,
                            )
                          }
                          onClick={() => void runCheck()}
                        >
                          Run required checks
                        </button>
                      )}
                      {allowed("check_release") &&
                        allowed("read") &&
                        allowed("write") && (
                          <button
                            className="secondary"
                            disabled={
                              acting ||
                              !view.current ||
                              view.check.state !== "passed"
                            }
                            onClick={() => {
                              setReleaseError("");
                              setReleaseBlocked(false);
                              setApproval(view);
                            }}
                          >
                            Review release
                          </button>
                        )}
                    </div>
                  </section>
                )}
              </>
            )}
          </>
        )}
        <footer>
          Transfers follow your server’s access and intake policy. Development
          build; complete customer journeys remain unqualified.
        </footer>
      </main>
      <dialog
        ref={dialog}
        aria-labelledby="release-title"
        onCancel={(e) => {
          if (acting) e.preventDefault();
          else setApproval(null);
        }}
      >
        <h2 id="release-title" ref={releaseTitle} tabIndex={-1}>
          Release this exact revision?
        </h2>
        {approval && (
          <>
            <p>
              Release makes these checked bytes available at{" "}
              <strong>{approval.check.path || approval.check.file_id}</strong>.
              Normal path permissions control who can retrieve them.
            </p>
            <p className="help">
              A SHA-256 digest is the file’s byte fingerprint. Changing one byte
              changes it.
            </p>
            <dl className="facts">
              <dt>Source SHA-256</dt>
              <dd>
                <code>{approval.check.source_sha256}</code>
              </dd>
              <dt>Policy SHA-256</dt>
              <dd>
                <code>{approval.check.policy_hash}</code>
              </dd>
              <dt>Report SHA-256</dt>
              <dd>
                <code>{approval.check.report_hash}</code>
              </dd>
              <dt>Expected check revision</dt>
              <dd>{approval.check.revision}</dd>
            </dl>
            <CheckEvidence view={approval} />
            {releaseError && <p role="alert">{releaseError}</p>}
            <div className="actions">
              <button
                className="primary"
                onClick={() => void release()}
                disabled={acting || releaseBlocked}
              >
                {releaseError ? "Retry reviewed release" : "Release file"}
              </button>
              <button
                className="secondary"
                onClick={() => {
                  setApproval(null);
                  dialog.current?.close();
                }}
                disabled={acting}
              >
                Cancel
              </button>
            </div>
          </>
        )}
      </dialog>
    </>
  );
}
function Pagination({
  next,
  first,
  more,
}: {
  next: string | undefined;
  first: () => void;
  more: () => void;
}) {
  return (
    <div className="pagination">
      <button className="quiet" onClick={first}>
        First page
      </button>
      <button className="secondary" disabled={!next} onClick={more}>
        Next page
      </button>
    </div>
  );
}

const root = document.getElementById("root");
// A share link's, package link's, guest invitation's, secure form's, guest
// sign-up form's or sign-up request's fragment opens its own page, with no
// sign-in.
const shareFragment = parseShareFragment(window.location.hash);
const packageFragment = parsePackageFragment(window.location.hash);
const invitationFragment = parseInvitationFragment(window.location.hash);
const formFragment = parseFormFragment(window.location.hash);
const registrationFragment = parseRegistrationFragment(window.location.hash);
const requestFragment = parseRequestFragment(window.location.hash);
const signInFragment = parseSignInFragment(window.location.hash);
// Pasting a link into a tab that already shows freightctl changes only the
// fragment, which loads nothing by itself: reload so that link's page opens.
window.addEventListener("hashchange", () => {
  const h = window.location.hash;
  if (parseShareFragment(h) || parsePackageFragment(h) || parseInvitationFragment(h) || parseFormFragment(h) || parseRegistrationFragment(h) || parseRequestFragment(h) || parseSignInFragment(h)) window.location.reload();
});
if (root)
  createRoot(root).render(
    shareFragment ? (
      <ShareRecipient fragment={shareFragment} />
    ) : packageFragment ? (
      <PackageRecipient fragment={packageFragment} />
    ) : invitationFragment ? (
      <InvitationRedeem fragment={invitationFragment} />
    ) : formFragment ? (
      <FormSubmit fragment={formFragment} />
    ) : registrationFragment ? (
      <GuestSignUp fragment={registrationFragment} />
    ) : requestFragment ? (
      <GuestSignUpRequest fragment={requestFragment} />
    ) : (
      <App signIn={signInFragment} />
    ),
  );
