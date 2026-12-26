import { operationKey, digestBytes, signupProof } from "./crypto";
import { asNotificationList, asNotificationRevoke, asNotificationStatus, type NotificationStatus, type NotificationSubscription } from "./notification-types";
import {
  auditHistorySessionStamp,
  auditHistoryAllowed,
  normalizeAuditHistory,
  validateHistoryCursor,
  asAuditHistoryPage,
} from "./audit-history-types";
import {
  normalizeActivityReport,
  asActivityReport,
  asSignedActivityReport,
  normalizeActivityReportDefinition,
  asActivityReportDefinition,
  asActivityReportDefinitionPage,
  asSavedActivityReportExport,
  normalizeActivityReportSchedule,
  asActivityReportSchedule,
  asActivityReportSchedulePage,
  asScheduledActivityReportResult,
  type ActivityReportDefinition,
  type ActivityReportSchedule,
} from "./activity-report-types";
import { asAttention } from "./attention-types";
import { asMFAEnrollment, asMFAResult, asMFAStatus, validMFACode, type MFAEnrollment, type MFAResult, type MFAStatus } from "./mfa-types";
import { asPasskeyCeremony, asPasskeyList, asPasskeyResult, validPasskeyLabel, type Passkey, type PasskeyCeremony, type PasskeyResult } from "./passkey-types";
import { asForm, asFormFileProgress, asFormIssue, asFormList, asFormResult, asFormSubmissionPage, asFormSubmissionResult, asFormWorkflowChoice, asPublicForm, asSubmission, asSubmissionReceipt, maxBrowserFormBytes, validFormFileName, validFormInput, type Form, type FormFileProgress, type FormFragment, type FormInput, type FormIssue, type FormListAnswer, type FormResult, type FormSubmissionPage, type FormSubmissionResult, type FormWorkflowChoice, type PublicForm, type Submission, type SubmissionReceipt } from "./form-types";
import { asDelegationList, asDelegationResult, asGuest, asGuestCredential, asGuestIssue, asGuestOverview, asGuestResult, validDelegationInput, validGuestInput, type GuestCredential, type GuestDelegation, type GuestDelegationInput, type GuestInput, type GuestIssue, type GuestOverview, type InvitationFragment } from "./guest-types";
import type { PathCommandInput } from "./file-manager-plan";
import { asLoginNamePage, validLoginName } from "./sftp-alias-types";
import { asSSHAccess, asSSHKeyResult } from "./ssh-key-types";
import { asAccountGroupList, asAccountGroupResult, validGroupInput, type AccountGroup, type AccountGroupInput } from "./account-group-types";
import { asConfigApplied, asConfigPlan, type ConfigApplied, type ConfigPlan } from "./partner-config-types";
import { asAccountTemplateList, asAccountTemplateResult, asTemplateAccount, validTemplateInput, type AccountTemplate, type AccountTemplateInput, type TemplateAccount } from "./account-template-types";
import { asBranding, asPublicBranding, validBrandingInput, type Branding, type BrandingInput, type PublicBranding } from "./branding-types";
import {
  asPublicRegistrationForm,
  asRegistrationApproval,
  asRegistrationClaim,
  asRegistrationFormIssue,
  asRegistrationFormResult,
  asRegistrationOverview,
  asRegistrationRequestResult,
  asRegistrationStatus,
  validRegistrationFormInput,
  validRegistrationInput,
  type PublicRegistrationForm,
  type RegistrationApproval,
  type RegistrationClaim,
  type RegistrationFormInput,
  type RegistrationFormIssue,
  type RegistrationFragment,
  type RegistrationInput,
  type RegistrationOverview,
  type RegistrationStatus,
  type RequestFragment,
} from "./guest-registration-types";
import { asPackage, asPackageAdmission, asPackageApprovalRule, asPackageApprovalRuleResult, asPackageApprovers, asPackageContents, asPackageIssue, asPackageList, asPackageResult, validPackageInput, type PackageApprovalRule, type PackageApproverList, type PackageListAnswer, type GuestPackage, type PackageAdmission, type PackageContents, type PackageFragment, type PackageInput, type PackageIssue, type PackageResult } from "./package-types";
import { asRadiusStep, asSignInMethods, radiusChallengeToken, validDirectorySignIn, validRadiusSecret, validRadiusSignIn, type RadiusStep, type SignInMethods } from "./sign-in-choices";
import { asShare, asShareAdmission, asShareIssue, asShareList, asShareResult, validMailAddress, validPasscode, validRecipient, validShareFileName, type ShareListAnswer, type Share, type ShareAdmission, type ShareFragment, type ShareInput, type ShareIssue, type ShareResult } from "./share-types";
import { asDeletionLedgerPage, asFileRetention, asOptionalRetentionPolicy, asReapplyResult, asRetentionResult, caseReferencePattern, DELETION_LEDGER_PROFILE, LEDGER_BATCH, LEDGER_PAGE, MAX_LEDGER_ENTRIES, MAX_RETENTION_SECONDS, type DeletionLedger, type DeletionLedgerPage, type FileRetention, type ReapplyResult, type RetentionPolicy, type RetentionResult } from "./retention-types";
import {
  ApiError,
  asSession,
  asUpload,
  asUploadPage,
  asUploadResult,
  asEntry,
  asEntryPage,
  asCheckPage,
  asCheckView,
  object,
  uuid,
  type Entry,
  type Session,
  type Upload,
  type UploadResult,
  type CheckView,
  type RecoveryDecision,
} from "./types";
import { asFileRevisionHistory, type FileRevisionHistory } from "./file-revisions-types";

export class Api {
  session: Session | null = null;
  async saveActivityReportDefinition(input: unknown, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const original = auditHistorySessionStamp(session), identity = { ...session.identity, permissions: [...session.identity.permissions] };
    const current = () => {
      if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity)) throw new ApiError("permission_denied", 403);
    };
    current();
    const pinned = normalizeActivityReportDefinition(input);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/definitions`,
      { method: "POST", body: JSON.stringify(pinned), ...(signal ? { signal } : {}) },
      (value) => { current(); return asActivityReportDefinition(value, identity); },
    );
    current();
    if (result.request_key !== pinned.request_key || result.name !== pinned.name ||
      result.kinds.join("\0") !== pinned.kinds.join("\0") || result.window_seconds !== pinned.window_seconds ||
      result.actor_id !== pinned.actor_id || result.resource_id !== pinned.resource_id) throw new ApiError("invalid_server_response", 502);
    return result;
  }
  async activityReportDefinitions(after = "", signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const original = auditHistorySessionStamp(session), identity = { ...session.identity, permissions: [...session.identity.permissions] };
    const current = () => {
      if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity)) throw new ApiError("permission_denied", 403);
    };
    current();
    if (after && !uuid(after)) throw new ApiError("invalid_activity_report_page", 400);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/definitions?limit=20${after ? `&after=${after}` : ""}`,
      { method: "GET", ...(signal ? { signal } : {}) },
      (value) => { current(); return asActivityReportDefinitionPage(value, identity); },
    );
    current();
    if (after && result.definitions.some((d) => d.id <= after)) throw new ApiError("invalid_server_response", 502);
    return result;
  }
  async exportActivityReportDefinition(definition: ActivityReportDefinition, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const original = auditHistorySessionStamp(session), identity = { ...session.identity, permissions: [...session.identity.permissions] };
    const current = () => {
      if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity) || identity.actor_id !== definition.creator_actor_id) throw new ApiError("permission_denied", 403);
    };
    current();
    if (!uuid(definition.id)) throw new ApiError("invalid_activity_report_definition", 400);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/definitions/${definition.id}/export`,
      { method: "POST", ...(signal ? { signal } : {}) },
      (value) => { current(); return asSavedActivityReportExport(value, identity, definition); },
      30000, 24 << 20,
    );
    current();
    return result;
  }
  async attention(horizonSeconds: number, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    if (!Number.isSafeInteger(horizonSeconds) || horizonSeconds < 3600 || horizonSeconds > 90 * 86400) throw new ApiError("invalid_attention_horizon", 400);
    const original = auditHistorySessionStamp(session), identity = session.identity;
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/attention?horizon_seconds=${horizonSeconds}`,
      { method: "GET", ...(signal ? { signal } : {}) },
      (value) => {
        if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
        return asAttention(value, horizonSeconds);
      },
    );
    if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
    return result;
  }
  // Retention keys are derived from the caller and the command's meaning, so
  // a repeated click replays the stored result instead of acting twice, and
  // a different meaning gets a different key.
  // Two-step sign-in for the signed-in account, and an administrator's view
  // and reset for another. Codes travel only in request bodies, never URLs.
  private mfaKey(kind: string, meaning: unknown[]): string {
    if (!this.session) throw new ApiError("unauthorized", 401);
    const who = this.session.identity;
    return `browser-mfa-${kind}-` + digestBytes(new TextEncoder().encode(JSON.stringify([who.tenant_id, who.partner_id, who.actor_id, ...meaning])));
  }
  private mfaAccount(account: string): string {
    if (!uuid(account)) throw new ApiError("invalid_mfa_command", 400);
    return account;
  }
  async mfaStatus(account = "", signal?: AbortSignal): Promise<MFAStatus> {
    const self = this.session?.identity.actor_id ?? "";
    const path = account === "" ? `${this.prefix}/mfa` : `${this.prefix}/accounts/${this.mfaAccount(account)}/mfa`;
    return this.request(path, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asMFAStatus(v, account || self));
  }
  async beginMFAEnrollment(): Promise<MFAEnrollment> {
    const self = this.session?.identity.actor_id ?? "";
    return this.request(`${this.prefix}/mfa/enrollment`, { method: "POST", headers: { "Idempotency-Key": "browser-mfa-enroll-" + operationKey() } }, (v) => asMFAEnrollment(v, self));
  }
  async confirmMFAEnrollment(enrollment: string, code: string): Promise<MFAResult> {
    if (!uuid(enrollment) || !validMFACode(code, false)) throw new ApiError("invalid_mfa_code", 400);
    const self = this.session?.identity.actor_id ?? "";
    return this.request(`${this.prefix}/mfa/confirmation`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.mfaKey("confirm", [enrollment]) },
      body: JSON.stringify({ code }),
    }, (v) => asMFAResult(v, self, "active"));
  }
  async disableMFA(code: string): Promise<MFAResult> {
    if (code !== "" && !validMFACode(code, true)) throw new ApiError("invalid_mfa_code", 400);
    const self = this.session?.identity.actor_id ?? "";
    return this.request(`${this.prefix}/mfa/disable`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "browser-mfa-disable-" + operationKey() },
      body: JSON.stringify({ code }),
    }, (v) => asMFAResult(v, self, "disabled"));
  }
  // Passkeys: listed and managed from a session that passed two-step
  // sign-in. Adding is two calls around the browser's own prompt: a
  // challenge, then the device's answer to it.
  async passkeys(signal?: AbortSignal): Promise<Passkey[]> {
    return this.request(`${this.prefix}/mfa/passkeys`, { method: "GET", ...(signal ? { signal } : {}) }, asPasskeyList);
  }
  async beginPasskeyRegistration(): Promise<PasskeyCeremony> {
    const self = this.session?.identity.actor_id ?? "";
    return this.request(`${this.prefix}/mfa/passkeys/registration`, { method: "POST" }, (v) => asPasskeyCeremony(v, true, self));
  }
  async addPasskey(label: string, answer: { client_data_json: string; attestation_object: string }): Promise<PasskeyResult> {
    if (!validPasskeyLabel(label)) throw new ApiError("invalid_passkey_label", 400);
    return this.request(`${this.prefix}/mfa/passkeys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.mfaKey("passkey-add", [label, answer.client_data_json]) },
      body: JSON.stringify({ label, client_data_json: answer.client_data_json, attestation_object: answer.attestation_object }),
    }, (v) => asPasskeyResult(v, "active"));
  }
  async removePasskey(id: string): Promise<PasskeyResult> {
    if (!uuid(id)) throw new ApiError("invalid_passkey_command", 400);
    return this.request(`${this.prefix}/mfa/passkeys/${id}`, { method: "DELETE", headers: { "Idempotency-Key": this.mfaKey("passkey-remove", [id]) } }, (v) => asPasskeyResult(v, "removed"));
  }
  // A root account manager's view of another account's passkeys, and the
  // removal of one lost key; the rest of that person's second step stays.
  async accountPasskeys(account: string, signal?: AbortSignal): Promise<Passkey[]> {
    const id = this.mfaAccount(account);
    return this.request(`${this.prefix}/accounts/${id}/mfa/passkeys`, { method: "GET", ...(signal ? { signal } : {}) }, asPasskeyList);
  }
  async removeAccountPasskey(account: string, passkey: string): Promise<PasskeyResult> {
    const id = this.mfaAccount(account);
    if (!uuid(passkey)) throw new ApiError("invalid_passkey_command", 400);
    return this.request(`${this.prefix}/accounts/${id}/mfa/passkeys/${passkey}`, { method: "DELETE", headers: { "Idempotency-Key": this.mfaKey("passkey-remove-account", [id, passkey]) } }, (v) => asPasskeyResult(v, "removed"));
  }
  async resetMFA(account: string, revision: number): Promise<MFAResult> {
    const id = this.mfaAccount(account);
    return this.request(`${this.prefix}/accounts/${id}/mfa/reset`, { method: "POST", headers: { "Idempotency-Key": this.mfaKey("reset", [id, revision]) } }, (v) => asMFAResult(v, id, "disabled"));
  }
  // Share links. A create key is derived from the caller, the exact input
  // and a per-form nonce, so a double click replays instead of issuing two
  // links, while a deliberate second link for the same file gets a new key.
  private shareKey(kind: string, meaning: unknown[]): string {
    if (!this.session) throw new ApiError("unauthorized", 401);
    const who = this.session.identity;
    return `browser-share-${kind}-` + digestBytes(new TextEncoder().encode(JSON.stringify([who.tenant_id, who.partner_id, who.actor_id, ...meaning])));
  }
  async createShare(input: ShareInput, nonce: string): Promise<ShareIssue> {
    if (!uuid(input.file_id) || !validShareFileName(input.file_name) || !validRecipient(input.recipient) || !Number.isSafeInteger(input.max_downloads) || input.max_downloads < 1 || input.max_downloads > 20
      || !Number.isSafeInteger(input.expires_in_seconds) || input.expires_in_seconds < 300 || input.expires_in_seconds > 30 * 86400
      || (input.mail_to !== undefined && !validMailAddress(input.mail_to))) throw new ApiError("invalid_share_command", 400);
    const body: ShareInput = { file_id: input.file_id, file_name: input.file_name, recipient: input.recipient, expires_in_seconds: input.expires_in_seconds, max_downloads: input.max_downloads,
      ...(input.mail_to !== undefined ? { mail_to: input.mail_to } : {}) };
    return this.request(`${this.prefix}/shares`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("create", [body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => asShareIssue(v, body));
  }
  // File-published notifications: read and revoke only; registering a
  // destination is an operator action (CLI or HTTPS).
  async notificationSubscriptions(signal?: AbortSignal): Promise<NotificationSubscription[]> {
    return this.request(`${this.prefix}/notification-subscriptions`, { method: "GET", ...(signal ? { signal } : {}) }, asNotificationList);
  }
  async notificationStatus(id: string, signal?: AbortSignal): Promise<NotificationStatus> {
    if (!uuid(id)) throw new ApiError("invalid_notification_subscription", 400);
    return this.request(`${this.prefix}/notification-subscriptions/${id}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asNotificationStatus(v, id));
  }
  async revokeNotificationSubscription(id: string): Promise<{ subscription_id: string; state: "revoked" }> {
    if (!uuid(id)) throw new ApiError("invalid_notification_subscription", 400);
    return this.request(`${this.prefix}/notification-subscriptions/${id}/revoke`, { method: "POST" }, (v) => asNotificationRevoke(v, id));
  }
  async shares(signal?: AbortSignal): Promise<ShareListAnswer> {
    return this.request(`${this.prefix}/shares`, { method: "GET", ...(signal ? { signal } : {}) }, asShareList);
  }
  async shareStatus(id: string, signal?: AbortSignal): Promise<Share> {
    if (!uuid(id)) throw new ApiError("invalid_share_command", 400);
    return this.request(`${this.prefix}/shares/${id}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asShare(v, id));
  }
  async recallShare(id: string, revision: number): Promise<ShareResult> {
    if (!uuid(id)) throw new ApiError("invalid_share_command", 400);
    return this.request(`${this.prefix}/shares/${id}/recall`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("recall", [id, revision]) } }, (v) => asShareResult(v, id));
  }
  // Recipient side: no session. The link secret and passcode go only in the
  // request body; the answer is a 60-second ticket for a native download.
  async admitShare(f: ShareFragment, passcode: string): Promise<ShareAdmission> {
    if (!validPasscode(passcode)) throw new ApiError("invalid_share_passcode", 400);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/${f.share}/retrievals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret, passcode }),
    }, (v) => asShareAdmission(v, f));
  }
  // Guest packages: the sender proposes, a named approver decides on the
  // exact manifest, the sender may recall. Keys are derived like share keys.
  async createPackage(input: PackageInput, nonce: string): Promise<PackageIssue> {
    if (!validPackageInput(input)) throw new ApiError("invalid_package_command", 400);
    const body = { recipient: input.recipient, reviewer_id: input.reviewer_id, ...(input.second_reviewer_id !== undefined ? { second_reviewer_id: input.second_reviewer_id } : {}),
      expires_in_seconds: input.expires_in_seconds, max_downloads: input.max_downloads, files: input.files.map((f) => ({ file_id: f.file_id, file_name: f.file_name })),
      ...(input.mail_to !== undefined ? { mail_to: input.mail_to } : {}) };
    return this.request(`${this.prefix}/packages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("package-create", [body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => asPackageIssue(v, body));
  }
  async packageApprovers(signal?: AbortSignal): Promise<PackageApproverList> {
    const self = this.session?.identity.actor_id ?? "";
    return this.request(`${this.prefix}/packages/approvers`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asPackageApprovers(v, self));
  }
  // The partner's package approval rule: read by anyone, changed by an
  // account manager naming the revision they read.
  async packageApprovalRule(signal?: AbortSignal): Promise<PackageApprovalRule> {
    return this.request(`${this.prefix}/packages/approval-rule`, { method: "GET", ...(signal ? { signal } : {}) }, asPackageApprovalRule);
  }
  async setPackageApprovalRule(expected: number, approvers: 1 | 2): Promise<{ rule: PackageApprovalRule; replayed: boolean }> {
    if (!Number.isSafeInteger(expected) || expected < 0 || (approvers !== 1 && approvers !== 2)) throw new ApiError("invalid_package_approval_rule", 400);
    return this.request(`${this.prefix}/packages/approval-rule`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("package-approval-rule", [expected, approvers]) },
      body: JSON.stringify({ expected_revision: expected, approvers }),
    }, (v) => asPackageApprovalRuleResult(v, expected, approvers));
  }
  async packages(signal?: AbortSignal): Promise<PackageListAnswer> {
    return this.request(`${this.prefix}/packages`, { method: "GET", ...(signal ? { signal } : {}) }, asPackageList);
  }
  async packageStatus(id: string, signal?: AbortSignal): Promise<GuestPackage> {
    if (!uuid(id)) throw new ApiError("invalid_package_command", 400);
    return this.request(`${this.prefix}/packages/${id}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asPackage(v, id));
  }
  async decidePackage(id: string, approve: boolean, manifest: string): Promise<PackageResult> {
    if (!uuid(id) || !/^[0-9a-f]{64}$/.test(manifest)) throw new ApiError("invalid_package_command", 400);
    const action = approve ? "approve" : "reject";
    return this.request(`${this.prefix}/packages/${id}/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("package-" + action, [id, manifest]) },
      body: JSON.stringify({ manifest_sha256: manifest }),
    }, (v) => asPackageResult(v, id));
  }
  async recallPackage(id: string, revision: number): Promise<PackageResult> {
    if (!uuid(id)) throw new ApiError("invalid_package_command", 400);
    return this.request(`${this.prefix}/packages/${id}/recall`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("package-recall", [id, revision]) } }, (v) => asPackageResult(v, id));
  }
  // Recipient side: no session. The secret and passcode go only in bodies.
  async packageContents(f: PackageFragment, passcode: string): Promise<PackageContents> {
    if (!validPasscode(passcode)) throw new ApiError("invalid_share_passcode", 400);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/packages/${f.package}/contents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret, passcode }),
    }, asPackageContents);
  }
  async admitPackageMember(f: PackageFragment, passcode: string, member: number): Promise<PackageAdmission> {
    if (!validPasscode(passcode) || !Number.isSafeInteger(member) || member < 1 || member > 32) throw new ApiError("invalid_share_passcode", 400);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/packages/${f.package}/retrievals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret, passcode, member }),
    }, (v) => asPackageAdmission(v, f, member));
  }
  // Guest accounts. An account manager delegates folders to an inviter; the
  // inviter invites, recovers and revokes guests inside them. Keys are
  // derived like share keys, so a double click replays instead of repeating.
  async guests(signal?: AbortSignal): Promise<GuestOverview> {
    return this.request(`${this.prefix}/guests`, { method: "GET", ...(signal ? { signal } : {}) }, asGuestOverview);
  }
  async inviteGuest(input: GuestInput, nonce: string): Promise<GuestIssue> {
    if (!validGuestInput(input) || (input.mail_to !== undefined && !validMailAddress(input.mail_to))) throw new ApiError("invalid_guest_command", 400);
    const body = { label: input.label, namespace_root: input.namespace_root, permissions: input.permissions, expires_in_seconds: input.expires_in_seconds, invitation_expires_in_seconds: input.invitation_expires_in_seconds,
      ...(input.mail_to !== undefined ? { mail_to: input.mail_to } : {}) };
    return this.request(`${this.prefix}/guests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-invite", [body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => {
      const issue = asGuestIssue(v);
      if (input.mail_to === undefined ? issue.invitation.mail !== undefined : issue.invitation.mail?.address !== input.mail_to) throw new ApiError("invalid_server_response", 502);
      return issue;
    });
  }
  async guestStatus(id: string, signal?: AbortSignal) {
    if (!uuid(id)) throw new ApiError("invalid_guest_command", 400);
    return this.request(`${this.prefix}/guests/${id}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asGuest(v, id));
  }
  // mailTo has freightctl email the recovery invitation's link; it is part
  // of the request and its key, and the answer must show exactly that email.
  async recoverGuest(id: string, revision: number, invitationSeconds: number, nonce: string, mailTo?: string): Promise<GuestIssue> {
    if (!uuid(id) || !Number.isSafeInteger(invitationSeconds) || invitationSeconds < 300 || invitationSeconds > 7 * 86400 || (mailTo !== undefined && !validMailAddress(mailTo)))
      throw new ApiError("invalid_guest_command", 400);
    const body = { invitation_expires_in_seconds: invitationSeconds, ...(mailTo !== undefined ? { mail_to: mailTo } : {}) };
    return this.request(`${this.prefix}/guests/${id}/recover`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-recover", [id, revision, body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => {
      const issue = asGuestIssue(v, id);
      if (mailTo === undefined ? issue.invitation.mail !== undefined : issue.invitation.mail?.address !== mailTo) throw new ApiError("invalid_server_response", 502);
      return issue;
    });
  }
  async reinviteGuest(id: string, revision: number, invitationSeconds: number, nonce: string, mailTo?: string): Promise<GuestIssue> {
    if (!uuid(id) || !Number.isSafeInteger(invitationSeconds) || invitationSeconds < 300 || invitationSeconds > 7 * 86400 || (mailTo !== undefined && !validMailAddress(mailTo)))
      throw new ApiError("invalid_guest_command", 400);
    const body = { invitation_expires_in_seconds: invitationSeconds, ...(mailTo !== undefined ? { mail_to: mailTo } : {}) };
    return this.request(`${this.prefix}/guests/${id}/reinvite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-reinvite", [id, revision, body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => {
      const issue = asGuestIssue(v, id);
      if (issue.invitation.purpose !== "invite" || (mailTo === undefined ? issue.invitation.mail !== undefined : issue.invitation.mail?.address !== mailTo)) throw new ApiError("invalid_server_response", 502);
      return issue;
    });
  }
  async revokeGuest(id: string, revision: number) {
    if (!uuid(id)) throw new ApiError("invalid_guest_command", 400);
    return this.request(`${this.prefix}/guests/${id}/revoke`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("guest-revoke", [id, revision]) } }, (v) => asGuestResult(v, id));
  }
  async guestDelegations(signal?: AbortSignal): Promise<GuestDelegation[]> {
    return this.request(`${this.prefix}/guest-delegations`, { method: "GET", ...(signal ? { signal } : {}) }, asDelegationList);
  }
  async setGuestDelegation(input: GuestDelegationInput, revision: number) {
    if (!validDelegationInput(input)) throw new ApiError("invalid_guest_command", 400);
    const body = { inviter_id: input.inviter_id, folders: input.folders, permissions: input.permissions, max_days: input.max_days, max_guests: input.max_guests };
    return this.request(`${this.prefix}/guest-delegations`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-delegate", [body, revision]) },
      body: JSON.stringify(body),
    }, (v) => asDelegationResult(v, body.inviter_id));
  }
  async withdrawGuestDelegation(inviter: string, revision: number) {
    if (!uuid(inviter)) throw new ApiError("invalid_guest_command", 400);
    return this.request(`${this.prefix}/guest-delegations/${inviter}/withdraw`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("guest-withdraw", [inviter, revision]) } }, (v) => asDelegationResult(v, inviter));
  }
  // Guest side: no session. The link secret and passcode go only in the body;
  // the answer is the guest's own credential, shown once.
  async redeemInvitation(f: InvitationFragment, passcode: string): Promise<GuestCredential> {
    if (!validPasscode(passcode)) throw new ApiError("invalid_share_passcode", 400);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/invitations/${f.invitation}/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret, passcode }),
    }, (v) => asGuestCredential(v, f));
  }
  // Account templates (account managers only).
  async accountTemplates(signal?: AbortSignal): Promise<AccountTemplate[]> {
    return this.request(`${this.prefix}/account-templates`, { method: "GET", ...(signal ? { signal } : {}) }, asAccountTemplateList);
  }
  async saveAccountTemplate(operation: "create" | "update" | "retire", id: string, expectedRevision: number, template: AccountTemplateInput | null) {
    if (!uuid(id) || (template !== null && !validTemplateInput(template))) throw new ApiError("invalid_account_template", 400);
    const body: Record<string, unknown> = { operation, id, expected_revision: expectedRevision };
    if (template) {
      const { group_id, ...rest } = template;
      body.template = { ...rest, permissions: [...template.permissions].sort(), ...(group_id ? { group_id } : {}) };
    }
    return this.request(`${this.prefix}/account-templates`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }, (v) => asAccountTemplateResult(v, id));
  }
  // The new account's credential is made in this browser; only its digest
  // is sent. The key makes a retry return the same account.
  async createAccountFromTemplate(template: AccountTemplate, accountID: string, label: string, credentialSHA256: string, key: string): Promise<TemplateAccount> {
    if (!uuid(template.id) || !uuid(accountID) || !/^[0-9a-f]{64}$/.test(credentialSHA256) || !/^[A-Za-z0-9._:-]{1,128}$/.test(key)) throw new ApiError("invalid_account_template", 400);
    return this.request(`${this.prefix}/account-templates/${template.id}/accounts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": key },
      body: JSON.stringify({ template_revision: template.revision, id: accountID, label, credential_sha256: credentialSHA256 }),
    }, (v) => asTemplateAccount(v, accountID, template.id));
  }
  // Partner branding. Saving names the revision it replaces, so a lost
  // reply's retry is refused instead of applied twice.
  async branding(signal?: AbortSignal): Promise<Branding> {
    return this.request(`${this.prefix}/branding`, { method: "GET", ...(signal ? { signal } : {}) }, asBranding);
  }
  async setBranding(input: BrandingInput, expectedRevision: number, logo: { base64: string } | "keep" | "remove"): Promise<Branding> {
    if (!validBrandingInput(input) || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0) throw new ApiError("invalid_branding", 400);
    const body: Record<string, unknown> = { expected_revision: expectedRevision, display_name: input.display_name, accent: input.accent, message: input.message, keep_logo: logo === "keep" };
    if (typeof logo === "object") body.logo_png_base64 = logo.base64;
    return this.request(`${this.prefix}/branding`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }, asBranding);
  }
  // Any link page: the partner's sign, with no session.
  async publicBranding(tenant: string, partner: string, signal?: AbortSignal): Promise<PublicBranding> {
    if (!uuid(tenant) || !uuid(partner)) throw new ApiError("branding_not_set", 404);
    return this.request(`/v1/shared/${tenant}/${partner}/branding`, { method: "GET", ...(signal ? { signal } : {}) }, asPublicBranding);
  }
  // Guest sign-up, inviter and account manager side. Keys come from the
  // caller, the exact input and a nonce, so a double click replays.
  async guestRegistrations(signal?: AbortSignal): Promise<RegistrationOverview> {
    return this.request(`${this.prefix}/guest-registrations`, { method: "GET", ...(signal ? { signal } : {}) }, asRegistrationOverview);
  }
  async publishGuestRegistrationForm(input: RegistrationFormInput, nonce: string): Promise<RegistrationFormIssue> {
    if (!validRegistrationFormInput(input)) throw new ApiError("invalid_registration", 400);
    const body = { label: input.label, namespace_root: input.namespace_root, permissions: input.permissions, guest_expires_in_seconds: input.guest_expires_in_seconds,
      expires_in_seconds: input.expires_in_seconds, max_requests: input.max_requests };
    return this.request(`${this.prefix}/guest-registration-forms`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-registration-publish", [body, nonce]) },
      body: JSON.stringify(body),
    }, asRegistrationFormIssue);
  }
  async closeGuestRegistrationForm(id: string, revision: number) {
    if (!uuid(id)) throw new ApiError("invalid_registration", 400);
    return this.request(`${this.prefix}/guest-registration-forms/${id}/close`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("guest-registration-close", [id, revision]) } },
      (v) => asRegistrationFormResult(v, id));
  }
  // mailPasscode has freightctl email the passcode to the address the person
  // gave; the answer must show exactly that email, or none without it.
  async approveGuestRegistration(id: string, revision: number, invitationSeconds: number, mailPasscode = false): Promise<RegistrationApproval> {
    if (!uuid(id) || !Number.isSafeInteger(invitationSeconds) || invitationSeconds < 300 || invitationSeconds > 7 * 86400) throw new ApiError("invalid_registration", 400);
    const body = { invitation_expires_in_seconds: invitationSeconds, ...(mailPasscode ? { mail_passcode: true } : {}) };
    return this.request(`${this.prefix}/guest-registration-requests/${id}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("guest-registration-approve", [id, revision, body]) },
      body: JSON.stringify(body),
    }, (v) => {
      const a = asRegistrationApproval(v, id);
      if (mailPasscode ? a.invitation.mail?.address !== a.request.email : a.invitation.mail !== undefined) throw new ApiError("invalid_server_response", 502);
      return a;
    });
  }
  async declineGuestRegistration(id: string, revision: number) {
    if (!uuid(id)) throw new ApiError("invalid_registration", 400);
    return this.request(`${this.prefix}/guest-registration-requests/${id}/decline`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("guest-registration-decline", [id, revision]) } },
      (v) => asRegistrationRequestResult(v, id));
  }
  // Guest sign-up, the asking person's side: no session. The form's link
  // secret or the request's claim goes only in the body.
  async viewGuestRegistration(f: RegistrationFragment, signal?: AbortSignal): Promise<PublicRegistrationForm> {
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/registration-forms/${f.form}/view`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret }),
      ...(signal ? { signal } : {}),
    }, (v) => asPublicRegistrationForm(v, f.form));
  }
  async submitGuestRegistration(f: RegistrationFragment, key: string, input: RegistrationInput, bits = 16): Promise<RegistrationClaim> {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(key) || !validRegistrationInput(input)) throw new ApiError("invalid_registration", 400);
    // The proof of work binds this exact request; a retry with the same key
    // and contents in the same window sends the same proof.
    const send = async (difficulty: number) => {
      const proof = await signupProof(f.form, key, input, Date.now(), difficulty);
      return this.request(`/v1/shared/${f.tenant}/${f.partner}/registration-forms/${f.form}/requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ secret: f.secret, key, name: input.name, email: input.email, organization: input.organization, message: input.message, ...proof }),
      }, (v) => asRegistrationClaim(v, f.form));
    };
    try {
      return await send(bits);
    } catch (e) {
      // The form asks for more work now (it is busy): read its current
      // difficulty and solve once more. A second refusal is shown.
      if (!(e instanceof ApiError) || e.code !== "registration_proof_too_weak") throw e;
      const current = await this.viewGuestRegistration(f);
      return send(Math.max(current.proof_bits, bits + 1));
    }
  }
  async guestRegistrationStatus(f: RequestFragment, signal?: AbortSignal): Promise<RegistrationStatus> {
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/registration-requests/${f.request}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claim: f.claim }),
      ...(signal ? { signal } : {}),
    }, (v) => asRegistrationStatus(v, f.request));
  }
  // Secure forms, owner side. Keys come from the caller, the exact input and
  // a per-form nonce, so a double click replays instead of publishing twice.
  async forms(signal?: AbortSignal): Promise<FormListAnswer> {
    return this.request(`${this.prefix}/forms`, { method: "GET", ...(signal ? { signal } : {}) }, asFormList);
  }
  async publishForm(input: FormInput, nonce: string): Promise<FormIssue> {
    if (!validFormInput(input)) throw new ApiError("invalid_form_command", 400);
    const body = { title: input.title, instructions: input.instructions, fields: input.fields, inbox: input.inbox, max_bytes: input.max_bytes, extensions: input.extensions,
      workflow: input.workflow, max_submissions: input.max_submissions, expires_in_seconds: input.expires_in_seconds,
      ...(input.passcode_required === true ? { passcode_required: true } : {}),
      ...(input.mail_to !== undefined ? { mail_to: input.mail_to } : {}) };
    return this.request(`${this.prefix}/forms`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.shareKey("form-publish", [body, nonce]) },
      body: JSON.stringify(body),
    }, (v) => asFormIssue(v, input));
  }
  async formStatus(id: string, signal?: AbortSignal): Promise<Form> {
    if (!uuid(id)) throw new ApiError("invalid_form_command", 400);
    return this.request(`${this.prefix}/forms/${id}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asForm(v, id));
  }
  async closeForm(id: string, revision: number): Promise<FormResult> {
    if (!uuid(id)) throw new ApiError("invalid_form_command", 400);
    return this.request(`${this.prefix}/forms/${id}/close`, { method: "POST", headers: { "Idempotency-Key": this.shareKey("form-close", [id, revision]) } }, (v) => asFormResult(v, id));
  }
  async formSubmissions(id: string, after = 0, signal?: AbortSignal): Promise<FormSubmissionPage> {
    if (!uuid(id) || !Number.isSafeInteger(after) || after < 0) throw new ApiError("invalid_form_command", 400);
    return this.request(`${this.prefix}/forms/${id}/submissions?after=${after}&limit=100`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asFormSubmissionPage(v, id, after), 30000, 4194304);
  }
  formExportPath(id: string): string {
    if (!uuid(id)) throw new ApiError("invalid_form_command", 400);
    return `${this.prefix}/forms/${id}/submissions/export`;
  }
  async startFormSubmission(id: string, submission: string): Promise<Submission> {
    if (!uuid(id) || !uuid(submission)) throw new ApiError("invalid_form_command", 400);
    return this.request(`${this.prefix}/forms/${id}/submissions/${submission}/start`, { method: "POST" }, (v) => {
      const s = asSubmission(v, id);
      if (s.id !== submission) throw new ApiError("invalid_server_response", 502);
      return s;
    });
  }
  async formWorkflow(workflowID: string, version: number, signal?: AbortSignal): Promise<FormWorkflowChoice> {
    if (!uuid(workflowID) || !Number.isSafeInteger(version) || version < 1) throw new ApiError("invalid_form_command", 400);
    return this.request(`${this.prefix}/workflows/${workflowID}/${version}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asFormWorkflowChoice(v, { id: workflowID, version }));
  }
  // Submitter side: no session. The link secret goes only in the body or a
  // header, never the URL path or query.
  async viewForm(f: FormFragment, signal?: AbortSignal): Promise<PublicForm> {
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/forms/${f.form}/view`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret }),
      ...(signal ? { signal } : {}),
    }, (v) => asPublicForm(v, f.form));
  }
  async submitForm(f: FormFragment, key: string, answers: Record<string, string | boolean>, file: { file_name: string; file_size: number; file_sha256: string }, extensions: readonly string[], passcode?: string): Promise<SubmissionReceipt> {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(key) || !validFormFileName(file.file_name, extensions) || !/^[0-9a-f]{64}$/.test(file.file_sha256)) throw new ApiError("form_file_invalid", 400);
    // The passcode travels only in the body, like the link secret.
    if (passcode !== undefined && !validPasscode(passcode)) throw new ApiError("form_passcode_rejected", 401);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/forms/${f.form}/submissions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: f.secret, key, answers, ...file, ...(passcode !== undefined ? { passcode } : {}) }),
    }, (v) => asSubmissionReceipt(v, file));
  }
  // The browser streams the File itself as the request body; it is never
  // read into script memory. The server checks the exact length and SHA-256.
  async uploadFormFile(f: FormFragment, receipt: SubmissionReceipt, file: File, signal?: AbortSignal): Promise<FormSubmissionResult> {
    if (file.size !== receipt.file_size || file.size > maxBrowserFormBytes) throw new ApiError("form_file_invalid", 400);
    return this.request(`/v1/shared/${f.tenant}/${f.partner}/forms/${f.form}/submissions/${receipt.id}/file`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream", "X-Freightctl-Form-Secret": f.secret },
      body: file,
      ...(signal ? { signal } : {}),
    }, (v) => asFormSubmissionResult(v, receipt), Math.min(3600000, 120000 + Math.ceil(file.size / 1000)));
  }
  // The same file in pieces: how far it came, one more piece, and the end.
  private formFilePath = (f: FormFragment, receipt: SubmissionReceipt) => `/v1/shared/${f.tenant}/${f.partner}/forms/${f.form}/submissions/${receipt.id}/file`;
  formFileProgress(f: FormFragment, receipt: SubmissionReceipt, signal?: AbortSignal): Promise<FormFileProgress> {
    return this.request(this.formFilePath(f, receipt), {
      method: "GET",
      headers: { "X-Freightctl-Form-Secret": f.secret },
      ...(signal ? { signal } : {}),
    }, (v) => asFormFileProgress(v, receipt));
  }
  appendFormFile(f: FormFragment, receipt: SubmissionReceipt, offset: number, data: Uint8Array, signal?: AbortSignal): Promise<FormFileProgress> {
    return this.request(this.formFilePath(f, receipt), {
      method: "PATCH",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Freightctl-Form-Secret": f.secret,
        "Upload-Offset": String(offset),
        "X-Content-SHA256": digestBytes(data),
      },
      body: data as BodyInit,
      ...(signal ? { signal } : {}),
    }, (v) => asFormFileProgress(v, receipt), 120000);
  }
  completeFormFile(f: FormFragment, receipt: SubmissionReceipt, signal?: AbortSignal): Promise<FormSubmissionResult> {
    return this.request(this.formFilePath(f, receipt) + "/complete", {
      method: "POST",
      headers: { "X-Freightctl-Form-Secret": f.secret },
      ...(signal ? { signal } : {}),
    }, (v) => asFormSubmissionResult(v, receipt), 120000);
  }
  private retentionKey(kind: string, meaning: unknown[]): string {
    if (!this.session) throw new ApiError("unauthorized", 401);
    const who = this.session.identity;
    return `browser-retention-${kind}-` + digestBytes(new TextEncoder().encode(JSON.stringify([who.tenant_id, who.partner_id, who.actor_id, ...meaning])));
  }
  private retentionFile(file: string): string {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(file)) throw new ApiError("invalid_retention_command", 400);
    return file;
  }
  async retentionPolicy(signal?: AbortSignal): Promise<RetentionPolicy | null> {
    return this.request(`${this.prefix}/retention/policy`, { method: "GET", ...(signal ? { signal } : {}) }, asOptionalRetentionPolicy);
  }
  async setRetentionPolicy(expectedRevision: number, minimumSeconds: number, expireAfterSeconds: number | null, expireRefusedAfterSeconds: number | null = null): Promise<RetentionResult> {
    const valid = (n: number) => Number.isSafeInteger(n) && n >= 0 && n <= MAX_RETENTION_SECONDS;
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || !valid(minimumSeconds) ||
      (expireAfterSeconds !== null && (!valid(expireAfterSeconds) || expireAfterSeconds < 3600 || expireAfterSeconds < minimumSeconds)) ||
      (expireRefusedAfterSeconds !== null && (!valid(expireRefusedAfterSeconds) || expireRefusedAfterSeconds < 3600 || expireRefusedAfterSeconds < minimumSeconds || (expireAfterSeconds !== null && expireRefusedAfterSeconds > expireAfterSeconds))))
      throw new ApiError("invalid_retention_command", 400);
    const body = { expected_revision: expectedRevision, minimum_seconds: minimumSeconds, expire_after_seconds: expireAfterSeconds, ...(expireRefusedAfterSeconds === null ? {} : { expire_refused_after_seconds: expireRefusedAfterSeconds }) };
    return this.request(`${this.prefix}/retention/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.retentionKey("policy", [expectedRevision, minimumSeconds, expireAfterSeconds, ...(expireRefusedAfterSeconds === null ? [] : [expireRefusedAfterSeconds])]) },
      body: JSON.stringify(body),
    }, (v) => asRetentionResult(v, "policy"));
  }
  async fileRetention(file: string, signal?: AbortSignal): Promise<FileRetention> {
    const id = this.retentionFile(file);
    return this.request(`${this.prefix}/files/${id}/retention`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asFileRetention(v, id));
  }
  async placeLegalHold(file: string, caseReference: string): Promise<RetentionResult> {
    const id = this.retentionFile(file);
    if (!caseReferencePattern.test(caseReference)) throw new ApiError("invalid_retention_command", 400);
    return this.request(`${this.prefix}/files/${id}/legal-holds`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.retentionKey("hold", [id, caseReference]) },
      body: JSON.stringify({ case_reference: caseReference }),
    }, (v) => asRetentionResult(v, "hold", id));
  }
  async releaseLegalHold(file: string, hold: string): Promise<RetentionResult> {
    const id = this.retentionFile(file), holdID = this.retentionFile(hold);
    return this.request(`${this.prefix}/legal-holds/${holdID}/release`, {
      method: "POST",
      headers: { "Idempotency-Key": this.retentionKey("release", [holdID]) },
    }, (v) => asRetentionResult(v, "hold", id));
  }
  async deleteFileBytes(file: string): Promise<RetentionResult> {
    const id = this.retentionFile(file);
    return this.request(`${this.prefix}/files/${id}/deletion`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": this.retentionKey("delete", [id]) },
      body: JSON.stringify({ reason: "operator" }),
    }, (v) => asRetentionResult(v, "deletion", id), 120000);
  }
  async deletionLedgerPage(after: string, limit: number, signal?: AbortSignal): Promise<DeletionLedgerPage> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > LEDGER_PAGE || (after !== "" && after !== this.retentionFile(after))) throw new ApiError("invalid_retention_command", 400);
    const query = new URLSearchParams({ limit: String(limit), ...(after ? { after } : {}) });
    return this.request(`${this.prefix}/retention/deletion-ledger?${query}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asDeletionLedgerPage(v, after, limit));
  }
  // exportDeletionLedger walks every page into the same file the CLI writes.
  // A session change between pages abandons the export.
  async exportDeletionLedger(signal?: AbortSignal): Promise<DeletionLedger> {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const stamp = auditHistorySessionStamp(session);
    const ledger: DeletionLedger = { schema_version: 1, profile: DELETION_LEDGER_PROFILE, tenant_id: session.identity.tenant_id, partner_id: session.identity.partner_id, exported_at: "", entries: [] };
    for (let after = ""; ; ) {
      const page = await this.deletionLedgerPage(after, LEDGER_PAGE, signal);
      if (this.session !== session || auditHistorySessionStamp(session) !== stamp) throw new ApiError("context_changed", 409);
      ledger.entries.push(...page.entries);
      if (ledger.entries.length > MAX_LEDGER_ENTRIES) throw new ApiError("deletion_ledger_too_large", 413);
      if (!page.next) break;
      after = page.next;
    }
    ledger.exported_at = new Date().toISOString();
    return ledger;
  }
  // reapplyDeletionLedger sends the ledger in trays of 100 under one key
  // prefix bound to the caller and the ledger's exact entries. Each file
  // deletes under prefix:file_id, so sending the same ledger again resumes
  // instead of repeating, and a different ledger gets a different prefix.
  async reapplyDeletionLedger(ledger: DeletionLedger, progress?: (done: number) => void, signal?: AbortSignal): Promise<ReapplyResult> {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const who = session.identity;
    if (ledger.tenant_id !== who.tenant_id || ledger.partner_id !== who.partner_id || ledger.entries.length < 1 || ledger.entries.length > MAX_LEDGER_ENTRIES)
      throw new ApiError("invalid_deletion_ledger", 400);
    const names = ledger.entries.map((e) => [e.file_id, e.size_bytes, e.sha256]);
    const prefix = "browser-ledger-" + digestBytes(new TextEncoder().encode(JSON.stringify([who.tenant_id, who.partner_id, who.actor_id, names]))).slice(0, 48);
    const stamp = auditHistorySessionStamp(session);
    const total: ReapplyResult = { outcomes: {}, deleted: 0 };
    for (let i = 0; i < ledger.entries.length; i += LEDGER_BATCH) {
      if (this.session !== session || auditHistorySessionStamp(session) !== stamp) throw new ApiError("context_changed", 409);
      const tray = ledger.entries.slice(i, i + LEDGER_BATCH).map((e) => ({ file_id: e.file_id, size_bytes: e.size_bytes, sha256: e.sha256 }));
      const sent = tray.map((e) => e.file_id);
      const result = await this.request(`${this.prefix}/retention/deletion-ledger/reapply`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": prefix },
        body: JSON.stringify({ entries: tray }),
        ...(signal ? { signal } : {}),
      }, (v) => asReapplyResult(v, sent), 300000);
      Object.assign(total.outcomes, result.outcomes);
      total.deleted += result.deleted;
      progress?.(Math.min(i + LEDGER_BATCH, ledger.entries.length));
    }
    return total;
  }
  private auditOwner() {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const original = auditHistorySessionStamp(session), identity = { ...session.identity, permissions: [...session.identity.permissions] };
    const current = () => {
      if (auditHistorySessionStamp(this.session) !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity)) throw new ApiError("permission_denied", 403);
    };
    current();
    return { identity, current, prefix: `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/schedules` };
  }
  async createActivityReportSchedule(input: unknown, signal?: AbortSignal) {
    const { identity, current, prefix } = this.auditOwner();
    const pinned = normalizeActivityReportSchedule(input);
    const result = await this.request(prefix, { method: "POST", body: JSON.stringify(pinned), ...(signal ? { signal } : {}) },
      (value) => { current(); return asActivityReportSchedule(value, identity); });
    current();
    if (result.request_key !== pinned.request_key || result.definition_id !== pinned.definition_id || result.first_due !== pinned.first_due ||
      result.every_seconds !== pinned.every_seconds || result.late_grace_seconds !== pinned.late_grace_seconds) throw new ApiError("invalid_server_response", 502);
    return result;
  }
  async activityReportSchedules(after = "", signal?: AbortSignal) {
    const { identity, current, prefix } = this.auditOwner();
    if (after && !uuid(after)) throw new ApiError("invalid_activity_report_page", 400);
    const result = await this.request(`${prefix}?limit=20${after ? `&after=${after}` : ""}`, { method: "GET", ...(signal ? { signal } : {}) },
      (value) => { current(); return asActivityReportSchedulePage(value, identity); });
    current();
    if (after && result.schedules.some((s) => s.id <= after)) throw new ApiError("invalid_server_response", 502);
    return result;
  }
  async setActivityReportScheduleState(schedule: ActivityReportSchedule, active: boolean, signal?: AbortSignal) {
    const { identity, current, prefix } = this.auditOwner();
    if (!uuid(schedule.id) || !Number.isSafeInteger(schedule.revision) || schedule.revision < 1) throw new ApiError("invalid_activity_report_schedule", 400);
    const result = await this.request(`${prefix}/${schedule.id}/${active ? "resume" : "pause"}`,
      { method: "POST", body: JSON.stringify({ expected_revision: schedule.revision }), ...(signal ? { signal } : {}) },
      (value) => { current(); return asActivityReportSchedule(value, identity); });
    current();
    if (result.id !== schedule.id || result.state !== (active ? "active" : "paused") || result.revision !== schedule.revision + 1) throw new ApiError("invalid_server_response", 502);
    return result;
  }
  async scheduledActivityReportResult(schedule: ActivityReportSchedule, definition: ActivityReportDefinition, due: string, signal?: AbortSignal) {
    const { identity, current, prefix } = this.auditOwner();
    if (!uuid(schedule.id) || schedule.definition_id !== definition.id || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(due)) throw new ApiError("invalid_activity_report_schedule_result", 400);
    const result = await this.request(`${prefix}/${schedule.id}/result?due=${encodeURIComponent(due)}`, { method: "GET", ...(signal ? { signal } : {}) },
      (value) => { current(); return asScheduledActivityReportResult(value, identity, schedule, definition, due); },
      30000, 24 << 20);
    current();
    return result;
  }
  async activityReportExport(input: unknown, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const stamp = () => auditHistorySessionStamp(this.session);
    const original = stamp(),
      identity = { ...session.identity, permissions: [...session.identity.permissions] };
    const current = () => {
      if (stamp() !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity)) throw new ApiError("permission_denied", 403);
    };
    current();
    const pinned = normalizeActivityReport(input);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/export`,
      { method: "POST", body: JSON.stringify(pinned), ...(signal ? { signal } : {}) },
      (value) => {
        current();
        return asSignedActivityReport(value, identity, pinned);
      },
      30000,
      24 << 20,
    );
    current();
    return { envelope: result, selectors: pinned };
  }
  async activityReport(input: unknown, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const stamp = () => auditHistorySessionStamp(this.session);
    const original = stamp(),
      identity = {
        ...session.identity,
        permissions: [...session.identity.permissions],
      };
    const current = () => {
      if (stamp() !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity))
        throw new ApiError("permission_denied", 403);
    };
    current();
    const pinned = normalizeActivityReport(input);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/activity/report`,
      {
        method: "POST",
        body: JSON.stringify(pinned),
        ...(signal ? { signal } : {}),
      },
      (value) => {
        current();
        return asActivityReport(value, identity, pinned);
      },
    );
    current();
    return result;
  }
  async auditHistory(input: unknown, signal?: AbortSignal) {
    const session = this.session;
    if (!session) throw new ApiError("unauthorized", 401);
    const stamp = () => auditHistorySessionStamp(this.session);
    const original = stamp(),
      identity = {
        ...session.identity,
        permissions: [...session.identity.permissions],
      };
    const current = () => {
      if (stamp() !== original) throw new ApiError("context_changed", 409);
      if (!auditHistoryAllowed(identity))
        throw new ApiError("permission_denied", 403);
    };
    current();
    const pinned = normalizeAuditHistory(input);
    validateHistoryCursor(identity, pinned);
    const result = await this.request(
      `/v1/tenants/${identity.tenant_id}/partners/${identity.partner_id}/audit/history/search`,
      {
        method: "POST",
        body: JSON.stringify(pinned),
        ...(signal ? { signal } : {}),
      },
      (value) => {
        current();
        return asAuditHistoryPage(value, identity, pinned);
      },
    );
    current();
    return result;
  }
  private controllers = new Set<AbortController>();
  private loginAttempt: {
    tenant: string;
    partner: string;
    fingerprint: string;
    key: string;
  } | null = null;
  abortAll(): void {
    for (const c of this.controllers) c.abort();
    this.controllers.clear();
  }
  clear(): void {
    this.abortAll();
    this.session = null;
    this.loginAttempt = null;
  }
  get prefix(): string {
    if (!this.session) throw new ApiError("unauthorized", 401);
    return `/v1/tenants/${this.session.identity.tenant_id}/partners/${this.session.identity.partner_id}`;
  }
  async request<T>(
    path: string,
    options: RequestInit,
    decode: (value: unknown) => T,
    timeoutMs = 30000,
    maxResponseBytes = 262144,
  ): Promise<T> {
    if (!path.startsWith("/v1/") || path.startsWith("//"))
      throw new ApiError("invalid_request", 400);
    const controller = new AbortController();
    this.controllers.add(controller);
    const abort = () => controller.abort();
    const external = options.signal;
    if (external?.aborted) controller.abort();
    else external?.addEventListener("abort", abort, { once: true });
    const timer = setTimeout(abort, timeoutMs);
    try {
      const headers = new Headers(options.headers);
      if (
        options.method &&
        !["GET", "HEAD"].includes(options.method) &&
        this.session
      )
        headers.set("X-CSRF-Token", this.session.csrf_token);
      const response = await fetch(path, {
        ...options,
        headers,
        signal: controller.signal,
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
      });
      // JSON responses are bounded separately from file downloads, which use
      // the native browser download path and never buffer payloads in JS.
      if (response.status === 204 && response.ok) return decode(null);
      const reader = response.body?.getReader();
      if (!reader) throw new ApiError("invalid_server_response", 502);
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      try {
        for (;;) {
          const item = await reader.read();
          if (item.done) break;
          bytes += item.value.byteLength;
          if (bytes > maxResponseBytes)
            throw new ApiError("response_budget_exceeded", 502);
          chunks.push(item.value);
        }
      } finally {
        await reader.cancel();
        reader.releaseLock();
      }
      const all = new Uint8Array(bytes);
      let offset = 0;
      for (const c of chunks) {
        all.set(c, offset);
        offset += c.length;
      }
      let value: unknown;
      try {
        value = JSON.parse(new TextDecoder().decode(all)) as unknown;
      } catch {
        throw new ApiError("invalid_server_response", 502);
      } finally {
        all.fill(0);
        for (const c of chunks) c.fill(0);
      }
      if (!response.ok) {
        const code =
          typeof value === "object" &&
          value !== null &&
          "error" in value &&
          typeof value.error === "string" &&
          /^[a-z_]{1,80}$/.test(value.error)
            ? value.error
            : "operation_unavailable";
        const detail =
          typeof value === "object" &&
          value !== null &&
          "detail" in value &&
          typeof value.detail === "string" &&
          value.detail.length <= 600 &&
          !/[\u0000-\u001f\u007f-\u009f]/.test(value.detail)
            ? value.detail
            : "";
        throw new ApiError(code, response.status, detail);
      }
      return decode(value);
    } catch (error) {
      if (controller.signal.aborted && !external?.aborted)
        throw new ApiError("connection_timeout", 503);
      throw error;
    } finally {
      clearTimeout(timer);
      external?.removeEventListener("abort", abort);
      this.controllers.delete(controller);
    }
  }
  async restore(signal?: AbortSignal): Promise<Session> {
    const s = await this.request(
      "/v1/browser/session",
      signal ? { signal } : {},
      asSession,
    );
    this.session = s;
    return s;
  }
  async login(
    tenant: string,
    partner: string,
    file: File,
    signal: AbortSignal,
    mfaCode = "",
    // Instead of a code: answers a passkey challenge (the browser's prompt)
    // and returns the packed answer for the session request.
    passkey?: (ceremony: PasskeyCeremony, signal: AbortSignal) => Promise<string>,
  ): Promise<Session> {
    if (!uuid(tenant) || !uuid(partner) || file.size > 128 || file.size < 64)
      throw new ApiError("invalid_credential_file", 400);
    if (mfaCode !== "" && !validMFACode(mfaCode, true))
      throw new ApiError("invalid_mfa_code", 400);
    if (mfaCode !== "" && passkey) throw new ApiError("invalid_mfa_code", 400);
    const bytes = new Uint8Array(await file.arrayBuffer());
    let token = "";
    try {
      let end = bytes.length;
      while (end > 0 && [10, 13, 32].includes(bytes[end - 1] ?? 0)) end--;
      if (
        end !== 64 ||
        !bytes
          .subarray(0, 64)
          .every((b) => (b >= 48 && b <= 57) || (b >= 97 && b <= 102))
      )
        throw new ApiError("invalid_credential_file", 400);
      const fingerprint = digestBytes(bytes.subarray(0, 64));
      if (
        !this.loginAttempt ||
        this.loginAttempt.tenant !== tenant ||
        this.loginAttempt.partner !== partner ||
        this.loginAttempt.fingerprint !== fingerprint
      )
        this.loginAttempt = {
          tenant,
          partner,
          fingerprint,
          key: operationKey(),
        };
      token = new TextDecoder().decode(bytes.subarray(0, 64));
      let answer = "";
      if (passkey) {
        const ceremony = await this.request(
          `/v1/tenants/${tenant}/partners/${partner}/mfa/passkeys/sign-in`,
          { method: "POST", headers: { Authorization: `Bearer ${token}` }, signal },
          (v) => asPasskeyCeremony(v, false),
        );
        answer = await passkey(ceremony, signal);
      }
      const s = await this.request(
        `/v1/tenants/${tenant}/partners/${partner}/browser-session`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Idempotency-Key": this.loginAttempt.key,
            ...(mfaCode ? { "X-Freightctl-MFA-Code": mfaCode } : {}),
            ...(answer ? { "X-Freightctl-MFA-Passkey": answer } : {}),
          },
          signal,
        },
        asSession,
      );
      if (s.session.state !== "active") throw new ApiError("unauthorized", 401);
      this.session = s;
      this.loginAttempt = null;
      return s;
    } finally {
      bytes.fill(0);
      token = "";
    }
  }
  // The ways in this server offers besides the credential file.
  async signInMethods(signal?: AbortSignal): Promise<SignInMethods> {
    return this.request("/v1/sign-in/methods", signal ? { signal } : {}, asSignInMethods);
  }
  // A directory (LDAP) sign-in: the password travels only in the body, over
  // this same-origin request, and becomes the same session cookie a
  // credential login sets.
  async directorySignIn(username: string, password: string, signal?: AbortSignal): Promise<Session> {
    if (!validDirectorySignIn(username, password)) throw new ApiError("invalid_ldap_sign_in_request", 400);
    const s = await this.request(
      "/v1/ldap/sign-in",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }), ...(signal ? { signal } : {}) },
      asSession,
    );
    if (s.session.state !== "active") throw new ApiError("unauthorized", 401);
    this.session = s;
    this.loginAttempt = null;
    return s;
  }
  // RADIUS sign-in, step one: the password earns either the session or the
  // server's question with a one-time token.
  async radiusSignIn(username: string, password: string, signal?: AbortSignal): Promise<RadiusStep> {
    if (!validRadiusSignIn(username, password)) throw new ApiError("invalid_radius_sign_in_request", 400);
    return this.adoptRadius(
      await this.request(
        "/v1/radius/sign-in",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }), ...(signal ? { signal } : {}) },
        asRadiusStep,
      ),
    );
  }
  // RADIUS sign-in, step two: the answer to the server's question. The
  // server consumes the token whatever the outcome.
  async radiusAnswer(challenge: string, response: string, signal?: AbortSignal): Promise<RadiusStep> {
    if (!radiusChallengeToken.test(challenge) || !validRadiusSecret(response)) throw new ApiError("invalid_radius_sign_in_request", 400);
    return this.adoptRadius(
      await this.request(
        "/v1/radius/sign-in/challenge",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ challenge, response }), ...(signal ? { signal } : {}) },
        asRadiusStep,
      ),
    );
  }
  private adoptRadius(step: RadiusStep): RadiusStep {
    if (step.kind === "session") {
      if (step.session.session.state !== "active") throw new ApiError("unauthorized", 401);
      this.session = step.session;
      this.loginAttempt = null;
    }
    return step;
  }
  async logout(): Promise<void> {
    await this.request(
      "/v1/browser/logout",
      { method: "POST", headers: { "Idempotency-Key": operationKey() } },
      () => undefined,
    );
    this.clear();
  }
  upload(id: string, signal?: AbortSignal): Promise<Upload> {
    return this.request(
      `${this.prefix}/uploads/${id}`,
      signal ? { signal } : {},
      (value) => asUpload(value, { id }),
    );
  }
  // SFTP login names (account managers only); a name is set once.
  sftpLoginNames(after = "", signal?: AbortSignal) {
    return this.request(`${this.prefix}/sftp-login-aliases?${new URLSearchParams({ limit: "200", after })}`, { method: "GET", ...(signal ? { signal } : {}) }, asLoginNamePage);
  }
  setSFTPLoginName(accountID: string, alias: string) {
    if (!uuid(accountID) || !validLoginName(alias)) throw new ApiError("invalid_sftp_login_alias", 400);
    return this.request(`${this.prefix}/sftp-login-aliases`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ account_id: accountID, alias }) }, (v) => {
      const o = object(v);
      if (o.account_id !== accountID || o.alias !== alias) throw new ApiError("invalid_server_response", 502);
      return { account_id: accountID, alias };
    });
  }
  // SSH keys for SFTP: the caller's own, or as a manager those of another account.
  sshKeys(accountID = "", signal?: AbortSignal) {
    const account = accountID || this.session?.identity.actor_id;
    if (!account || !uuid(account)) throw new ApiError("not_found", 404);
    return this.request(`${this.prefix}/ssh-keys${accountID ? `?account_id=${accountID}` : ""}`, { method: "GET", ...(signal ? { signal } : {}) }, (v) => asSSHAccess(v, account));
  }
  addSSHKey(accountID: string, label: string, publicKey: string, nonce: string) {
    const account = accountID || this.session?.identity.actor_id;
    if (!account || !uuid(account)) throw new ApiError("not_found", 404);
    const body = JSON.stringify({ ...(accountID ? { account_id: accountID } : {}), label, public_key: publicKey });
    const request = this.mfaKey("ssh-add", [body, nonce]);
    return this.request(`${this.prefix}/ssh-keys`, { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": request }, body }, (v) => {
      const result = asSSHKeyResult(v);
      if (result.key.account_id !== account || result.key.removed) throw new ApiError("invalid_server_response", 502);
      return result;
    });
  }
  removeSSHKey(keyID: string) {
    if (!uuid(keyID)) throw new ApiError("not_found", 404);
    return this.request(`${this.prefix}/ssh-keys/${keyID}/remove`, { method: "POST", headers: { "Idempotency-Key": this.mfaKey("ssh-remove", [keyID]) } }, (v) => {
      const result = asSSHKeyResult(v);
      if (result.key.key_id !== keyID || !result.key.removed) throw new ApiError("invalid_server_response", 502);
      return result;
    });
  }
  // Account groups (account managers only). Members are sent sorted.
  async accountGroups(signal?: AbortSignal): Promise<AccountGroup[]> {
    return this.request(`${this.prefix}/account-groups`, { method: "GET", ...(signal ? { signal } : {}) }, asAccountGroupList);
  }
  async saveAccountGroup(operation: "create" | "update" | "retire", id: string, expectedRevision: number, group: AccountGroupInput | null) {
    if (!uuid(id) || (group !== null && !validGroupInput(group))) throw new ApiError("invalid_account_group", 400);
    const body: Record<string, unknown> = { operation, id, expected_revision: expectedRevision };
    if (group) body.group = { label: group.label, members: [...group.members].sort() };
    return this.request(`${this.prefix}/account-groups`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }, (v) => asAccountGroupResult(v, id));
  }
  // Declarative partner configuration: the file text is sent as written and
  // decoded strictly by the server; apply names the plan digest reviewed.
  planConfiguration(configuration: string): Promise<ConfigPlan> {
    if (new TextEncoder().encode(configuration).length > 256 << 10) throw new ApiError("invalid_partner_configuration", 400, "The file is larger than 256 KiB.");
    return this.request(`${this.prefix}/configuration/plan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: configuration }, asConfigPlan);
  }
  applyConfiguration(configuration: string, reviewed: string): Promise<ConfigApplied> {
    if (!/^[0-9a-f]{64}$/.test(reviewed)) throw new ApiError("invalid_partner_configuration", 400);
    return this.request(
      `${this.prefix}/configuration/apply`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: `{"configuration":${configuration},"plan_sha256":"${reviewed}"}` },
      (v) => asConfigApplied(v, reviewed),
      60000,
    );
  }
  // One namespace command (mkdir, rename, remove or rmdir) under its own
  // Idempotency-Key; a retry with the same key replays the original result.
  pathCommand(command: PathCommandInput, key: string, signal?: AbortSignal): Promise<{ path: string; revision: number; replayed: boolean; changed: number }> {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(key)) throw new ApiError("invalid_path_command", 400);
    return this.request(
      `${this.prefix}/namespace/commands`,
      { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body: JSON.stringify(command), ...(signal ? { signal } : {}) },
      (value) => {
        const o = object(value);
        const e = object(o.entry);
        if (typeof o.replayed !== "boolean" || typeof e.path !== "string" || typeof e.revision !== "number" || !Number.isSafeInteger(e.revision) || e.revision < 1) throw new ApiError("invalid_server_response", 502);
        const changed = typeof o.changed === "number" && Number.isSafeInteger(o.changed) && o.changed >= 0 ? o.changed : 0;
        return { path: e.path, revision: e.revision, replayed: o.replayed, changed };
      },
    );
  }
  // One entry by its path, decoded exactly and checked to be that path.
  statEntry(path: string, signal?: AbortSignal): Promise<Entry> {
    const want = path.normalize("NFC");
    return this.request(
      `${this.prefix}/namespace/stat?${new URLSearchParams({ path: want })}`,
      signal ? { signal } : {},
      (value) => {
        const e = asEntry(value);
        if (e.path !== want) throw new ApiError("invalid_server_response", 502);
        return e;
      },
    );
  }
  // Every revision published at one file's path, newest first.
  revisions(path: string, signal?: AbortSignal): Promise<FileRevisionHistory> {
    const want = path.normalize("NFC");
    return this.request(
      `${this.prefix}/namespace/revisions?${new URLSearchParams({ path: want })}`,
      signal ? { signal } : {},
      (value) => asFileRevisionHistory(value, want),
    );
  }
  uploads(after = "", signal?: AbortSignal) {
    return this.request(
      `${this.prefix}/uploads?${new URLSearchParams({ limit: "50", after })}`,
      signal ? { signal } : {},
      asUploadPage,
    );
  }
  // Names containing query below a folder, each shown only where a
  // listing of its own folder would show it.
  searchEntries(path: string, query: string, after = "", signal?: AbortSignal) {
    const q = query.trim().normalize("NFC");
    if ([...q].length < 2 || [...q].length > 100 || /[\u0000-\u001f\u007f-\u009f]/.test(q)) throw new ApiError("invalid_search_query", 400);
    return this.request(
      `${this.prefix}/namespace/search?${new URLSearchParams({ path, q, limit: "50", after })}`,
      signal ? { signal } : {},
      asEntryPage,
    );
  }
  entries(path: string, after = "", signal?: AbortSignal) {
    return this.request(
      `${this.prefix}/namespace/entries?${new URLSearchParams({ path, limit: "100", after })}`,
      signal ? { signal } : {},
      asEntryPage,
    );
  }
  createUpload(
    path: string,
    size: number,
    sha256: string,
    key: string,
    signal: AbortSignal,
  ): Promise<UploadResult> {
    return this.request(
      `${this.prefix}/uploads`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({
          path: path.normalize("NFC"),
          expected_size: size,
          expected_sha256: sha256,
        }),
        signal,
      },
      (value) => {
        const result = asUploadResult(value);
        asUpload(result.upload, {
          path: path.normalize("NFC"),
          expected_size: size,
          expected_sha256: sha256,
        });
        return result;
      },
    );
  }
  append(
    upload: Upload,
    bytes: Uint8Array,
    hash: string,
    signal: AbortSignal,
  ): Promise<UploadResult> {
    return this.request(
      `${this.prefix}/uploads/${upload.id}`,
      {
        method: "PATCH",
        headers: {
          "Idempotency-Key": `browser-chunk-${upload.id}-${upload.committed_offset}`,
          "Upload-Offset": String(upload.committed_offset),
          "X-File-Size": String(bytes.length),
          "X-Content-SHA256": hash,
        },
        body: bytes.buffer as ArrayBuffer,
        signal,
      },
      asUploadResult,
    );
  }
  complete(id: string, signal: AbortSignal): Promise<UploadResult> {
    return this.request(
      `${this.prefix}/uploads/${id}/complete`,
      {
        method: "POST",
        headers: { "Idempotency-Key": `browser-complete-${id}` },
        signal,
      },
      asUploadResult,
    );
  }
  abortUpload(id: string): Promise<UploadResult> {
    return this.request(
      `${this.prefix}/uploads/${id}/abort`,
      { method: "POST", headers: { "Idempotency-Key": `browser-abort-${id}` } },
      asUploadResult,
    );
  }
  checks(after = "", all = false, signal?: AbortSignal) {
    return this.request(
      `${this.prefix}/checks?${new URLSearchParams({ limit: "50", after, ...(all ? { accounts: "all" } : {}) })}`,
      signal ? { signal } : {},
      asCheckPage,
    );
  }
  check(id: string, signal?: AbortSignal) {
    return this.request(
      `${this.prefix}/checks/${id}`,
      signal ? { signal } : {},
      asCheckView,
    );
  }
  private checkCommandKey(
    operation: "run" | "release",
    view: CheckView,
  ): string {
    if (!this.session) throw new ApiError("unauthorized", 401);
    const who = this.session.identity,
      c = view.check;
    // This is an operation identity, not a credential or authorization grant.
    // The same observed revision keeps the same identity after response loss;
    // a newly reviewed revision produces a different command identity.
    const meaning = new TextEncoder().encode(
      JSON.stringify([
        operation,
        who.tenant_id,
        who.partner_id,
        who.actor_id,
        c.file_id,
        c.revision,
        c.source_sha256,
        c.policy_hash,
        c.report_hash,
      ]),
    );
    return `browser-check-${operation}-${digestBytes(meaning)}`;
  }
  async runCheck(view: CheckView): Promise<CheckView> {
    const id = view.check.file_id,
      key = this.checkCommandKey("run", view);
    await this.request(
      `${this.prefix}/checks/${id}/run`,
      { method: "POST", headers: { "Idempotency-Key": key } },
      object,
      90000,
    );
    return this.check(id);
  }
  async recoverCheck(
    view: CheckView,
    decision: RecoveryDecision,
  ): Promise<CheckView> {
    if (!this.session) throw new ApiError("unauthorized", 401);
    const who = this.session.identity;
    const key =
      "browser-check-recover-" +
      digestBytes(
        new TextEncoder().encode(
          JSON.stringify([
            who.tenant_id,
            who.partner_id,
            who.actor_id,
            view.check.file_id,
            decision.expected_revision,
            decision.expected_worker_id,
            decision.expected_lease_until,
            decision.sha256,
            decision.policy_hash,
          ]),
        ),
      );
    await this.request(
      `${this.prefix}/checks/${view.check.file_id}/recover`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(decision),
      },
      object,
      90000,
    );
    return this.check(view.check.file_id);
  }
  async release(view: CheckView): Promise<CheckView> {
    const key = this.checkCommandKey("release", view);
    const c = view.check;
    await this.request(
      `${this.prefix}/checks/${c.file_id}/release`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({
          sha256: c.source_sha256,
          policy_hash: c.policy_hash,
          report_hash: c.report_hash,
          expected_revision: c.revision,
        }),
      },
      object,
    );
    return this.check(c.file_id);
  }
  async attachSignature(view: CheckView, file: File): Promise<CheckView> {
    if (file.size < 1 || file.size > 32768)
      throw new ApiError("invalid_signature_file", 400);
    const data = new Uint8Array(await file.arrayBuffer());
    const c = view.check;
    try {
      await this.request(
        `${this.prefix}/checks/${c.file_id}/signature`,
        {
          method: "PUT",
          headers: {
            "Idempotency-Key": `browser-signature-${c.file_id}-${digestBytes(data)}`,
            "If-Check-Revision": String(c.revision),
            "X-Data-SHA256": c.source_sha256,
            "X-Policy-Hash": c.policy_hash,
          },
          body: data.buffer as ArrayBuffer,
        },
        object,
      );
      return this.check(c.file_id);
    } catch (error) {
      if (error instanceof ApiError && error.status === 400)
        throw new ApiError("invalid_signature_file", 400);
      throw error;
    } finally {
      data.fill(0);
    }
  }
}
