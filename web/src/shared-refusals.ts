// Words for the refusals any route can give (docs/api.md, "Refusals any
// route can give"). The server answers a stable code; the browser turns it
// into what happened and what to do next, so a person never has to look a
// code up. web/tests/shared-refusals.test.mjs fails when that table gains a
// code these words do not cover. Feature screens may say more for their own
// codes; these are the words everywhere else.
export const sharedRefusalMessages: Record<string, string> = {
  unauthorized:
    "Your session or access has expired. Sign in again to continue from the server’s saved position.",
  permission_denied:
    "This account does not have permission for that action. Ask your administrator to review its access.",
  csrf_required:
    "The session’s change token is no longer current. Reload the page and try again.",
  browser_origin_denied:
    "This request came from a page outside this workspace, so the server refused it. Open freightctl from its own address and try again.",
  not_found:
    "Nothing with that name or ID is visible to this account. Check it, or refresh the list it came from.",
  revision_conflict:
    "The item you reviewed or its access settings changed. Refresh and review its current revision before continuing.",
  idempotency_conflict:
    "This review’s operation key was already used for a different request. Close it and start the action again; it gets a new key.",
  operation_state_conflict:
    "The current state does not allow that action. Refresh the job and inspect its intake checks.",
  path_exists:
    "A file already exists at that destination. Choose a new path; this upload will not replace it.",
  storage_identity_mismatch:
    "The server opened storage that does not belong to this database, so it changed nothing. Ask an administrator to check the storage path.",
  file_bytes_deleted:
    "These bytes were deleted under retention. Their size, SHA-256 and history remain for evidence.",
  evidence_bound_exceeded:
    "The server’s configured admission limit was reached. Review existing work or ask an administrator to adjust capacity.",
  integrity_mismatch:
    "The received bytes did not match their fingerprint. The server did not publish this file.",
  storage_reopened_retry:
    "The server’s storage was reopened while it answered, so nothing was done. Try the same action again.",
  commit_outcome_unknown_retry_same_key:
    "The server could not confirm whether this was saved. Check the current state before trying again; a review that is still open retries with its same key, so it cannot happen twice.",
  database_isolation_unavailable:
    "The server could not confirm the database’s per-workspace protection, so it did nothing. Ask an administrator to check the database.",
  database_unavailable:
    "The server lost its database, so nothing after that point was saved. Try again in a moment; if it persists, ask an administrator to check the database.",
  restore_not_acknowledged:
    "This server’s database was restored from a backup, so no delivery may start until an administrator runs the restore hold. Ask them to run it, then try again.",
  capacity_busy:
    "The server is busy with other requests, so it did nothing yet. Wait a moment, then try the same action again.",
  accounts_busy:
    "Somebody is changing this partner’s accounts or approvals right now, so the server did nothing yet. Wait a moment, then try the same action again.",
  operation_unavailable:
    "Something unexpected stopped this action, and nothing is reported as done. Try again later; if it persists, ask an administrator to check the server’s readiness.",
  browser_session_configuration_invalid:
    "The server’s browser session settings are invalid, so it cannot keep anyone signed in. Ask an administrator to fix its configuration.",
  metrics_configuration_invalid:
    "The server’s metrics settings are invalid. Ask an administrator to fix its configuration.",
  request_limit_configuration_invalid:
    "The server’s limit of requests at once is invalid, so it cannot serve anyone. Ask an administrator to fix its configuration.",
  storage_full:
    "The server’s disk is full. Nothing past the last confirmed position was kept. Ask an administrator to free space or add storage, then resume.",
  database_storage_full:
    "The server’s database is full, so nothing was saved. Ask an administrator to free space or add storage, then try again.",
  storage_check_too_long:
    "This storage holds too much to be checked within one web request. An administrator can run the reconcile command on the server, which may take as long as it needs.",
  tenant_storage_quota_reached:
    "Your organization has used all the storage it may take on this server. Saved progress remains. Remove files that are no longer needed, or ask the server’s administrator for more.",
  partner_storage_quota_reached:
    "This partner has used all the storage your organization lets it take. Saved progress remains. Remove files that are no longer needed, or ask your organization’s administrator for more.",
  storage_quota_reached:
    "The server’s storage quota is full. Saved progress remains; an administrator must restore capacity.",
};
