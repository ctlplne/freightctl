-- Migration 197: retention sees every account's running checks again.
--
-- Before a file is deleted, PostgreSQL asks whether anybody still works with
-- it. An internal role answers, and migration 87 let it look past the rule
-- that shows each account only its own checks. Migration 195 wrote that rule
-- anew, for whoever manages intake, and left the exception out; it also
-- called a function the internal role may not use, so no file could be
-- deleted at all.
--
-- The rule is about the server's own role, so it now says so. The internal
-- role is not bound by it, as before; every other role has no access to the
-- table in the first place.
DROP POLICY identity_scope ON file_checks;
CREATE POLICY identity_scope ON file_checks AS RESTRICTIVE FOR SELECT TO freightctl_runtime USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR (SELECT freightctl_intake_operator()));
