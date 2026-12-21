-- Two approvers for guest packages.
--
-- ELI5: some boxes need two different colleagues to check the list on the
-- lid before the box can be opened, like a vault with two keys held by two
-- people. An account manager sets the partner's rule: one approver (the
-- default) or two. Under the two-approver rule a sender names two different
-- colleagues; the first to approve signs the lid and the box stays shut,
-- and it opens only when the other one approves the same exact list.
-- Either may reject it. The rule is read again at every approval and every
-- download: once a partner needs two approvers, a box one person approved
-- stops opening, because an approval never counts for less than the rule in
-- force demands. A box with two approvers stays valid if the rule later
-- drops to one.

-- The partner's rule, as an append-only history. Revision 0 (no row) means
-- one approver.
CREATE TABLE package_approval_policies(
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 approvers smallint NOT NULL CHECK(approvers IN (1,2)),
 actor_id uuid NOT NULL, event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,revision),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX package_approval_policies_event ON package_approval_policies(tenant_id,partner_id,event_id);
-- Replay receipts: the same key and request answer the change it made.
CREATE TABLE package_approval_policy_commands(
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 revision bigint NOT NULL, event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,revision) REFERENCES package_approval_policies(tenant_id,partner_id,revision),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE package_approval_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE package_approval_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE package_approval_policy_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE package_approval_policy_commands FORCE ROW LEVEL SECURITY;
-- Everyone in the partner may read the rule (a sender needs it to know how
-- many approvers to name); only a current account manager may add to it.
CREATE POLICY scope ON package_approval_policies
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY scope ON package_approval_policy_commands
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON package_approval_policies,package_approval_policy_commands FROM PUBLIC;
GRANT SELECT,INSERT ON package_approval_policies,package_approval_policy_commands TO freightctl_runtime;

-- The rule in force: {"revision":N,"approvers":1|2}.
CREATE FUNCTION freightctl_package_approval_policy(t uuid,p uuid) RETURNS jsonb LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT coalesce((SELECT jsonb_build_object('revision',revision,'approvers',approvers) FROM public.package_approval_policies
  WHERE tenant_id=t AND partner_id=p ORDER BY revision DESC LIMIT 1),'{"revision":0,"approvers":1}'::jsonb)
$$;

-- A rule change is the next revision, by a current account manager, with
-- its exact event. History never changes.
CREATE FUNCTION freightctl_package_approval_policy_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE e jsonb;n bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'package approval rule history is immutable' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':package-approval-policy',0));
 IF NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.actor_id IS DISTINCT FROM nullif(current_setting('freightctl.actor_id',true),'')::uuid THEN
  RAISE EXCEPTION 'the package approval rule is set by a current account manager' USING ERRCODE='42501';
 END IF;
 SELECT coalesce(max(revision),0)+1 INTO n FROM public.package_approval_policies WHERE tenant_id=NEW.tenant_id AND partner_id=NEW.partner_id;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.partner_id,'PackageApprovalPolicyChanged');
 IF NEW.revision<>n OR e IS NULL OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['approvers','revision']::text[]
  OR e->>'revision' IS DISTINCT FROM NEW.revision::text OR e->>'approvers' IS DISTINCT FROM NEW.approvers::text THEN
  RAISE EXCEPTION 'a package approval rule change needs its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER package_approval_policy_guard BEFORE INSERT OR UPDATE OR DELETE ON package_approval_policies FOR EACH ROW EXECUTE FUNCTION freightctl_package_approval_policy_guard();

CREATE FUNCTION freightctl_package_approval_policy_command_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'package approval rule receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.package_approval_policies q WHERE (q.tenant_id,q.partner_id,q.revision,q.event_id,q.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.revision,NEW.event_id,NEW.actor_id)) THEN
  RAISE EXCEPTION 'a package approval rule receipt needs the change it answers' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER package_approval_policy_command_guard BEFORE INSERT OR UPDATE OR DELETE ON package_approval_policy_commands FOR EACH ROW EXECUTE FUNCTION freightctl_package_approval_policy_command_guard();

-- A package's second approver, and which approver signed first.
ALTER TABLE file_packages
 ADD COLUMN second_reviewer_id uuid,
 ADD COLUMN second_reviewer_authority_revision bigint CHECK(second_reviewer_authority_revision>=1),
 ADD COLUMN first_approver_id uuid,
 ADD COLUMN first_approved_at timestamptz,
 ADD CONSTRAINT file_packages_second_reviewer CHECK((second_reviewer_id IS NULL)=(second_reviewer_authority_revision IS NULL)
  AND (second_reviewer_id IS NULL OR (second_reviewer_id<>actor_id AND second_reviewer_id<>reviewer_id))),
 ADD CONSTRAINT file_packages_first_approval CHECK((first_approver_id IS NULL)=(first_approved_at IS NULL)
  AND (first_approver_id IS NULL OR (second_reviewer_id IS NOT NULL AND (first_approver_id=reviewer_id OR first_approver_id=second_reviewer_id)))),
 ADD CONSTRAINT file_packages_second_reviewer_credential FOREIGN KEY(tenant_id,partner_id,second_reviewer_id) REFERENCES credentials(tenant_id,partner_id,actor_id);
CREATE INDEX file_packages_second_reviewer ON file_packages(tenant_id,partner_id,second_reviewer_id,created_at DESC) WHERE second_reviewer_id IS NOT NULL;
GRANT UPDATE(first_approver_id,first_approved_at) ON file_packages TO freightctl_runtime;

-- The second approver sees and decides the package like the first.
ALTER POLICY package_reader ON file_packages
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR second_reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
ALTER POLICY package_update ON file_packages
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR second_reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR second_reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);

-- A two-approver package's fingerprint names both approvers (v2); a
-- one-approver package keeps exactly its v1 text, so existing packages
-- keep their fingerprints. Go computes the same text (store.packageManifest).
CREATE OR REPLACE FUNCTION freightctl_file_package_manifest(k public.file_packages) RETURNS text LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT encode(sha256(convert_to(CASE WHEN k.second_reviewer_id IS NULL THEN 'freightctl-package-v1'||E'\n'||k.package_id||E'\n'||k.actor_id||E'\n'||k.reviewer_id
   ELSE 'freightctl-package-v2'||E'\n'||k.package_id||E'\n'||k.actor_id||E'\n'||k.reviewer_id||E'\n'||k.second_reviewer_id END
  ||E'\n'||k.recipient||E'\n'||k.max_downloads||E'\n'||(extract(epoch FROM k.expires_at)*1000000)::bigint||E'\n'||k.member_count||E'\n'
  ||coalesce((SELECT string_agg(m.ordinal||E'\t'||m.file_id||E'\t'||m.file_sha256||E'\t'||m.file_size||E'\t'||m.file_name||E'\n','' ORDER BY m.ordinal)
   FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(k.tenant_id,k.partner_id,k.package_id)),''),'UTF8')),'hex')
$$;

-- One approver's authority: the credential named at proposal, still
-- current, at partner root, with read, inspect and workflow_approve, at the
-- exact authority revision recorded then.
CREATE FUNCTION freightctl_file_package_approver_current(t uuid,p uuid,a uuid,r bigint) RETURNS boolean LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,a)
  AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
  AND c.authority_revision=r AND c.permissions @> ARRAY['read','inspect','workflow_approve']::text[])
$$;

-- Every approver's authority, and the rule in force: checked at proposal,
-- at every approval and at every retrieval.
CREATE OR REPLACE FUNCTION freightctl_file_package_reviewer_current(k public.file_packages) RETURNS boolean LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT public.freightctl_file_package_approver_current(k.tenant_id,k.partner_id,k.reviewer_id,k.reviewer_authority_revision)
  AND (k.second_reviewer_id IS NULL OR public.freightctl_file_package_approver_current(k.tenant_id,k.partner_id,k.second_reviewer_id,k.second_reviewer_authority_revision))
  AND (public.freightctl_package_approval_policy(k.tenant_id,k.partner_id)->>'approvers')::integer<=CASE WHEN k.second_reviewer_id IS NULL THEN 1 ELSE 2 END
$$;

-- Every package row change carries an exact FilePackageChanged event by the
-- account allowed to make it, and only these transitions exist:
--   propose   sender: new pending package with as many approvers as the
--             rule demands, nothing used, expiry 5 min..30 days
--   approve   one approver: pending -> active, unexpired, for the exact
--             manifest; with two approvers the first approval leaves it
--             pending and signed, and the other approver's opens it
--   reject    either approver: pending -> rejected, forever
--   retrieve  sender's authority on the recipient's behalf: active and
--             unexpired, one more download of one named member
--   fail      active: one more wrong passcode; the fifth locks the package
--   recall    sender: pending, active or locked -> recalled, forever
CREATE OR REPLACE FUNCTION freightctl_file_package_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE p jsonb;me uuid;required integer;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.package_id AND kind='FilePackageChanged';
 IF p IS NULL OR (CASE WHEN NEW.operation IN ('approve','reject') THEN me IS DISTINCT FROM NEW.reviewer_id AND me IS DISTINCT FROM NEW.second_reviewer_id ELSE me IS DISTINCT FROM NEW.actor_id END)
  OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['downloads','expires_at','failures','first_approver_id','manifest_sha256','max_downloads','member','member_count','operation','package_id','recipient','retrieval_id','reviewer_id','revision','second_reviewer_id','state']::text[]
  OR p->>'package_id' IS DISTINCT FROM NEW.package_id::text OR p->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR p->>'recipient' IS DISTINCT FROM NEW.recipient
  OR p->>'second_reviewer_id' IS DISTINCT FROM NEW.second_reviewer_id::text OR p->>'first_approver_id' IS DISTINCT FROM NEW.first_approver_id::text
  OR p->>'manifest_sha256' IS DISTINCT FROM NEW.manifest_sha256 OR p->>'member_count' IS DISTINCT FROM NEW.member_count::text
  OR p->>'max_downloads' IS DISTINCT FROM NEW.max_downloads::text OR p->>'downloads' IS DISTINCT FROM NEW.downloads::text
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='retrieve')<>(jsonb_typeof(p->'retrieval_id')='string') OR (NEW.operation='retrieve')<>(jsonb_typeof(p->'member')='number') THEN
  RAISE EXCEPTION 'package change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'propose' OR NEW.state<>'pending' OR NEW.downloads<>0 OR NEW.failures<>0 OR NEW.decided_at IS NOT NULL OR NEW.first_approver_id IS NOT NULL
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR NEW.expires_at<NEW.created_at+interval '5 minutes' THEN
   RAISE EXCEPTION 'a package starts pending, unused and with a real expiry' USING ERRCODE='23514';
  END IF;
  -- Read the rule after any change being made to it has committed.
  PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':package-approval-policy',0));
  required:=(public.freightctl_package_approval_policy(NEW.tenant_id,NEW.partner_id)->>'approvers')::integer;
  IF required>(CASE WHEN NEW.second_reviewer_id IS NULL THEN 1 ELSE 2 END) THEN
   RAISE EXCEPTION 'this partner''s packages need two different approvers' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.namespace_root,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()) AND c.permissions @> ARRAY['read','deliver']::text[])
   OR NOT public.freightctl_file_package_reviewer_current(NEW) THEN
   RAISE EXCEPTION 'a package binds its sender''s current credential and current, different approvers' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision,NEW.reviewer_id,NEW.reviewer_authority_revision,NEW.second_reviewer_id,NEW.second_reviewer_authority_revision,NEW.recipient,NEW.secret_hash,NEW.passcode_hash,NEW.member_count,NEW.total_size,NEW.manifest_sha256,NEW.max_downloads,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.package_id,OLD.actor_id,OLD.credential_hash,OLD.namespace_root,OLD.authority_revision,OLD.reviewer_id,OLD.reviewer_authority_revision,OLD.second_reviewer_id,OLD.second_reviewer_authority_revision,OLD.recipient,OLD.secret_hash,OLD.passcode_hash,OLD.member_count,OLD.total_size,OLD.manifest_sha256,OLD.max_downloads,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a package''s binding is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 IF NEW.operation IN ('approve','reject') THEN
  IF OLD.state<>'pending' OR NEW.downloads<>0 OR NEW.failures<>0 OR (NEW.operation='approve' AND OLD.expires_at<=clock_timestamp()) THEN
   RAISE EXCEPTION 'only a pending package is decided, once' USING ERRCODE='23514';
  END IF;
  IF NEW.operation='reject' THEN
   IF NEW.state<>'rejected' OR NEW.decided_at IS NULL OR NEW.decided_at<clock_timestamp()-interval '1 minute' OR NEW.decided_at>clock_timestamp()
    OR (NEW.first_approver_id,NEW.first_approved_at) IS DISTINCT FROM (OLD.first_approver_id,OLD.first_approved_at) THEN
    RAISE EXCEPTION 'only a pending package is decided, once' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
  END IF;
  IF (SELECT count(*) FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id))<>NEW.member_count
   OR (SELECT sum(m.file_size) FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id))<>NEW.total_size
   OR public.freightctl_file_package_manifest(NEW)<>NEW.manifest_sha256 THEN
   RAISE EXCEPTION 'approval binds the exact manifest' USING ERRCODE='23514';
  END IF;
  IF NOT public.freightctl_file_package_reviewer_current(NEW) THEN
   RAISE EXCEPTION 'the named approvers lack current authority' USING ERRCODE='42501';
  END IF;
  IF NEW.second_reviewer_id IS NULL THEN
   IF NEW.state<>'active' OR NEW.decided_at IS NULL OR NEW.decided_at<clock_timestamp()-interval '1 minute' OR NEW.decided_at>clock_timestamp() OR NEW.first_approver_id IS NOT NULL THEN
    RAISE EXCEPTION 'only a pending package is decided, once' USING ERRCODE='23514';
   END IF;
  ELSIF OLD.first_approver_id IS NULL THEN
   IF NEW.state<>'pending' OR NEW.decided_at IS NOT NULL OR NEW.first_approver_id IS DISTINCT FROM me
    OR NEW.first_approved_at IS NULL OR NEW.first_approved_at<clock_timestamp()-interval '1 minute' OR NEW.first_approved_at>clock_timestamp() THEN
    RAISE EXCEPTION 'the first of two approvals signs the package and leaves it waiting for the other approver' USING ERRCODE='23514';
   END IF;
  ELSIF OLD.first_approver_id=me OR NEW.state<>'active' OR NEW.decided_at IS NULL OR NEW.decided_at<clock_timestamp()-interval '1 minute' OR NEW.decided_at>clock_timestamp()
   OR (NEW.first_approver_id,NEW.first_approved_at) IS DISTINCT FROM (OLD.first_approver_id,OLD.first_approved_at) THEN
   RAISE EXCEPTION 'a two-approver package opens only when its other approver approves' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.decided_at IS DISTINCT FROM OLD.decided_at OR (NEW.first_approver_id,NEW.first_approved_at) IS DISTINCT FROM (OLD.first_approver_id,OLD.first_approved_at) THEN
  RAISE EXCEPTION 'only a decision records a decision' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='retrieve' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.downloads=OLD.downloads+1 AND NEW.failures=0 AND OLD.expires_at>clock_timestamp()
   AND (p->>'member')::integer BETWEEN 1 AND NEW.member_count AND public.freightctl_file_package_reviewer_current(NEW)) THEN
  RAISE EXCEPTION 'invalid package retrieval' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (OLD.state='active' AND NEW.downloads=OLD.downloads AND NEW.failures=OLD.failures+1 AND NEW.state=CASE WHEN NEW.failures=5 THEN 'locked' ELSE 'active' END) THEN
  RAISE EXCEPTION 'invalid package passcode failure' USING ERRCODE='23514';
 ELSIF NEW.operation='recall' AND NOT (OLD.state IN ('pending','active','locked') AND NEW.state='recalled' AND NEW.downloads=OLD.downloads AND NEW.failures=0) THEN
  RAISE EXCEPTION 'invalid package recall' USING ERRCODE='23514';
 ELSIF NEW.operation='propose' THEN
  RAISE EXCEPTION 'a package is proposed once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION freightctl_package_approval_policy_guard(),freightctl_package_approval_policy_command_guard() FROM PUBLIC;
