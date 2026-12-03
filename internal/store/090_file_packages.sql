-- Guest packages: one approved package of exact file revisions for someone
-- without an account.
--
-- ELI5: a package is a sealed box with a list taped to the lid. The sender
-- packs 1 to 32 exact file versions, writes who it is for, and names a
-- colleague who must check the list before the box can be opened. The
-- colleague approves the exact list (its SHA-256 fingerprint, recomputed here
-- from the member rows), or rejects it. Only then does the link work. The
-- recipient sees this box's list and nothing else: no folders, no other
-- packages, no other links. Each file in the box can be downloaded a set
-- number of times. Like a share link, the box closes when it expires, when
-- five wrong passcodes lock it, when the sender recalls it, or when the
-- sender's or the approver's own credential or authority changes.

CREATE TABLE file_packages (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, package_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 credential_hash text NOT NULL CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 namespace_root text NOT NULL, authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 reviewer_id uuid NOT NULL CHECK(reviewer_id<>actor_id),
 reviewer_authority_revision bigint NOT NULL CHECK(reviewer_authority_revision>=1),
 recipient text NOT NULL CHECK(char_length(recipient) BETWEEN 1 AND 200 AND recipient !~ '[[:cntrl:]]'),
 secret_hash text NOT NULL CHECK(secret_hash ~ '^[0-9a-f]{64}$'),
 passcode_hash text NOT NULL CHECK(passcode_hash ~ '^[0-9a-f]{64}$' AND passcode_hash<>secret_hash),
 member_count integer NOT NULL CHECK(member_count BETWEEN 1 AND 32),
 total_size bigint NOT NULL CHECK(total_size>=0),
 manifest_sha256 text NOT NULL CHECK(manifest_sha256 ~ '^[0-9a-f]{64}$'),
 max_downloads integer NOT NULL CHECK(max_downloads BETWEEN 1 AND 20),
 downloads integer NOT NULL CHECK(downloads>=0 AND downloads<=max_downloads*member_count),
 failures integer NOT NULL CHECK(failures BETWEEN 0 AND 5),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 days'),
 decided_at timestamptz,
 state text NOT NULL CHECK(state IN ('pending','active','rejected','locked','recalled')),
 operation text NOT NULL CHECK(operation IN ('propose','approve','reject','retrieve','fail','recall')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,package_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,reviewer_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='locked')=(failures=5)),
 CHECK(state<>'pending' OR decided_at IS NULL),
 CHECK(state NOT IN ('active','rejected','locked') OR decided_at IS NOT NULL),
 CHECK(state IN ('active','locked','recalled') OR downloads=0)
);
CREATE UNIQUE INDEX file_packages_secret ON file_packages(secret_hash);
CREATE UNIQUE INDEX file_packages_event ON file_packages(tenant_id,partner_id,changed_event_id);
CREATE INDEX file_packages_actor ON file_packages(tenant_id,partner_id,actor_id,created_at DESC);
CREATE INDEX file_packages_reviewer ON file_packages(tenant_id,partner_id,reviewer_id,created_at DESC);

-- The list on the lid. Written once, when the package is proposed, and never
-- changed. File names are unique within a package, so the recipient's
-- downloads cannot overwrite one another.
CREATE TABLE file_package_members (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, package_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 32),
 file_id uuid NOT NULL,
 file_sha256 text NOT NULL CHECK(file_sha256 ~ '^[0-9a-f]{64}$'),
 file_size bigint NOT NULL CHECK(file_size>=0),
 file_name text NOT NULL CHECK(char_length(file_name) BETWEEN 1 AND 255 AND file_name !~ '[[:cntrl:]/\\]' AND file_name NOT IN ('.','..')),
 PRIMARY KEY(tenant_id,partner_id,package_id,ordinal),
 UNIQUE(tenant_id,partner_id,package_id,file_name),
 FOREIGN KEY(tenant_id,partner_id,package_id) REFERENCES file_packages(tenant_id,partner_id,package_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id)
);

-- One row per download attempt of one member, numbered per member.
CREATE TABLE file_package_retrievals (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, package_id uuid NOT NULL,
 member integer NOT NULL,
 retrieval_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 20),
 state text NOT NULL CHECK(state IN ('admitted','started','completed','interrupted')),
 bytes_sent bigint NOT NULL CHECK(bytes_sent>=0),
 admitted_event_id uuid NOT NULL,
 admitted_at timestamptz NOT NULL,
 started_event_id uuid,
 started_at timestamptz,
 finished_event_id uuid,
 finished_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,retrieval_id),
 UNIQUE(tenant_id,partner_id,package_id,member,ordinal),
 FOREIGN KEY(tenant_id,partner_id,package_id,member) REFERENCES file_package_members(tenant_id,partner_id,package_id,ordinal),
 FOREIGN KEY(tenant_id,partner_id,admitted_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,finished_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='admitted')=(started_event_id IS NULL) AND (started_event_id IS NULL)=(started_at IS NULL)),
 CHECK((state IN ('admitted','started'))=(finished_event_id IS NULL) AND (finished_event_id IS NULL)=(finished_at IS NULL)),
 CHECK(state IN ('completed','interrupted') OR bytes_sent=0)
);

CREATE TABLE file_package_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 package_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=32768),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,package_id) REFERENCES file_packages(tenant_id,partner_id,package_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['file_packages','file_package_members','file_package_retrievals','file_package_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- A package is visible to its sender, its named reviewer, or a request
-- presenting the link secret's digest (before the sender's credential is
-- known). The sender writes proposal, retrieval, passcode failure and recall;
-- the reviewer writes approval and rejection. The guard below decides which.
CREATE POLICY package_reader ON file_packages AS RESTRICTIVE FOR SELECT
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY package_insert ON file_packages AS RESTRICTIVE FOR INSERT
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY package_update ON file_packages AS RESTRICTIVE FOR UPDATE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR reviewer_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY member_identity ON file_package_members AS RESTRICTIVE
 USING(EXISTS(SELECT 1 FROM file_packages k WHERE (k.tenant_id,k.partner_id,k.package_id)=(file_package_members.tenant_id,file_package_members.partner_id,file_package_members.package_id)))
 WITH CHECK(EXISTS(SELECT 1 FROM file_packages k WHERE (k.tenant_id,k.partner_id,k.package_id)=(file_package_members.tenant_id,file_package_members.partner_id,file_package_members.package_id)
  AND k.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid));
CREATE POLICY package_retrieval_identity ON file_package_retrievals AS RESTRICTIVE
 USING(EXISTS(SELECT 1 FROM file_packages k WHERE (k.tenant_id,k.partner_id,k.package_id)=(file_package_retrievals.tenant_id,file_package_retrievals.partner_id,file_package_retrievals.package_id)))
 WITH CHECK(EXISTS(SELECT 1 FROM file_packages k WHERE (k.tenant_id,k.partner_id,k.package_id)=(file_package_retrievals.tenant_id,file_package_retrievals.partner_id,file_package_retrievals.package_id)
  AND k.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid));
CREATE POLICY package_command_identity ON file_package_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON file_packages,file_package_members,file_package_retrievals,file_package_commands TO freightctl_runtime;
GRANT UPDATE(downloads,failures,state,operation,revision,changed_event_id,decided_at) ON file_packages TO freightctl_runtime;
GRANT UPDATE(state,bytes_sent,started_event_id,started_at,finished_event_id,finished_at) ON file_package_retrievals TO freightctl_runtime;

-- The fingerprint of the list on the lid. Go computes the same text
-- (store.packageManifest). File names and the recipient hold no control
-- characters, so tabs and newlines separate fields without ambiguity.
CREATE FUNCTION freightctl_file_package_manifest(k public.file_packages) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT encode(sha256(convert_to('freightctl-package-v1'||E'\n'||k.package_id||E'\n'||k.actor_id||E'\n'||k.reviewer_id||E'\n'||k.recipient||E'\n'
  ||k.max_downloads||E'\n'||(extract(epoch FROM k.expires_at)*1000000)::bigint||E'\n'||k.member_count||E'\n'
  ||coalesce((SELECT string_agg(m.ordinal||E'\t'||m.file_id||E'\t'||m.file_sha256||E'\t'||m.file_size||E'\t'||m.file_name||E'\n','' ORDER BY m.ordinal)
   FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(k.tenant_id,k.partner_id,k.package_id)),''),'UTF8')),'hex')
$$;

-- The approver's authority is part of the package: the credential named at
-- proposal must still be current, at partner root, with read, inspect and
-- workflow_approve, and at the exact authority revision recorded then.
CREATE FUNCTION freightctl_file_package_reviewer_current(k public.file_packages) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(k.tenant_id,k.partner_id,k.reviewer_id)
  AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
  AND c.authority_revision=k.reviewer_authority_revision AND c.permissions @> ARRAY['read','inspect','workflow_approve']::text[])
$$;

-- Every package row change carries an exact FilePackageChanged event by the
-- account allowed to make it, and only these transitions exist:
--   propose   sender: new pending package, nothing used, expiry 5 min..30 days
--   approve   reviewer: pending -> active, unexpired, for the exact manifest
--   reject    reviewer: pending -> rejected, forever
--   retrieve  sender's authority on the recipient's behalf: active and
--             unexpired, one more download of one named member
--   fail      active: one more wrong passcode; the fifth locks the package
--   recall    sender: pending, active or locked -> recalled, forever
CREATE FUNCTION freightctl_file_package_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.package_id AND kind='FilePackageChanged';
 IF p IS NULL OR me IS DISTINCT FROM (CASE WHEN NEW.operation IN ('approve','reject') THEN NEW.reviewer_id ELSE NEW.actor_id END)
  OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['downloads','expires_at','failures','manifest_sha256','max_downloads','member','member_count','operation','package_id','recipient','retrieval_id','reviewer_id','revision','state']::text[]
  OR p->>'package_id' IS DISTINCT FROM NEW.package_id::text OR p->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR p->>'recipient' IS DISTINCT FROM NEW.recipient
  OR p->>'manifest_sha256' IS DISTINCT FROM NEW.manifest_sha256 OR p->>'member_count' IS DISTINCT FROM NEW.member_count::text
  OR p->>'max_downloads' IS DISTINCT FROM NEW.max_downloads::text OR p->>'downloads' IS DISTINCT FROM NEW.downloads::text
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='retrieve')<>(jsonb_typeof(p->'retrieval_id')='string') OR (NEW.operation='retrieve')<>(jsonb_typeof(p->'member')='number') THEN
  RAISE EXCEPTION 'package change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'propose' OR NEW.state<>'pending' OR NEW.downloads<>0 OR NEW.failures<>0 OR NEW.decided_at IS NOT NULL
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR NEW.expires_at<NEW.created_at+interval '5 minutes' THEN
   RAISE EXCEPTION 'a package starts pending, unused and with a real expiry' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.namespace_root,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()) AND c.permissions @> ARRAY['read','deliver']::text[])
   OR NOT public.freightctl_file_package_reviewer_current(NEW) THEN
   RAISE EXCEPTION 'a package binds its sender''s current credential and a current, different approver' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision,NEW.reviewer_id,NEW.reviewer_authority_revision,NEW.recipient,NEW.secret_hash,NEW.passcode_hash,NEW.member_count,NEW.total_size,NEW.manifest_sha256,NEW.max_downloads,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.package_id,OLD.actor_id,OLD.credential_hash,OLD.namespace_root,OLD.authority_revision,OLD.reviewer_id,OLD.reviewer_authority_revision,OLD.recipient,OLD.secret_hash,OLD.passcode_hash,OLD.member_count,OLD.total_size,OLD.manifest_sha256,OLD.max_downloads,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a package''s binding is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 IF NEW.operation IN ('approve','reject') THEN
  IF OLD.state<>'pending' OR NEW.state<>(CASE NEW.operation WHEN 'approve' THEN 'active' ELSE 'rejected' END) OR NEW.downloads<>0 OR NEW.failures<>0
   OR NEW.decided_at IS NULL OR NEW.decided_at<clock_timestamp()-interval '1 minute' OR NEW.decided_at>clock_timestamp()
   OR (NEW.operation='approve' AND OLD.expires_at<=clock_timestamp()) THEN
   RAISE EXCEPTION 'only a pending package is decided, once' USING ERRCODE='23514';
  END IF;
  IF NEW.operation='approve' AND ((SELECT count(*) FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id))<>NEW.member_count
   OR (SELECT sum(m.file_size) FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id))<>NEW.total_size
   OR public.freightctl_file_package_manifest(NEW)<>NEW.manifest_sha256) THEN
   RAISE EXCEPTION 'approval binds the exact manifest' USING ERRCODE='23514';
  END IF;
  IF NOT public.freightctl_file_package_reviewer_current(NEW) THEN
   RAISE EXCEPTION 'the named approver lacks current authority' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
  RAISE EXCEPTION 'only a decision records a decision time' USING ERRCODE='23514';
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
CREATE TRIGGER file_package_guard BEFORE INSERT OR UPDATE ON file_packages FOR EACH ROW EXECUTE FUNCTION freightctl_file_package_guard();

-- Members are written by the sender while the package is still at its
-- proposal, each naming an exact stored revision, and never change.
CREATE FUNCTION freightctl_file_package_member_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k public.file_packages;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'package members are immutable' USING ERRCODE='23514';END IF;
 SELECT * INTO k FROM public.file_packages WHERE (tenant_id,partner_id,package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id);
 IF k.actor_id IS DISTINCT FROM nullif(current_setting('freightctl.actor_id',true),'')::uuid OR k.state<>'pending' OR k.revision<>1 OR NEW.ordinal>k.member_count
  OR NOT EXISTS(SELECT 1 FROM public.files f WHERE (f.tenant_id,f.partner_id,f.file_id,f.sha256,f.size_bytes)=(NEW.tenant_id,NEW.partner_id,NEW.file_id,NEW.file_sha256,NEW.file_size)) THEN
  RAISE EXCEPTION 'a package member is an exact revision added at proposal' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_package_member_guard BEFORE INSERT OR UPDATE OR DELETE ON file_package_members FOR EACH ROW EXECUTE FUNCTION freightctl_file_package_member_guard();

-- A retrieval is admitted in the same transaction as the package's retrieve
-- change that counted it, for the member that change names, numbered after
-- that member's earlier attempts and never past its download limit. Its bytes
-- may start once, within 60 seconds of admission, and it finishes once.
CREATE FUNCTION freightctl_file_package_retrieval_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k public.file_packages;p jsonb;me uuid;size bigint;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO k FROM public.file_packages WHERE (tenant_id,partner_id,package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id);
 IF TG_OP='INSERT' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.admitted_event_id,me,'FilePackageChanged');
  IF k.changed_event_id IS DISTINCT FROM NEW.admitted_event_id OR k.operation<>'retrieve'
   OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'member' IS DISTINCT FROM NEW.member::text
   OR NEW.ordinal<>1+(SELECT count(*) FROM public.file_package_retrievals r WHERE (r.tenant_id,r.partner_id,r.package_id,r.member)=(NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member))
   OR NEW.ordinal>k.max_downloads OR NEW.state<>'admitted'
   OR NEW.admitted_at<clock_timestamp()-interval '1 minute' OR NEW.admitted_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a package retrieval is admitted with the change that counted it' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member,NEW.retrieval_id,NEW.ordinal,NEW.admitted_event_id,NEW.admitted_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.package_id,OLD.member,OLD.retrieval_id,OLD.ordinal,OLD.admitted_event_id,OLD.admitted_at) THEN
  RAISE EXCEPTION 'a package retrieval''s admission is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.state='admitted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.package_id,'FilePackageRetrievalStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR k.state<>'active' OR k.expires_at<=clock_timestamp() OR NOT public.freightctl_file_package_reviewer_current(k)
   OR NEW.started_at<OLD.admitted_at OR NEW.started_at>clock_timestamp() OR NEW.started_at>OLD.admitted_at+interval '60 seconds' THEN
   RAISE EXCEPTION 'a package retrieval starts once, within its 60-second ticket' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 SELECT m.file_size INTO size FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id,m.ordinal)=(NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member);
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.finished_event_id,me,NEW.package_id,'FilePackageRetrievalFinished');
 IF OLD.state<>'started' OR NEW.state NOT IN ('completed','interrupted') OR (NEW.started_event_id,NEW.started_at) IS DISTINCT FROM (OLD.started_event_id,OLD.started_at)
  OR size IS NULL OR NEW.bytes_sent>size OR (NEW.state='completed')<>(NEW.bytes_sent=size)
  OR p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['bytes_sent','retrieval_id','state']::text[]
  OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'bytes_sent' IS DISTINCT FROM NEW.bytes_sent::text
  OR NEW.finished_at<OLD.started_at OR NEW.finished_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a package retrieval finishes once, with its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_package_retrieval_guard BEFORE INSERT OR UPDATE ON file_package_retrievals FOR EACH ROW EXECUTE FUNCTION freightctl_file_package_retrieval_guard();
CREATE FUNCTION freightctl_file_package_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'package command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.package_id,'FilePackageChanged')) THEN
  RAISE EXCEPTION 'package command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_package_command_guard BEFORE INSERT OR UPDATE OR DELETE ON file_package_commands FOR EACH ROW EXECUTE FUNCTION freightctl_file_package_command_guard();
-- The two helpers stay callable: guards run as the runtime role, and both
-- only read rows that role can already see.
REVOKE ALL ON FUNCTION freightctl_file_package_guard(),freightctl_file_package_member_guard(),freightctl_file_package_retrieval_guard(),freightctl_file_package_command_guard() FROM PUBLIC;
