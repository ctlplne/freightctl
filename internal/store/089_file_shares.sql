-- Expiring share links for one exact file revision.
--
-- ELI5: a share link is a locker key handed to someone outside freightctl.
-- The locker holds one exact, verified version of one file. The key stops
-- working at its expiry time, after its last allowed download, after five
-- wrong passcodes, or the moment its creator recalls it. It also stops when
-- the creator's own credential or authority changes, because the link only
-- ever borrows the creator's read authority and never outlives it. A second
-- secret, the passcode, travels by another channel. Each download attempt is
-- a retrieval row: "admitted" when the passcode is accepted (one download is
-- used), "started" when bytes begin, then "completed" (freightctl wrote every
-- byte) or "interrupted". A row left admitted or started is an honest
-- "unknown", never a guessed success.

CREATE TABLE file_shares (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, share_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 credential_hash text NOT NULL CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 namespace_root text NOT NULL, authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 file_id uuid NOT NULL,
 file_sha256 text NOT NULL CHECK(file_sha256 ~ '^[0-9a-f]{64}$'),
 file_size bigint NOT NULL CHECK(file_size>=0),
 file_name text NOT NULL CHECK(char_length(file_name) BETWEEN 1 AND 255 AND file_name !~ '[[:cntrl:]/\\]' AND file_name NOT IN ('.','..')),
 recipient text NOT NULL CHECK(char_length(recipient) BETWEEN 1 AND 200 AND recipient !~ '[[:cntrl:]]'),
 secret_hash text NOT NULL CHECK(secret_hash ~ '^[0-9a-f]{64}$'),
 passcode_hash text NOT NULL CHECK(passcode_hash ~ '^[0-9a-f]{64}$' AND passcode_hash<>secret_hash),
 max_downloads integer NOT NULL CHECK(max_downloads BETWEEN 1 AND 20),
 downloads integer NOT NULL CHECK(downloads>=0 AND downloads<=max_downloads),
 failures integer NOT NULL CHECK(failures BETWEEN 0 AND 5),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 days'),
 state text NOT NULL CHECK(state IN ('active','locked','recalled')),
 operation text NOT NULL CHECK(operation IN ('issue','retrieve','fail','recall')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,share_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='locked')=(failures=5))
);
CREATE UNIQUE INDEX file_shares_secret ON file_shares(secret_hash);
CREATE UNIQUE INDEX file_shares_event ON file_shares(tenant_id,partner_id,changed_event_id);
CREATE INDEX file_shares_actor ON file_shares(tenant_id,partner_id,actor_id,created_at DESC);

CREATE TABLE file_share_retrievals (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, share_id uuid NOT NULL,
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
 UNIQUE(tenant_id,partner_id,share_id,ordinal),
 FOREIGN KEY(tenant_id,partner_id,share_id) REFERENCES file_shares(tenant_id,partner_id,share_id),
 FOREIGN KEY(tenant_id,partner_id,admitted_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,finished_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='admitted')=(started_event_id IS NULL) AND (started_event_id IS NULL)=(started_at IS NULL)),
 CHECK((state IN ('admitted','started'))=(finished_event_id IS NULL) AND (finished_event_id IS NULL)=(finished_at IS NULL)),
 CHECK(state IN ('completed','interrupted') OR bytes_sent=0)
);

CREATE TABLE file_share_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 share_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=4096),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,share_id) REFERENCES file_shares(tenant_id,partner_id,share_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['file_shares','file_share_retrievals','file_share_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- A share is visible to its creator, or to a request presenting the link
-- secret's digest (before the creator's credential is known). Writing is the
-- creator only: retrievals run under the creator's own credential.
CREATE POLICY share_reader ON file_shares AS RESTRICTIVE FOR SELECT
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY share_insert ON file_shares AS RESTRICTIVE FOR INSERT
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY share_update ON file_shares AS RESTRICTIVE FOR UPDATE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY retrieval_identity ON file_share_retrievals AS RESTRICTIVE
 USING(EXISTS(SELECT 1 FROM file_shares s WHERE (s.tenant_id,s.partner_id,s.share_id)=(file_share_retrievals.tenant_id,file_share_retrievals.partner_id,file_share_retrievals.share_id)))
 WITH CHECK(EXISTS(SELECT 1 FROM file_shares s WHERE (s.tenant_id,s.partner_id,s.share_id)=(file_share_retrievals.tenant_id,file_share_retrievals.partner_id,file_share_retrievals.share_id)
  AND s.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid));
CREATE POLICY command_identity ON file_share_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON file_shares,file_share_retrievals,file_share_commands TO freightctl_runtime;
GRANT UPDATE(downloads,failures,state,operation,revision,changed_event_id) ON file_shares TO freightctl_runtime;
GRANT UPDATE(state,bytes_sent,started_event_id,started_at,finished_event_id,finished_at) ON file_share_retrievals TO freightctl_runtime;

-- Every share row change carries an exact FileShareChanged event by the
-- creator, and only these transitions exist:
--   issue     new active share, nothing used yet, expiry 5 minutes..30 days
--   retrieve  active and unexpired: one more download, failures cleared
--   fail      active: one more wrong passcode; the fifth locks the link
--   recall    active or locked -> recalled, forever
CREATE FUNCTION freightctl_file_share_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.share_id AND kind='FileShareChanged';
 p:=e.payload;
 IF p IS NULL OR me IS DISTINCT FROM NEW.actor_id OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['downloads','expires_at','failures','file_id','file_name','file_sha256','max_downloads','operation','recipient','retrieval_id','revision','share_id','state']::text[]
  OR p->>'share_id' IS DISTINCT FROM NEW.share_id::text OR p->>'file_id' IS DISTINCT FROM NEW.file_id::text OR p->>'file_sha256' IS DISTINCT FROM NEW.file_sha256 OR p->>'file_name' IS DISTINCT FROM NEW.file_name
  OR p->>'recipient' IS DISTINCT FROM NEW.recipient OR p->>'max_downloads' IS DISTINCT FROM NEW.max_downloads::text OR p->>'downloads' IS DISTINCT FROM NEW.downloads::text
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='retrieve')<>(jsonb_typeof(p->'retrieval_id')='string') THEN
  RAISE EXCEPTION 'share change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'issue' OR NEW.state<>'active' OR NEW.downloads<>0 OR NEW.failures<>0
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR NEW.expires_at<NEW.created_at+interval '5 minutes' THEN
   RAISE EXCEPTION 'a share starts active, unused and with a real expiry' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.files f WHERE (f.tenant_id,f.partner_id,f.file_id,f.sha256,f.size_bytes)=(NEW.tenant_id,NEW.partner_id,NEW.file_id,NEW.file_sha256,NEW.file_size))
   OR NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.namespace_root,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision)
    AND c.revoked_at IS NULL AND 'read'=ANY(c.permissions) AND 'deliver'=ANY(c.permissions)) THEN
   RAISE EXCEPTION 'a share binds its creator''s current credential and an exact file revision' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.share_id,NEW.actor_id,NEW.credential_hash,NEW.namespace_root,NEW.authority_revision,NEW.file_id,NEW.file_sha256,NEW.file_size,NEW.file_name,NEW.recipient,NEW.secret_hash,NEW.passcode_hash,NEW.max_downloads,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.share_id,OLD.actor_id,OLD.credential_hash,OLD.namespace_root,OLD.authority_revision,OLD.file_id,OLD.file_sha256,OLD.file_size,OLD.file_name,OLD.recipient,OLD.secret_hash,OLD.passcode_hash,OLD.max_downloads,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a share''s binding is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='retrieve' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.downloads=OLD.downloads+1 AND NEW.failures=0 AND OLD.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'invalid share retrieval' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (OLD.state='active' AND NEW.downloads=OLD.downloads AND NEW.failures=OLD.failures+1 AND NEW.state=CASE WHEN NEW.failures=5 THEN 'locked' ELSE 'active' END) THEN
  RAISE EXCEPTION 'invalid share passcode failure' USING ERRCODE='23514';
 ELSIF NEW.operation='recall' AND NOT (OLD.state IN ('active','locked') AND NEW.state='recalled' AND NEW.downloads=OLD.downloads AND NEW.failures=0) THEN
  RAISE EXCEPTION 'invalid share recall' USING ERRCODE='23514';
 ELSIF NEW.operation='issue' THEN
  RAISE EXCEPTION 'a share is issued once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_share_guard BEFORE INSERT OR UPDATE ON file_shares FOR EACH ROW EXECUTE FUNCTION freightctl_file_share_guard();
-- A locked share has failures=5 (table CHECK); recall clears it to 0, since
-- a recalled link never takes another passcode.

-- A retrieval is admitted in the same transaction as the share's retrieve
-- change that counted it. Its bytes may start once, within 60 seconds of
-- admission (the download ticket), and it finishes once. Each step carries
-- its own exact event.
CREATE FUNCTION freightctl_file_share_retrieval_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE s public.file_shares;p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO s FROM public.file_shares WHERE (tenant_id,partner_id,share_id)=(NEW.tenant_id,NEW.partner_id,NEW.share_id);
 IF TG_OP='INSERT' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.admitted_event_id,me,'FileShareChanged');
  IF s.changed_event_id IS DISTINCT FROM NEW.admitted_event_id OR s.operation<>'retrieve' OR s.downloads<>NEW.ordinal
   OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR NEW.state<>'admitted'
   OR NEW.admitted_at<clock_timestamp()-interval '1 minute' OR NEW.admitted_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a retrieval is admitted with the share change that counted it' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.share_id,NEW.retrieval_id,NEW.ordinal,NEW.admitted_event_id,NEW.admitted_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.share_id,OLD.retrieval_id,OLD.ordinal,OLD.admitted_event_id,OLD.admitted_at) THEN
  RAISE EXCEPTION 'a retrieval''s admission is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.state='admitted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.share_id,'FileShareRetrievalStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR s.state<>'active' OR s.expires_at<=clock_timestamp() OR NEW.started_at<OLD.admitted_at OR NEW.started_at>clock_timestamp()
   OR NEW.started_at>OLD.admitted_at+interval '60 seconds' THEN
   RAISE EXCEPTION 'a retrieval starts once, within its 60-second ticket' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.finished_event_id,me,NEW.share_id,'FileShareRetrievalFinished');
 IF OLD.state<>'started' OR NEW.state NOT IN ('completed','interrupted') OR (NEW.started_event_id,NEW.started_at) IS DISTINCT FROM (OLD.started_event_id,OLD.started_at)
  OR NEW.bytes_sent>s.file_size OR (NEW.state='completed')<>(NEW.bytes_sent=s.file_size)
  OR p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['bytes_sent','retrieval_id','state']::text[]
  OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'bytes_sent' IS DISTINCT FROM NEW.bytes_sent::text
  OR NEW.finished_at<OLD.started_at OR NEW.finished_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a retrieval finishes once, with its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_share_retrieval_guard BEFORE INSERT OR UPDATE ON file_share_retrievals FOR EACH ROW EXECUTE FUNCTION freightctl_file_share_retrieval_guard();
CREATE FUNCTION freightctl_file_share_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'share command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.share_id,'FileShareChanged')) THEN
  RAISE EXCEPTION 'share command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_share_command_guard BEFORE INSERT OR UPDATE OR DELETE ON file_share_commands FOR EACH ROW EXECUTE FUNCTION freightctl_file_share_command_guard();
REVOKE ALL ON FUNCTION freightctl_file_share_guard(),freightctl_file_share_retrieval_guard(),freightctl_file_share_command_guard() FROM PUBLIC;
