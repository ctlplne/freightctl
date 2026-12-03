-- Secure forms: a public page that collects typed fields and one file and
-- starts an approved workflow run with them.
--
-- ELI5: a secure form is a locked drop box with a printed form taped to it.
-- Its owner chooses the questions, the kind of file it takes and how big it
-- may be, the folder the box empties into, and the exact approved workflow
-- that handles each delivery. Anyone holding the form's link can fill it in.
-- The box checks every answer and the file before it accepts anything, keeps
-- the exact bytes it received, and then starts that one workflow, still
-- under its owner's authority. The link only borrows the owner's authority
-- and never outlives it: if the owner's credential or authority changes, the
-- box stops accepting. The owner can close it at any time.
--
-- A submission moves through three recorded steps, each with its own event:
--   received  the answers and the file's declared name, size and SHA-256
--   accepted  the exact bytes are durably stored and match the declaration
--   started   the workflow run for those bytes exists
-- A crash between steps leaves an honest earlier state that a retry of the
-- same submission finishes; it never leaves a run without its submission.

CREATE TABLE secure_forms (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, form_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 credential_hash text NOT NULL CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 title text NOT NULL CHECK(char_length(title) BETWEEN 1 AND 120 AND title !~ '[[:cntrl:]]' AND btrim(title)=title),
 instructions text NOT NULL CHECK(char_length(instructions)<=2000 AND instructions !~ '[\x01-\x09\x0b-\x1f\x7f]'),
 fields jsonb NOT NULL CHECK(jsonb_typeof(fields)='array' AND jsonb_array_length(fields)<=24 AND octet_length(fields::text)<=16384),
 inbox text NOT NULL CHECK(inbox ~ '^/' AND char_length(inbox)<=1024),
 max_bytes bigint NOT NULL CHECK(max_bytes BETWEEN 1 AND 10737418240),
 extensions text[] NOT NULL CHECK(cardinality(extensions) BETWEEN 1 AND 16),
 workflow_id uuid NOT NULL, workflow_version integer NOT NULL CHECK(workflow_version>0),
 workflow_hash text NOT NULL CHECK(workflow_hash ~ '^[0-9a-f]{64}$'),
 secret_hash text NOT NULL CHECK(secret_hash ~ '^[0-9a-f]{64}$'),
 max_submissions integer NOT NULL CHECK(max_submissions BETWEEN 1 AND 10000),
 submissions integer NOT NULL CHECK(submissions>=0 AND submissions<=max_submissions),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>=created_at+interval '1 hour' AND expires_at<=created_at+interval '90 days'),
 state text NOT NULL CHECK(state IN ('active','closed')),
 operation text NOT NULL CHECK(operation IN ('publish','submit','close')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,workflow_id,workflow_version) REFERENCES workflow_revisions(tenant_id,partner_id,workflow_id,version),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX secure_forms_secret ON secure_forms(secret_hash);
CREATE UNIQUE INDEX secure_forms_event ON secure_forms(tenant_id,partner_id,changed_event_id);
CREATE INDEX secure_forms_actor ON secure_forms(tenant_id,partner_id,actor_id,created_at DESC);

CREATE TABLE secure_form_submissions (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, submission_id uuid NOT NULL,
 form_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 10000),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 answers jsonb NOT NULL CHECK(jsonb_typeof(answers)='object' AND octet_length(answers::text)<=32768),
 file_name text NOT NULL CHECK(char_length(file_name) BETWEEN 1 AND 255 AND file_name !~ '[[:cntrl:]/\\]' AND file_name NOT IN ('.','..')),
 file_size bigint NOT NULL CHECK(file_size>=0),
 file_sha256 text NOT NULL CHECK(file_sha256 ~ '^[0-9a-f]{64}$'),
 file_id uuid,
 run_id uuid,
 state text NOT NULL CHECK(state IN ('received','accepted','started')),
 received_event_id uuid NOT NULL, received_at timestamptz NOT NULL,
 accepted_event_id uuid, accepted_at timestamptz,
 started_event_id uuid, started_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,submission_id),
 UNIQUE(tenant_id,partner_id,form_id,ordinal),
 UNIQUE(tenant_id,partner_id,form_id,request_hash),
 FOREIGN KEY(tenant_id,partner_id,form_id) REFERENCES secure_forms(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,run_id) REFERENCES workflow_runs(tenant_id,partner_id,run_id),
 FOREIGN KEY(tenant_id,partner_id,received_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,accepted_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='received')=(file_id IS NULL) AND (file_id IS NULL)=(accepted_event_id IS NULL) AND (accepted_event_id IS NULL)=(accepted_at IS NULL)),
 CHECK((state<>'started')=(run_id IS NULL) AND (run_id IS NULL)=(started_event_id IS NULL) AND (started_event_id IS NULL)=(started_at IS NULL))
);
CREATE UNIQUE INDEX secure_form_submissions_run ON secure_form_submissions(tenant_id,partner_id,run_id) WHERE run_id IS NOT NULL;

CREATE TABLE secure_form_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 form_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=20480),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,form_id) REFERENCES secure_forms(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['secure_forms','secure_form_submissions','secure_form_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- A form is visible to its owner, or to a request presenting the link
-- secret's digest (before the owner's credential is known). Every write is
-- the owner's: submissions run under the owner's own credential.
CREATE POLICY form_reader ON secure_forms AS RESTRICTIVE FOR SELECT
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY form_insert ON secure_forms AS RESTRICTIVE FOR INSERT
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY form_update ON secure_forms AS RESTRICTIVE FOR UPDATE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY submission_identity ON secure_form_submissions AS RESTRICTIVE
 USING(EXISTS(SELECT 1 FROM secure_forms f WHERE (f.tenant_id,f.partner_id,f.form_id)=(secure_form_submissions.tenant_id,secure_form_submissions.partner_id,secure_form_submissions.form_id)
  AND f.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid))
 WITH CHECK(EXISTS(SELECT 1 FROM secure_forms f WHERE (f.tenant_id,f.partner_id,f.form_id)=(secure_form_submissions.tenant_id,secure_form_submissions.partner_id,secure_form_submissions.form_id)
  AND f.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid));
CREATE POLICY command_identity ON secure_form_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON secure_forms,secure_form_submissions,secure_form_commands TO freightctl_runtime;
GRANT UPDATE(submissions,state,operation,revision,changed_event_id) ON secure_forms TO freightctl_runtime;
GRANT UPDATE(file_id,run_id,state,accepted_event_id,accepted_at,started_event_id,started_at) ON secure_form_submissions TO freightctl_runtime;

-- Every form row change carries an exact SecureFormChanged event by the
-- owner, and only these transitions exist:
--   publish  new active form, nothing submitted, bound to the owner's current
--            credential (root /, write, read and workflow_execute), an
--            existing inbox folder and an approved workflow version the
--            owner holds, with sorted distinct lowercase extensions
--   submit   active and unexpired: one more submission, within the limit
--   close    active -> closed, forever
CREATE FUNCTION freightctl_secure_form_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.form_id AND kind='SecureFormChanged';
 p:=e.payload;
 IF p IS NULL OR me IS DISTINCT FROM NEW.actor_id OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['expires_at','extensions','fields_sha256','form_id','inbox','max_bytes','max_submissions','operation','revision','state','submission_id','submissions','title','workflow_hash','workflow_id','workflow_version']::text[]
  OR p->>'form_id' IS DISTINCT FROM NEW.form_id::text OR p->>'title' IS DISTINCT FROM NEW.title OR p->>'inbox' IS DISTINCT FROM NEW.inbox
  OR p->>'fields_sha256' IS DISTINCT FROM encode(sha256(convert_to(NEW.fields::text,'UTF8')),'hex')
  OR p->'extensions' IS DISTINCT FROM to_jsonb(NEW.extensions) OR p->>'max_bytes' IS DISTINCT FROM NEW.max_bytes::text
  OR p->>'workflow_id' IS DISTINCT FROM NEW.workflow_id::text OR p->>'workflow_version' IS DISTINCT FROM NEW.workflow_version::text OR p->>'workflow_hash' IS DISTINCT FROM NEW.workflow_hash
  OR p->>'max_submissions' IS DISTINCT FROM NEW.max_submissions::text OR p->>'submissions' IS DISTINCT FROM NEW.submissions::text
  OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='submit')<>(jsonb_typeof(p->'submission_id')='string') THEN
  RAISE EXCEPTION 'form change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'publish' OR NEW.state<>'active' OR NEW.submissions<>0
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR NEW.extensions<>ARRAY(SELECT DISTINCT x FROM unnest(NEW.extensions) x ORDER BY 1)
   OR EXISTS(SELECT 1 FROM unnest(NEW.extensions) x WHERE x !~ '^\.[a-z0-9]{1,10}$') THEN
   RAISE EXCEPTION 'a form starts active, unused, with a real expiry and sorted extensions' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.credential_hash,NEW.authority_revision)
    AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND ARRAY['read','write','workflow_execute']::text[] <@ c.permissions)
   OR NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,NEW.inbox,'dir',false))
   OR NOT EXISTS(SELECT 1 FROM public.workflow_revisions w WHERE (w.tenant_id,w.partner_id,w.workflow_id,w.version,w.definition_hash,w.actor_id,w.state)=(NEW.tenant_id,NEW.partner_id,NEW.workflow_id,NEW.workflow_version,NEW.workflow_hash,NEW.actor_id,'approved')) THEN
   RAISE EXCEPTION 'a form binds its owner''s current credential, an existing inbox and an approved workflow' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.form_id,NEW.actor_id,NEW.credential_hash,NEW.authority_revision,NEW.title,NEW.instructions,NEW.fields,NEW.inbox,NEW.max_bytes,NEW.extensions,NEW.workflow_id,NEW.workflow_version,NEW.workflow_hash,NEW.secret_hash,NEW.max_submissions,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.form_id,OLD.actor_id,OLD.credential_hash,OLD.authority_revision,OLD.title,OLD.instructions,OLD.fields,OLD.inbox,OLD.max_bytes,OLD.extensions,OLD.workflow_id,OLD.workflow_version,OLD.workflow_hash,OLD.secret_hash,OLD.max_submissions,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a form''s binding is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='submit' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.submissions=OLD.submissions+1 AND OLD.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'invalid form submission count' USING ERRCODE='23514';
 ELSIF NEW.operation='close' AND NOT (OLD.state='active' AND NEW.state='closed' AND NEW.submissions=OLD.submissions) THEN
  RAISE EXCEPTION 'invalid form close' USING ERRCODE='23514';
 ELSIF NEW.operation='publish' THEN
  RAISE EXCEPTION 'a form is published once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER secure_form_guard BEFORE INSERT OR UPDATE ON secure_forms FOR EACH ROW EXECUTE FUNCTION freightctl_secure_form_guard();

-- A submission is received in the same transaction as the form's submit
-- change that counted it, with that change's event. It is accepted once,
-- for a stored file whose exact size and SHA-256 match the declaration and
-- that is published inside the form's inbox, while the form is still open.
-- It is started once, for a workflow run of the form's exact workflow
-- version on that same file by the form's owner. Each step has its event.
CREATE FUNCTION freightctl_secure_form_submission_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f public.secure_forms;p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO f FROM public.secure_forms WHERE (tenant_id,partner_id,form_id)=(NEW.tenant_id,NEW.partner_id,NEW.form_id);
 IF f.actor_id IS DISTINCT FROM me THEN
  RAISE EXCEPTION 'only the form''s owner records its submissions' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.received_event_id,me,NEW.form_id,'SecureFormChanged');
  IF f.changed_event_id IS DISTINCT FROM NEW.received_event_id OR f.operation<>'submit' OR f.submissions<>NEW.ordinal
   OR p->>'submission_id' IS DISTINCT FROM NEW.submission_id::text OR NEW.state<>'received'
   OR NEW.file_size>f.max_bytes OR NOT EXISTS(SELECT 1 FROM unnest(f.extensions) x WHERE right(lower(NEW.file_name),char_length(x))=x AND char_length(NEW.file_name)>char_length(x))
   OR NEW.received_at<clock_timestamp()-interval '1 minute' OR NEW.received_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a submission is received with the form change that counted it, within the form''s file limits' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.submission_id,NEW.form_id,NEW.ordinal,NEW.request_hash,NEW.answers,NEW.file_name,NEW.file_size,NEW.file_sha256,NEW.received_event_id,NEW.received_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.submission_id,OLD.form_id,OLD.ordinal,OLD.request_hash,OLD.answers,OLD.file_name,OLD.file_size,OLD.file_sha256,OLD.received_event_id,OLD.received_at) THEN
  RAISE EXCEPTION 'a submission''s answers and declaration are immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.state='received' AND NEW.state='accepted' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.accepted_event_id,me,NEW.form_id,'SecureFormSubmissionAccepted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['file_id','path','submission_id']::text[]
   OR p->>'submission_id' IS DISTINCT FROM NEW.submission_id::text OR p->>'file_id' IS DISTINCT FROM NEW.file_id::text
   OR f.state<>'active' OR f.expires_at<=clock_timestamp()
   OR NOT EXISTS(SELECT 1 FROM public.files x WHERE (x.tenant_id,x.partner_id,x.file_id,x.sha256,x.size_bytes)=(NEW.tenant_id,NEW.partner_id,NEW.file_id,NEW.file_sha256,NEW.file_size))
   OR NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted,n.file_id)=(NEW.tenant_id,NEW.partner_id,p->>'path','file',false,NEW.file_id)
    AND public.freightctl_path_within(n.path,f.inbox) AND n.path<>f.inbox)
   OR NEW.accepted_at<OLD.received_at OR NEW.accepted_at>clock_timestamp() OR NEW.accepted_at>OLD.received_at+interval '1 hour' THEN
   RAISE EXCEPTION 'a submission is accepted once, for its exact declared bytes in the form''s inbox, within an hour' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.state='accepted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.form_id,'SecureFormSubmissionStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['run_id','submission_id']::text[]
   OR p->>'submission_id' IS DISTINCT FROM NEW.submission_id::text OR p->>'run_id' IS DISTINCT FROM NEW.run_id::text
   OR NEW.file_id IS DISTINCT FROM OLD.file_id OR (NEW.accepted_event_id,NEW.accepted_at) IS DISTINCT FROM (OLD.accepted_event_id,OLD.accepted_at)
   OR NOT EXISTS(SELECT 1 FROM public.workflow_runs r WHERE (r.tenant_id,r.partner_id,r.run_id,r.actor_id,r.workflow_id,r.workflow_version,r.workflow_hash,r.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.run_id,f.actor_id,f.workflow_id,f.workflow_version,f.workflow_hash,NEW.file_id))
   OR NEW.started_at<OLD.accepted_at OR NEW.started_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a submission starts once, as its form''s exact workflow on its exact file' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'invalid submission transition' USING ERRCODE='23514';
END $$;
CREATE TRIGGER secure_form_submission_guard BEFORE INSERT OR UPDATE ON secure_form_submissions FOR EACH ROW EXECUTE FUNCTION freightctl_secure_form_submission_guard();

CREATE FUNCTION freightctl_secure_form_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'form command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.form_id,'SecureFormChanged')) THEN
  RAISE EXCEPTION 'form command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER secure_form_command_guard BEFORE INSERT OR UPDATE OR DELETE ON secure_form_commands FOR EACH ROW EXECUTE FUNCTION freightctl_secure_form_command_guard();
CREATE FUNCTION freightctl_secure_form_submission_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'form submissions are never deleted' USING ERRCODE='23514';
END $$;
CREATE TRIGGER secure_form_submission_keep BEFORE DELETE ON secure_form_submissions FOR EACH ROW EXECUTE FUNCTION freightctl_secure_form_submission_immutable();
CREATE TRIGGER secure_form_keep BEFORE DELETE ON secure_forms FOR EACH ROW EXECUTE FUNCTION freightctl_secure_form_submission_immutable();
REVOKE ALL ON FUNCTION freightctl_secure_form_guard(),freightctl_secure_form_submission_guard(),freightctl_secure_form_command_guard(),freightctl_secure_form_submission_immutable() FROM PUBLIC;
