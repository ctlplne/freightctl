-- Migration 196: a file sent through a form link can continue where it stopped.
--
-- Somebody with only a form link had to send a file in one piece and within
-- an hour. When the line broke at 95 percent, they began at zero. Accounts
-- have long had better: a ticket that keeps the pieces that arrived, like a
-- coat check. Now a submission can have such a ticket too. It belongs to the
-- form's owner, as the file will, and is good for that one submission and
-- its declared bytes. A submission has a day to get its file, sent either
-- way, and never more than one open ticket.
ALTER TABLE upload_sessions ADD COLUMN submission_id uuid;
ALTER TABLE upload_sessions ADD CONSTRAINT upload_submission FOREIGN KEY(tenant_id,partner_id,submission_id) REFERENCES secure_form_submissions(tenant_id,partner_id,submission_id);
CREATE UNIQUE INDEX upload_one_open_per_submission ON upload_sessions(tenant_id,partner_id,submission_id) WHERE state='open' AND submission_id IS NOT NULL;
CREATE INDEX upload_by_submission ON upload_sessions(tenant_id,partner_id,submission_id) WHERE submission_id IS NOT NULL;

-- Migration 192's guard with the rules for such a ticket added.
CREATE OR REPLACE FUNCTION freightctl_upload_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE kind text; happened timestamptz;
BEGIN
 SELECT e.kind,e.happened_at INTO kind,happened FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id;
 IF TG_OP='INSERT' AND (kind IS DISTINCT FROM 'UploadSessionCreated' OR NEW.state<>'open' OR NEW.revision<>1 OR NEW.committed_offset<>0 OR NEW.chunk_count<>0 OR NEW.storage_id='') THEN
  RAISE EXCEPTION 'upload requires its creation event' USING ERRCODE='23514';
 END IF;
 -- Every new ticket ends by itself: one hour to 30 days after it began (a
 -- minute either way covers the time the creating transaction takes).
 IF TG_OP='INSERT' AND (NEW.expires_at IS NULL OR NEW.expires_at NOT BETWEEN happened+interval '59 minutes' AND happened+interval '30 days 1 minute') THEN
  RAISE EXCEPTION 'an upload must expire within its bounds' USING ERRCODE='23514';
 END IF;
 -- A form's ticket is for one submission that still waits for its file, in
 -- its form's owner's name and for exactly the declared bytes.
 IF TG_OP='INSERT' AND NEW.submission_id IS NOT NULL AND (NEW.segment_size IS NOT NULL OR NOT EXISTS(SELECT 1 FROM secure_form_submissions s
  JOIN secure_forms f ON (f.tenant_id,f.partner_id,f.form_id)=(s.tenant_id,s.partner_id,s.form_id)
  WHERE (s.tenant_id,s.partner_id,s.submission_id)=(NEW.tenant_id,NEW.partner_id,NEW.submission_id) AND s.state='received' AND f.actor_id=NEW.actor_id
  AND s.file_size=NEW.expected_size AND s.file_sha256=NEW.expected_sha256)) THEN
  RAISE EXCEPTION 'a form upload is for one waiting submission and its declared bytes' USING ERRCODE='23514';
 END IF;
 -- The server refuses an expired ticket at the moment it expires; this
 -- backstop allows five minutes for a piece or completion already under way.
 IF TG_OP='UPDATE' AND kind IN ('UploadCheckpointed','UploadCompleted') AND OLD.expires_at IS NOT NULL AND clock_timestamp()>=OLD.expires_at+interval '5 minutes' THEN
  RAISE EXCEPTION 'an expired upload takes no more bytes' USING ERRCODE='23514';
 END IF;
 -- Only the clock ends a ticket this way, and only once its time is up.
 IF TG_OP='UPDATE' AND kind='UploadExpired' AND (NEW.state<>'aborted' OR OLD.expires_at IS NULL OR clock_timestamp()<OLD.expires_at) THEN
  RAISE EXCEPTION 'an upload expires only when its time is up' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND kind='UploadCheckpointed' AND NEW.segment_size IS NULL AND NOT EXISTS(SELECT 1 FROM events e
  WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.payload->>'chunk_offset'=OLD.committed_offset::text AND e.payload->>'chunk_size'=(NEW.committed_offset-OLD.committed_offset)::text) THEN
  RAISE EXCEPTION 'checkpoint must extend the exact contiguous prefix' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND kind='UploadCheckpointed' AND NEW.segment_size IS NOT NULL AND NOT EXISTS(SELECT 1 FROM events e
  WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.payload->>'chunk_size'=(NEW.committed_offset-OLD.committed_offset)::text
  AND freightctl_upload_segment_fits(NEW.segment_size,NEW.expected_size,e.payload->>'chunk_offset',e.payload->>'chunk_size')) THEN
  RAISE EXCEPTION 'checkpoint must add one aligned segment' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND (OLD.state<>'open' OR NEW.revision<>OLD.revision+1 OR
  (NEW.tenant_id,NEW.partner_id,NEW.upload_id) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.upload_id) OR
  (NEW.actor_id,NEW.namespace_root,NEW.authority_revision,NEW.target,NEW.expected_size,NEW.expected_sha256,NEW.storage_id) IS DISTINCT FROM (OLD.actor_id,OLD.namespace_root,OLD.authority_revision,OLD.target,OLD.expected_size,OLD.expected_sha256,OLD.storage_id) OR
  NEW.segment_size IS DISTINCT FROM OLD.segment_size OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.submission_id IS DISTINCT FROM OLD.submission_id OR
  kind NOT IN ('UploadCheckpointed','UploadCompleted','UploadAborted','UploadRejected','UploadExpired') OR
  (kind='UploadCheckpointed' AND (NEW.state<>'open' OR NEW.committed_offset<=OLD.committed_offset OR NEW.chunk_count<>OLD.chunk_count+1)) OR
  (kind<>'UploadCheckpointed' AND (NEW.committed_offset<>OLD.committed_offset OR NEW.chunk_count<>OLD.chunk_count)) OR
  (kind='UploadCompleted' AND NEW.state<>'completed') OR (kind='UploadAborted' AND NEW.state<>'aborted') OR (kind='UploadRejected' AND NEW.state<>'rejected')) THEN
  RAISE EXCEPTION 'invalid upload transition' USING ERRCODE='23514';
 END IF;
 IF NEW.state='completed' AND NOT EXISTS(SELECT 1 FROM files f JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(f.tenant_id,f.partner_id,f.accepted_event_id)
  WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND f.size_bytes=NEW.expected_size AND f.sha256=NEW.expected_sha256
  AND e.actor_id=NEW.actor_id AND e.payload->>'upload_session_id'=NEW.upload_id::text AND e.payload->>'storage_id'=NEW.storage_id) THEN
  RAISE EXCEPTION 'completed upload requires its exact accepted revision' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id
  AND e.payload->>'storage_id'=NEW.storage_id AND e.payload->>'namespace_root'=NEW.namespace_root AND e.payload->>'authority_revision'=NEW.authority_revision::text
  AND e.payload->'target'=NEW.target AND e.payload->>'expected_size'=NEW.expected_size::text AND e.payload->>'expected_sha256'=NEW.expected_sha256
  AND e.payload->>'committed_offset'=NEW.committed_offset::text AND e.payload->>'chunk_count'=NEW.chunk_count::text
  AND e.payload->>'segment_size' IS NOT DISTINCT FROM NEW.segment_size::text
  AND e.payload->>'expires_at_us' IS NOT DISTINCT FROM (extract(epoch FROM NEW.expires_at)*1000000)::bigint::text
  AND e.payload->>'submission_id' IS NOT DISTINCT FROM NEW.submission_id::text
  AND e.payload->>'state'=NEW.state AND e.payload->>'file_id'=coalesce(NEW.file_id::text,'') AND e.payload->>'revision'=NEW.revision::text) THEN
  RAISE EXCEPTION 'upload projection requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

-- Migration 195's guard with a day instead of an hour.
CREATE OR REPLACE FUNCTION freightctl_secure_form_submission_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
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
   -- A place inside the inbox: the file is there, or its open check
   -- publishes it exactly there on release. "Unknown" counts as no.
   OR NOT coalesce(public.freightctl_path_within(p->>'path',f.inbox) AND p->>'path'<>f.inbox,false)
   OR NOT (EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted,n.file_id)=(NEW.tenant_id,NEW.partner_id,p->>'path','file',false,NEW.file_id))
    OR EXISTS(SELECT 1 FROM public.file_checks c WHERE (c.tenant_id,c.partner_id,c.file_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id,me) AND c.state<>'released'
     AND c.binding->>'namespace_root'='/' AND c.binding->'target'->>'operation'='publish'
     AND c.binding->'target'->>'path'=p->>'path' AND c.binding->'target'->>'file_id'=NEW.file_id::text))
   OR NEW.accepted_at<OLD.received_at OR NEW.accepted_at>clock_timestamp() OR NEW.accepted_at>OLD.received_at+interval '24 hours' THEN
   RAISE EXCEPTION 'a submission is accepted once, for its exact declared bytes in the form''s inbox or held for it, within an hour' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.state='accepted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.form_id,'SecureFormSubmissionStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p-'operated_by') ORDER BY 1)<>ARRAY['run_id','submission_id']::text[]
   OR p->>'submission_id' IS DISTINCT FROM NEW.submission_id::text OR p->>'run_id' IS DISTINCT FROM NEW.run_id::text
   OR NEW.file_id IS DISTINCT FROM OLD.file_id OR (NEW.accepted_event_id,NEW.accepted_at) IS DISTINCT FROM (OLD.accepted_event_id,OLD.accepted_at)
   OR NOT EXISTS(SELECT 1 FROM public.workflow_runs r WHERE (r.tenant_id,r.partner_id,r.run_id,r.actor_id,r.workflow_id,r.workflow_version,r.workflow_hash,r.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.run_id,f.actor_id,f.workflow_id,f.workflow_version,f.workflow_hash,NEW.file_id))
   -- Accepted while held, it starts only once the check released it.
   OR EXISTS(SELECT 1 FROM public.file_checks c WHERE (c.tenant_id,c.partner_id,c.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND c.state<>'released')
   OR NEW.started_at<OLD.accepted_at OR NEW.started_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a submission starts once, as its form''s exact workflow on its exact released file' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'invalid submission transition' USING ERRCODE='23514';
END $$;
