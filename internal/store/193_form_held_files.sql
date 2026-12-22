-- Migration 193: a form's file may wait for its checks.
--
-- A workspace can hold every new file until its contents were checked and
-- somebody released it (migration 10). A secure form accepted a submission
-- only once its file was in the form's inbox, and a held file is not there
-- yet: it has just its place reserved. So in such a workspace every
-- submission failed after its bytes were stored: the submitter saw an error
-- and the workflow never started.
--
-- Think of a parcel that goes through a scanner before it reaches a desk.
-- The clerk can stamp the sender's receipt as soon as the parcel is in the
-- locked room with that desk written on it; work on it begins once it gets
-- there. So a submission is now accepted when its exact bytes are either in
-- the inbox, or held by their check with exactly that place in the inbox
-- reserved. It still starts only with a workflow run on that very file, and
-- a run needs a file that was released.
CREATE INDEX secure_form_submissions_file ON secure_form_submissions(tenant_id,partner_id,file_id) WHERE file_id IS NOT NULL;

-- Migration 92's guard with that second way to be accepted.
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
   OR NEW.accepted_at<OLD.received_at OR NEW.accepted_at>clock_timestamp() OR NEW.accepted_at>OLD.received_at+interval '1 hour' THEN
   RAISE EXCEPTION 'a submission is accepted once, for its exact declared bytes in the form''s inbox or held for it, within an hour' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.state='accepted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.form_id,'SecureFormSubmissionStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['run_id','submission_id']::text[]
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
REVOKE ALL ON FUNCTION freightctl_secure_form_submission_guard() FROM PUBLIC;
