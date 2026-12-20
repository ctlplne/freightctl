-- Migration 182: an optional passcode on top of a secure form's link.
--
-- A form link is like the key to a drop box: anyone holding it could fill
-- the box. A form may now also ask for a passcode (10 Crockford base32
-- characters, sent separately), like a combination lock under the key. Only
-- its digest is stored, fixed at publishing. A wrong passcode is counted
-- (operation 'fail', with its exact event); the fifth in a row locks the
-- form for 15 minutes, which bounds guessing without letting a stranger with
-- the link close the box for good; a counted submission clears the count.
ALTER TABLE secure_forms
 ADD COLUMN passcode_hash text CHECK(passcode_hash IS NULL OR passcode_hash ~ '^[0-9a-f]{64}$'),
 ADD COLUMN passcode_failures integer NOT NULL DEFAULT 0 CHECK(passcode_failures BETWEEN 0 AND 5),
 ADD COLUMN locked_until timestamptz;
ALTER TABLE secure_forms ADD CONSTRAINT secure_forms_passcode_check
 CHECK((locked_until IS NULL OR passcode_failures=5) AND (passcode_hash IS NOT NULL OR (passcode_failures=0 AND locked_until IS NULL)));
ALTER TABLE secure_forms DROP CONSTRAINT secure_forms_operation_check;
ALTER TABLE secure_forms ADD CONSTRAINT secure_forms_operation_check CHECK(operation IN ('publish','submit','close','fail'));
CREATE OR REPLACE FUNCTION freightctl_secure_form_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.form_id AND kind='SecureFormChanged';
 p:=e.payload;
 IF p IS NULL OR me IS DISTINCT FROM NEW.actor_id OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['expires_at','extensions','fields_sha256','form_id','inbox','locked_until','max_bytes','max_submissions','operation','passcode_failures','passcode_required','revision','state','submission_id','submissions','title','workflow_hash','workflow_id','workflow_version']::text[]
  OR p->>'form_id' IS DISTINCT FROM NEW.form_id::text OR p->>'title' IS DISTINCT FROM NEW.title OR p->>'inbox' IS DISTINCT FROM NEW.inbox
  OR p->>'fields_sha256' IS DISTINCT FROM encode(sha256(convert_to(NEW.fields::text,'UTF8')),'hex')
  OR p->'extensions' IS DISTINCT FROM to_jsonb(NEW.extensions) OR p->>'max_bytes' IS DISTINCT FROM NEW.max_bytes::text
  OR p->>'workflow_id' IS DISTINCT FROM NEW.workflow_id::text OR p->>'workflow_version' IS DISTINCT FROM NEW.workflow_version::text OR p->>'workflow_hash' IS DISTINCT FROM NEW.workflow_hash
  OR p->>'max_submissions' IS DISTINCT FROM NEW.max_submissions::text OR p->>'submissions' IS DISTINCT FROM NEW.submissions::text
  OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='submit')<>(jsonb_typeof(p->'submission_id')='string')
  OR p->'passcode_required' IS DISTINCT FROM to_jsonb(NEW.passcode_hash IS NOT NULL) OR p->>'passcode_failures' IS DISTINCT FROM NEW.passcode_failures::text
  OR (p->>'locked_until')::timestamptz IS DISTINCT FROM NEW.locked_until THEN
  RAISE EXCEPTION 'form change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'publish' OR NEW.state<>'active' OR NEW.submissions<>0 OR NEW.passcode_failures<>0 OR NEW.locked_until IS NOT NULL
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
 IF (NEW.tenant_id,NEW.partner_id,NEW.form_id,NEW.actor_id,NEW.credential_hash,NEW.authority_revision,NEW.title,NEW.instructions,NEW.fields,NEW.inbox,NEW.max_bytes,NEW.extensions,NEW.workflow_id,NEW.workflow_version,NEW.workflow_hash,NEW.secret_hash,NEW.max_submissions,NEW.created_at,NEW.expires_at,NEW.passcode_hash)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.form_id,OLD.actor_id,OLD.credential_hash,OLD.authority_revision,OLD.title,OLD.instructions,OLD.fields,OLD.inbox,OLD.max_bytes,OLD.extensions,OLD.workflow_id,OLD.workflow_version,OLD.workflow_hash,OLD.secret_hash,OLD.max_submissions,OLD.created_at,OLD.expires_at,OLD.passcode_hash)
  OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a form''s binding is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 -- A submission is counted only while no passcode lock holds, and clears
 -- the count of wrong passcodes.
 IF NEW.operation='submit' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.submissions=OLD.submissions+1 AND OLD.expires_at>clock_timestamp()
  AND NEW.passcode_failures=0 AND NEW.locked_until IS NULL AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())) THEN
  RAISE EXCEPTION 'invalid form submission count' USING ERRCODE='23514';
 ELSIF NEW.operation='close' AND NOT (OLD.state='active' AND NEW.state='closed' AND NEW.submissions=OLD.submissions
  AND NEW.passcode_failures=OLD.passcode_failures AND NEW.locked_until IS NOT DISTINCT FROM OLD.locked_until) THEN
  RAISE EXCEPTION 'invalid form close' USING ERRCODE='23514';
 -- A wrong passcode counts once; the fifth in a row locks the form for 15
 -- minutes, and a count that reached five starts again after the lock.
 ELSIF NEW.operation='fail' AND NOT (OLD.passcode_hash IS NOT NULL AND OLD.state='active' AND NEW.state='active' AND NEW.submissions=OLD.submissions
  AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())
  AND NEW.passcode_failures=CASE WHEN OLD.passcode_failures>=5 THEN 1 ELSE OLD.passcode_failures+1 END
  AND (NEW.passcode_failures=5)=(NEW.locked_until IS NOT NULL)
  AND (NEW.locked_until IS NULL OR NEW.locked_until>clock_timestamp() AND NEW.locked_until<=clock_timestamp()+interval '15 minutes')) THEN
  RAISE EXCEPTION 'invalid form passcode failure count' USING ERRCODE='23514';
 ELSIF NEW.operation='publish' THEN
  RAISE EXCEPTION 'a form is published once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_secure_form_guard() FROM PUBLIC;
GRANT UPDATE(passcode_failures,locked_until) ON secure_forms TO freightctl_runtime;
