-- Migration 213: collecting files is as patient as sending them.
--
-- A delivery is tried for about a day since migration 208. A collection was tried
-- eight times, which takes four minutes, and then waited for a person. So the
-- maintenance hour of one partner cost somebody a visit every time.
--
-- ELI5: whoever fetches parcels and finds the gate closed comes back later, too,
-- and does not call the office after the eighth ring.
--
-- A collection is now tried sixty times with the same pauses, as long as its
-- cutoff allows. The cutoff of one that somebody starts by hand may be up to seven
-- days away, as it always could for one that a schedule starts: large files on a
-- slow line need more than an hour.
ALTER TABLE workflow_collection_jobs DROP CONSTRAINT workflow_collection_jobs_attempts_check;
ALTER TABLE workflow_collection_jobs ADD CONSTRAINT workflow_collection_jobs_attempts_check CHECK(attempts BETWEEN 0 AND 60);
CREATE OR REPLACE FUNCTION public.freightctl_collection_job_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e jsonb;d jsonb;n integer;live boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'collection history is immutable' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' AND NOT pg_try_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':workflow-collections',0)) THEN RAISE EXCEPTION 'collection admission guard busy' USING ERRCODE='40001';END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':workflow-collections',0));
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,actor_id,event_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.changed_event_id,NEW.id,'WorkflowCollectionChanged');
 IF e IS NULL OR (e-ARRAY['lease_owner','lease_until','next_at','created_at','deadline_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['tenant_id','partner_id','actor_id','changed_event_id','lease_owner','lease_until','next_at','created_at','deadline_at']) OR e->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR (e->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR (e->>'next_at')::timestamptz IS DISTINCT FROM NEW.next_at OR (e->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at OR (e->>'deadline_at')::timestamptz IS DISTINCT FROM NEW.deadline_at THEN RAISE EXCEPTION 'collection requires its exact journal event' USING ERRCODE='23514';END IF;
 d:=NEW.definition;
 IF (NEW.workflow_id,NEW.workflow_version,NEW.workflow_hash) IS DISTINCT FROM ((d->'workflow'->>'id')::uuid,(d->'workflow'->>'version')::integer,d->'workflow'->>'hash') OR NEW.deadline_at<>(CASE WHEN d ? 'schedule' THEN (d->'schedule'->>'deadline_at')::timestamptz ELSE NEW.created_at+make_interval(secs=>(d->>'timeout_seconds')::integer) END) THEN RAISE EXCEPTION 'collection workflow and cutoff are immutable bindings' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  SELECT count(*) INTO n FROM workflow_collection_jobs WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND state IN ('queued','reading','retry');
  IF NEW.captured OR NEW.state<>'queued' OR NEW.revision<>1 OR NEW.fence<>0 OR NEW.attempts<>0 OR NEW.lease_owner IS NOT NULL OR NEW.manifest IS NOT NULL OR NEW.next_at<>NEW.created_at OR NEW.created_at>clock_timestamp() OR NEW.created_at<clock_timestamp()-interval '10 seconds' OR NEW.deadline_at<=clock_timestamp() OR n>=128 OR freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) IS NOT TRUE THEN RAISE EXCEPTION 'collection begins as an authorized bounded intent' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.id,NEW.workflow_id,NEW.workflow_version,NEW.workflow_hash,NEW.definition,NEW.definition_hash,NEW.created_at,NEW.deadline_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.id,OLD.workflow_id,OLD.workflow_version,OLD.workflow_hash,OLD.definition,OLD.definition_hash,OLD.created_at,OLD.deadline_at) OR NEW.revision<>OLD.revision+1 OR (OLD.manifest IS NOT NULL AND (NEW.manifest,NEW.manifest_hash) IS DISTINCT FROM (OLD.manifest,OLD.manifest_hash)) THEN RAISE EXCEPTION 'collection definition and captured manifest are immutable' USING ERRCODE='23514';END IF;
  IF OLD.manifest IS NULL AND NEW.manifest IS NOT NULL AND (OLD.state<>'reading' OR NEW.state<>'reading' OR NEW.fence<>OLD.fence OR NEW.lease_owner IS DISTINCT FROM OLD.lease_owner) THEN RAISE EXCEPTION 'manifest capture requires the same reading owner' USING ERRCODE='23514';END IF;
  IF NEW.captured IS DISTINCT FROM (OLD.captured OR NEW.state='captured') THEN RAISE EXCEPTION 'durable batch capture cannot be invented or withdrawn' USING ERRCODE='23514';END IF;
  live:=OLD.state='reading' AND OLD.lease_until>clock_timestamp() AND OLD.deadline_at>clock_timestamp();
  IF NEW.state='reading' AND NEW.fence=OLD.fence+1 THEN
   IF NOT (OLD.state IN ('queued','retry','attention') OR (OLD.state='reading' AND OLD.lease_until<=clock_timestamp())) OR OLD.next_at>clock_timestamp() OR OLD.attempts>=60 OR NEW.attempts<>OLD.attempts+1 OR NEW.lease_owner IS NULL OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>clock_timestamp()+interval '31 seconds' OR NEW.lease_until>NEW.deadline_at OR NEW.next_at<>OLD.next_at OR (NEW.manifest,NEW.manifest_hash) IS DISTINCT FROM (OLD.manifest,OLD.manifest_hash) THEN RAISE EXCEPTION 'collection takeover requires original expired lease and attempt budget' USING ERRCODE='23514';END IF;
  ELSIF NEW.state='reading' AND NEW.fence=OLD.fence THEN
   IF NOT live OR NEW.lease_owner IS DISTINCT FROM OLD.lease_owner OR NEW.attempts<>OLD.attempts OR NEW.lease_until<OLD.lease_until OR NEW.lease_until>clock_timestamp()+interval '31 seconds' OR NEW.lease_until>NEW.deadline_at OR NEW.next_at<>OLD.next_at THEN RAISE EXCEPTION 'only live collection owner may renew or capture a manifest' USING ERRCODE='23514';END IF;
  ELSE
   IF NEW.fence<>OLD.fence OR NEW.attempts<>OLD.attempts OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL THEN RAISE EXCEPTION 'collection completion preserves fence and attempt history' USING ERRCODE='23514';END IF;
   IF NEW.state='cancelled' THEN
    IF OLD.state IN ('cancelled','expired') OR NOT freightctl_schedule_owner(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['workflow_execute']) THEN RAISE EXCEPTION 'collection cancellation requires current owner' USING ERRCODE='42501';END IF;
   ELSIF NEW.state='expired' THEN
    IF OLD.state IN ('cancelled','expired') OR NEW.deadline_at>clock_timestamp() THEN RAISE EXCEPTION 'collection has not expired' USING ERRCODE='23514';END IF;
   ELSIF NEW.state IN ('retry','attention') THEN
    IF OLD.state<>'reading' OR (NEW.state='retry' AND (NOT live OR OLD.attempts>=60 OR NEW.next_at<=clock_timestamp() OR NEW.next_at>NEW.deadline_at)) THEN RAISE EXCEPTION 'invalid collection failure recording' USING ERRCODE='23514';END IF;
   ELSIF NEW.state='captured' THEN
    IF NOT live OR NEW.manifest IS NULL OR EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.manifest->'files') f WHERE NOT EXISTS(SELECT 1 FROM workflow_collection_inputs i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.workflow_id,i.source_identity,i.source_name,i.size_bytes,i.sha256)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.workflow_id,d->>'source_identity',f->>'name',(f->>'size_bytes')::bigint,f->>'sha256') AND i.state IN ('accepted','queued'))) THEN RAISE EXCEPTION 'collection capture requires all exact durable accepted inputs' USING ERRCODE='23514';END IF;
   ELSE RAISE EXCEPTION 'invalid collection transition' USING ERRCODE='23514';END IF;
  END IF;
  IF NEW.state IN ('reading','captured') AND freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) IS NOT TRUE THEN RAISE EXCEPTION 'collection authority or effects changed' USING ERRCODE='42501';END IF;
 END IF;
 IF NEW.manifest IS NOT NULL AND d ? 'schedule' AND NOT EXISTS(SELECT 1 FROM workflow_schedule_arrivals a WHERE (a.tenant_id,a.partner_id,a.actor_id,a.occurrence_id,a.manifest_hash,a.manifest)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,(d->'schedule'->>'occurrence_id')::uuid,NEW.manifest_hash,NEW.manifest)) THEN RAISE EXCEPTION 'scheduled collection cannot replace the observed ready manifest' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_collection_definition_current(t uuid, p uuid, a uuid, d jsonb)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT freightctl_schedule_owner(t,p,a,ARRAY['workflow_execute','write','list','read']) AND d->>'schema_version'='1' AND d->>'namespace_root'='/'
 AND ARRAY(SELECT key FROM jsonb_object_keys(d) key WHERE key<>'schedule' ORDER BY 1)=ARRAY['authority_revision','effects','namespace_root','schema_version','source','source_connection','source_identity','storage_id','timeout_seconds','workflow']::text[]
 AND (d->>'timeout_seconds')::integer BETWEEN 1 AND 604800 AND freightctl_collection_schedule_binding(t,p,a,d)
 AND (jsonb_array_length(d->'effects')=0 OR freightctl_schedule_owner(t,p,a,ARRAY['deliver']))
 AND freightctl_collection_target_writable(t,p,a,d->'source'->>'target_directory')
 AND EXISTS(SELECT 1 FROM credentials u WHERE (u.tenant_id,u.partner_id,u.actor_id,u.authority_revision)=(t,p,a,(d->>'authority_revision')::bigint))
 AND freightctl_schedule_effects_current(t,p,a,d)
 AND EXISTS(SELECT 1 FROM workflow_revisions w JOIN connection_revisions c ON (c.tenant_id,c.partner_id,c.actor_id,c.connection_id,c.version,c.definition_hash,c.state)=(t,p,a,(d->'source'->'connection'->>'id')::uuid,(d->'source'->'connection'->>'version')::integer,d->'source'->'connection'->>'hash','active')
 WHERE (w.tenant_id,w.partner_id,w.actor_id,w.workflow_id,w.version,w.definition_hash,w.state,w.approval_authority)=(t,p,a,(d->'workflow'->>'id')::uuid,(d->'workflow'->>'version')::integer,d->'workflow'->>'hash','approved',(d->>'authority_revision')::bigint)
 AND w.definition->'source'=d->'source' AND freightctl_collection_protocol_matches(d->'source',c) AND freightctl_collection_manifest_pattern(d->'source'->>'completion_contract',d->'source'->>'manifest')
 AND ARRAY(SELECT jsonb_object_keys(d->'source') ORDER BY 1)=ARRAY['completion_contract','connection','kind','manifest','max_file_bytes','max_files','max_total_bytes','target_directory']::text[]

 AND (d->'source'->>'max_files')::integer BETWEEN 1 AND 64 AND (d->'source'->>'max_file_bytes')::bigint BETWEEN 1 AND 1073741824
 AND (d->'source'->>'max_total_bytes')::bigint BETWEEN 1 AND (d->'source'->>'max_files')::bigint*(d->'source'->>'max_file_bytes')::bigint
 AND d->>'source_identity'=freightctl_collection_source_identity(c)
 AND d->'source_connection'=freightctl_collection_connection_view(c))
$function$;
