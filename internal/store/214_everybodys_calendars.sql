-- Migration 214: one worker for everybody's calendars, too.
--
-- Since migration 212 one worker sends what every account of a workspace has
-- approved. Schedules and collections still needed a process each, with the
-- credential of the account that approved them: fifty nightly transfers were
-- fifty processes, and people who sign in through an identity provider could have
-- none at all.
--
-- ELI5: the postman gets a colleague who keeps everybody's diary. She sees which
-- appointment is next and whose it is, and asks its owner for the rest.
CREATE INDEX workflow_schedule_arrival_open ON workflow_schedule_arrivals(tenant_id,partner_id,next_probe_at,occurrence_id) WHERE state IN ('waiting','probing','attention','ready');
CREATE INDEX workflow_collection_open ON workflow_collection_jobs(tenant_id,partner_id,deadline_at,id) WHERE state IN ('queued','retry','reading','captured');
CREATE INDEX workflow_run_open ON workflow_runs(tenant_id,partner_id,run_id) WHERE state IN ('queued','running');

-- The isolated reader of migration 173 looks it up here as well.
CREATE POLICY drain_scope ON workflow_schedules FOR SELECT TO freightctl_drain_reader
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
CREATE POLICY drain_scope ON workflow_schedule_arrivals FOR SELECT TO freightctl_drain_reader
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
CREATE POLICY drain_scope ON workflow_processing FOR SELECT TO freightctl_drain_reader
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
DO $$ DECLARE p record; BEGIN
 SELECT * INTO STRICT p FROM pg_policies WHERE schemaname='public' AND tablename='workflow_collection_inputs' AND policyname='identity_scope';
 EXECUTE format('ALTER POLICY identity_scope ON workflow_collection_inputs USING ((%s) OR current_user=''freightctl_drain_reader'') WITH CHECK (%s)', p.qual, coalesce(p.with_check,p.qual));
END $$;
GRANT SELECT(tenant_id,partner_id,actor_id,schedule_id,version,state,approval_authority,next_due) ON workflow_schedules TO freightctl_drain_reader;
GRANT SELECT(tenant_id,partner_id,actor_id,occurrence_id,schedule_id,schedule_version,definition,state,lease_until,next_probe_at) ON workflow_schedule_arrivals TO freightctl_drain_reader;
GRANT SELECT(tenant_id,partner_id,run_id) ON workflow_processing TO freightctl_drain_reader;
GRANT SELECT(tenant_id,partner_id,actor_id,first_job_id,state) ON workflow_collection_inputs TO freightctl_drain_reader;

-- What the calendars ask for now, for the accounts in owners with the authority
-- that each of them has: a schedule whose time has come (start), a source to look
-- at (look) or whose manifest is ready (admit), a collection to fetch (fetch) or
-- whose files wait to be sent on (route).
CREATE FUNCTION freightctl_calendars_due(owners uuid[],revisions bigint[],skip uuid[],most integer)
 RETURNS TABLE(kind text,id uuid,version integer,owner_id uuid)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET row_security = on AS $$
#variable_conflict use_column
BEGIN
 IF NOT public.freightctl_operator() THEN RAISE EXCEPTION 'the list of due calendars is for an account that carries them out' USING ERRCODE='42501';END IF;
 IF most IS NULL OR most NOT BETWEEN 1 AND 100 OR cardinality(owners) IS DISTINCT FROM cardinality(revisions) THEN RAISE EXCEPTION 'invalid question for due calendars' USING ERRCODE='22023';END IF;
 RETURN QUERY WITH able(actor_id,authority) AS (SELECT * FROM unnest(owners,revisions))
 (SELECT 'start'::text,s.schedule_id,s.version,s.actor_id FROM public.workflow_schedules s JOIN able o ON (o.actor_id,o.authority)=(s.actor_id,s.approval_authority)
  WHERE s.state='active' AND s.next_due<=statement_timestamp() AND s.schedule_id<>ALL(skip) ORDER BY s.next_due,s.schedule_id LIMIT most)
 UNION ALL (SELECT CASE WHEN a.state='ready' THEN 'admit' ELSE 'look' END,a.occurrence_id,a.schedule_version,a.actor_id FROM public.workflow_schedule_arrivals a JOIN able o ON o.actor_id=a.actor_id
   JOIN public.workflow_schedules s ON (s.tenant_id,s.partner_id,s.schedule_id,s.version)=(a.tenant_id,a.partner_id,a.schedule_id,a.schedule_version) AND s.state='active' AND s.approval_authority=o.authority
  WHERE a.state IN ('waiting','probing','attention','ready') AND a.occurrence_id<>ALL(skip) AND (a.state='ready' OR (a.definition->>'arrival_deadline_at')::timestamptz<=statement_timestamp()
   OR (a.state='waiting' AND a.next_probe_at<=statement_timestamp()) OR (a.state='probing' AND a.lease_until<=statement_timestamp()))
  ORDER BY a.next_probe_at,a.occurrence_id LIMIT most)
 UNION ALL (SELECT CASE WHEN j.state='captured' THEN 'route' ELSE 'fetch' END,j.id,0,j.actor_id FROM public.workflow_collection_jobs j JOIN able o ON o.actor_id=j.actor_id AND j.definition->>'authority_revision'=o.authority::text
  WHERE j.state IN ('queued','retry','reading','captured') AND j.deadline_at>statement_timestamp() AND j.id<>ALL(skip)
   AND ((j.state IN ('queued','retry') AND j.next_at<=statement_timestamp()) OR (j.state='reading' AND j.lease_until<=statement_timestamp())
    OR (j.state='captured' AND EXISTS(SELECT 1 FROM public.workflow_collection_inputs i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.first_job_id)=(j.tenant_id,j.partner_id,j.actor_id,j.id) AND i.state='accepted')))
  ORDER BY j.next_at,j.id LIMIT most);
END $$;

-- Open runs one page after the other, and which of them go on without a transfer:
-- there are files to process, or everything has arrived and nobody noted it. Most
-- open runs wait for a partner, and that is the sender's matter. By pages ten
-- thousand of them cost no more than two hundred. The last run of a page is always
-- named, so that the next question can go on from there. Behind the row rules
-- PostgreSQL cannot guess how many rows it will meet, so it is told to walk along
-- the index workflow_run_open and to stop after the page.
CREATE FUNCTION freightctl_runs_open(owners uuid[],revisions bigint[],beyond uuid,most integer)
 RETURNS TABLE(id uuid,owner_id uuid,goes_on boolean)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET row_security = on SET enable_seqscan = off SET enable_bitmapscan = off SET enable_sort = off AS $$
#variable_conflict use_column
BEGIN
 IF NOT public.freightctl_operator() THEN RAISE EXCEPTION 'the list of open runs is for an account that carries them out' USING ERRCODE='42501';END IF;
 IF beyond IS NULL OR most IS NULL OR most NOT BETWEEN 1 AND 1000 OR cardinality(owners) IS DISTINCT FROM cardinality(revisions) THEN RAISE EXCEPTION 'invalid question for open runs' USING ERRCODE='22023';END IF;
 RETURN QUERY WITH page AS MATERIALIZED (SELECT r.tenant_id,r.partner_id,r.run_id,r.actor_id,r.authority_revision FROM public.workflow_runs r WHERE r.state IN ('queued','running') AND r.run_id>beyond ORDER BY r.run_id LIMIT most),
 asked AS (SELECT r.run_id,r.actor_id,EXISTS(SELECT 1 FROM unnest(owners,revisions) o(actor_id,authority) WHERE (o.actor_id,o.authority)=(r.actor_id,r.authority_revision))
   AND (EXISTS(SELECT 1 FROM public.workflow_processing p WHERE (p.tenant_id,p.partner_id,p.run_id)=(r.tenant_id,r.partner_id,r.run_id))
    OR (EXISTS(SELECT 1 FROM public.workflow_steps s WHERE (s.tenant_id,s.partner_id,s.run_id)=(r.tenant_id,r.partner_id,r.run_id))
     AND NOT EXISTS(SELECT 1 FROM public.workflow_steps s JOIN public.delivery_intents d ON (d.tenant_id,d.partner_id,d.delivery_id)=(s.tenant_id,s.partner_id,s.delivery_id) WHERE (s.tenant_id,s.partner_id,s.run_id)=(r.tenant_id,r.partner_id,r.run_id) AND d.state<>'succeeded'))) AS goes_on FROM page r)
 SELECT a.run_id,a.actor_id,a.goes_on FROM asked a WHERE a.goes_on OR a.run_id=(SELECT l.run_id FROM page l ORDER BY l.run_id DESC LIMIT 1) ORDER BY a.run_id;
END $$;

CREATE OR REPLACE FUNCTION freightctl_drain_reader_safe() RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_drain_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 -- It owns exactly these five, and each keeps the row rules on.
 AND (SELECT array_agg(f.proname::text ORDER BY f.proname) FROM pg_proc f WHERE f.proowner=r.oid)=ARRAY['freightctl_calendars_due','freightctl_deliveries_due','freightctl_deliveries_waiting','freightctl_partner_drain','freightctl_runs_open']
 AND NOT EXISTS(SELECT 1 FROM pg_proc f WHERE f.proowner=r.oid AND NOT (f.prosecdef AND f.pronamespace='public'::regnamespace AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')))
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND public.freightctl_role_only_reads(r.rolname,NULL))
$$;
REVOKE ALL ON FUNCTION freightctl_calendars_due(uuid[],bigint[],uuid[],integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_calendars_due(uuid[],bigint[],uuid[],integer) TO freightctl_runtime;
REVOKE ALL ON FUNCTION freightctl_runs_open(uuid[],bigint[],uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_runs_open(uuid[],bigint[],uuid,integer) TO freightctl_runtime;
GRANT CREATE ON SCHEMA public TO freightctl_drain_reader;
ALTER FUNCTION freightctl_calendars_due(uuid[],bigint[],uuid[],integer) OWNER TO freightctl_drain_reader;
ALTER FUNCTION freightctl_runs_open(uuid[],bigint[],uuid,integer) OWNER TO freightctl_drain_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_drain_reader;

-- These compare their journal entry with the row exactly. Who carried it out may
-- stand there in addition.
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
 IF e IS NULL OR (e-ARRAY['operated_by','lease_owner','lease_until','next_at','created_at','deadline_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['tenant_id','partner_id','actor_id','changed_event_id','lease_owner','lease_until','next_at','created_at','deadline_at']) OR e->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR (e->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR (e->>'next_at')::timestamptz IS DISTINCT FROM NEW.next_at OR (e->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at OR (e->>'deadline_at')::timestamptz IS DISTINCT FROM NEW.deadline_at THEN RAISE EXCEPTION 'collection requires its exact journal event' USING ERRCODE='23514';END IF;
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
CREATE OR REPLACE FUNCTION public.freightctl_schedule_arrival_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e jsonb;d jsonb;s workflow_schedules%ROWTYPE;arrival_end timestamptz;execution_end timestamptz;poll integer;max_probes integer;live boolean;n integer;claimed_at timestamptz;journal_at timestamptz;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'arrival history is immutable' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':workflow-schedules',0));
 SELECT payload,happened_at INTO e,journal_at FROM events WHERE (tenant_id,partner_id,actor_id,event_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.changed_event_id,NEW.occurrence_id,'WorkflowScheduleArrivalChanged');
 IF e IS NULL OR (e-ARRAY['operated_by','lease_owner','lease_until','next_probe_at','observed_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['tenant_id','partner_id','actor_id','changed_event_id','lease_owner','lease_until','next_probe_at','observed_at']) OR e->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR (e->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR (e->>'next_probe_at')::timestamptz IS DISTINCT FROM NEW.next_probe_at OR (e->>'observed_at')::timestamptz IS DISTINCT FROM NEW.observed_at THEN RAISE EXCEPTION 'arrival requires its exact journal record' USING ERRCODE='23514';END IF;
 d:=NEW.definition;
 IF (NEW.schedule_id,NEW.schedule_version,NEW.occurrence_id) IS DISTINCT FROM ((d->'schedule'->>'id')::uuid,(d->'schedule'->>'version')::integer,(d->>'occurrence_id')::uuid) OR freightctl_arrival_definition_valid(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) IS NOT TRUE THEN RAISE EXCEPTION 'arrival must bind one exact reviewed calendar occurrence' USING ERRCODE='23514';END IF;
 SELECT * INTO s FROM workflow_schedules WHERE (tenant_id,partner_id,actor_id,schedule_id,version)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.schedule_id,NEW.schedule_version);
 arrival_end:=(d->>'arrival_deadline_at')::timestamptz;execution_end:=(d->>'deadline_at')::timestamptz;poll:=(s.definition->'collection'->'arrival'->>'poll_interval_seconds')::integer;
 max_probes:=((s.definition->'collection'->'arrival'->>'arrival_deadline_seconds')::integer+poll-1)/poll+1;
 IF NEW.next_probe_at<(d->>'due_at')::timestamptz OR NEW.next_probe_at>arrival_end OR NEW.probes>max_probes THEN RAISE EXCEPTION 'arrival probe times and count exceed approved bounds' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  IF NOT freightctl_schedule_owner(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['workflow_execute']) THEN RAISE EXCEPTION 'arrival creation requires current scheduler identity' USING ERRCODE='42501';END IF;
  IF NEW.revision<>1 OR NEW.probes<>0 OR NEW.fence<>0 OR NEW.lease_owner IS NOT NULL OR NEW.manifest IS NOT NULL OR NEW.collection_id IS NOT NULL OR NEW.next_probe_at<>(d->>'due_at')::timestamptz OR NEW.state NOT IN ('waiting','missing') OR (NEW.state='waiting') IS DISTINCT FROM (clock_timestamp()<arrival_end) OR freightctl_arrival_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) IS NOT TRUE THEN RAISE EXCEPTION 'arrival begins as current bounded waiting intent or elapsed window' USING ERRCODE='23514';END IF;
  IF NEW.state='waiting' THEN
   SELECT count(*) INTO n FROM workflow_schedule_arrivals prior JOIN workflow_schedules active ON (active.tenant_id,active.partner_id,active.actor_id,active.schedule_id,active.version,active.state)=(prior.tenant_id,prior.partner_id,prior.actor_id,prior.schedule_id,prior.schedule_version,'active') LEFT JOIN workflow_collection_jobs j ON (j.tenant_id,j.partner_id,j.id)=(prior.tenant_id,prior.partner_id,prior.collection_id)
   WHERE (prior.tenant_id,prior.partner_id,prior.actor_id,prior.schedule_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.schedule_id) AND (prior.definition->>'deadline_at')::timestamptz>clock_timestamp()
   AND ((prior.state='ready' OR (prior.state IN ('waiting','probing','attention') AND (prior.definition->>'arrival_deadline_at')::timestamptz>clock_timestamp())) OR (prior.state='admitted' AND j.state NOT IN ('cancelled','expired') AND (NOT j.captured OR (freightctl_collection_needs_routing(j.tenant_id,j.partner_id,j.actor_id,j.definition) AND EXISTS(SELECT 1 FROM workflow_collection_inputs i LEFT JOIN workflow_runs r ON (r.tenant_id,r.partner_id,r.run_id)=(i.tenant_id,i.partner_id,i.run_id) WHERE (i.tenant_id,i.partner_id,i.actor_id,i.first_job_id)=(prior.tenant_id,prior.partner_id,prior.actor_id,prior.collection_id) AND (i.state<>'queued' OR r.state NOT IN ('succeeded','cancelled','kept_local')))))));
   IF n>=(s.definition->>'max_active_runs')::integer THEN RAISE EXCEPTION 'source occurrence concurrency budget exhausted' USING ERRCODE='23514';END IF;
  END IF;

 ELSE
  IF NOT freightctl_schedule_owner(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['workflow_execute']) THEN RAISE EXCEPTION 'arrival mutation requires current executor identity' USING ERRCODE='42501';END IF;
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.occurrence_id,NEW.schedule_id,NEW.schedule_version,NEW.definition,NEW.definition_hash) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.occurrence_id,OLD.schedule_id,OLD.schedule_version,OLD.definition,OLD.definition_hash) OR NEW.revision<>OLD.revision+1 OR OLD.state IN ('missing','expired','cancelled') OR (OLD.manifest IS NOT NULL AND (NEW.manifest,NEW.manifest_hash,NEW.observed_at) IS DISTINCT FROM (OLD.manifest,OLD.manifest_hash,OLD.observed_at)) OR (OLD.collection_id IS NOT NULL AND NEW.collection_id IS DISTINCT FROM OLD.collection_id) THEN RAISE EXCEPTION 'arrival definition, observation and history are immutable' USING ERRCODE='23514';END IF;
  live:=OLD.state='probing' AND OLD.lease_until>clock_timestamp() AND clock_timestamp()<arrival_end;
  SELECT happened_at INTO claimed_at FROM events WHERE (tenant_id,partner_id,event_id)=(OLD.tenant_id,OLD.partner_id,OLD.changed_event_id);
  IF NEW.state='cancelled' THEN
   IF NOT freightctl_schedule_owner(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['workflow_execute']) THEN RAISE EXCEPTION 'arrival cancellation requires current owner' USING ERRCODE='42501';END IF;
  ELSIF NEW.state='missing' THEN
   IF clock_timestamp()<arrival_end OR OLD.manifest IS NOT NULL THEN RAISE EXCEPTION 'missing means no eligible ready manifest observed by arrival cutoff' USING ERRCODE='23514';END IF;
  ELSIF NEW.state='expired' THEN
   IF clock_timestamp()<execution_end OR OLD.state<>'ready' THEN RAISE EXCEPTION 'observed arrival has not reached execution cutoff' USING ERRCODE='23514';END IF;
  ELSIF NEW.state='probing' AND NEW.fence=OLD.fence+1 THEN
   IF OLD.state NOT IN ('waiting','attention','probing') OR (OLD.state='probing' AND OLD.lease_until>clock_timestamp()) OR OLD.next_probe_at>clock_timestamp() OR clock_timestamp()>=arrival_end OR OLD.probes>=max_probes OR NEW.probes<>OLD.probes+1 OR NEW.lease_owner IS NULL OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>least(clock_timestamp()+interval '31 seconds',arrival_end) OR NEW.next_probe_at<>OLD.next_probe_at THEN RAISE EXCEPTION 'probe takeover requires original expired lease and approved cadence' USING ERRCODE='23514';END IF;
  ELSIF NEW.state IN ('waiting','attention','ready') AND OLD.state='probing' THEN
   IF NOT live OR NEW.fence<>OLD.fence OR NEW.probes<>OLD.probes OR (NEW.state IN ('waiting','attention') AND (NEW.manifest IS NOT NULL OR NEW.next_probe_at<least(claimed_at+make_interval(secs=>poll),arrival_end))) OR (NEW.state='ready' AND (NEW.manifest IS NULL OR NEW.observed_at IS NULL OR NEW.observed_at IS DISTINCT FROM journal_at OR NEW.observed_at<claimed_at OR NEW.observed_at>clock_timestamp() OR NEW.observed_at<(d->>'due_at')::timestamptz OR NEW.observed_at>=arrival_end OR NOT freightctl_arrival_manifest_valid(s.definition->'collection'->'source',NEW.manifest))) THEN RAISE EXCEPTION 'only live probe can record its bounded absence, attention or verified ready manifest' USING ERRCODE='23514';END IF;
  ELSIF NEW.state='admitted' THEN
   IF OLD.state<>'ready' OR clock_timestamp()>=execution_end OR NEW.collection_id IS NULL OR NEW.manifest IS NULL THEN RAISE EXCEPTION 'collection admission needs original frozen ready manifest before cutoff' USING ERRCODE='23514';END IF;
  ELSE RAISE EXCEPTION 'invalid arrival transition' USING ERRCODE='23514';END IF;
  IF NEW.state<>'ready' AND (NEW.manifest,NEW.manifest_hash,NEW.observed_at) IS DISTINCT FROM (OLD.manifest,OLD.manifest_hash,OLD.observed_at) THEN RAISE EXCEPTION 'only verified ready transition can freeze an observation' USING ERRCODE='23514';END IF;
  IF NEW.state<>'admitted' AND NEW.collection_id IS DISTINCT FROM OLD.collection_id THEN RAISE EXCEPTION 'only atomic admission can assign a collection job' USING ERRCODE='23514';END IF;
  IF NEW.state<>'probing' AND (NEW.fence<>OLD.fence OR NEW.probes<>OLD.probes OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL) THEN RAISE EXCEPTION 'arrival completion preserves original probe counters and releases lease' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('probing','waiting','attention','ready','admitted') AND freightctl_arrival_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) IS NOT TRUE THEN RAISE EXCEPTION 'current calendar and source authority required' USING ERRCODE='42501';END IF;
 END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_collection_batch_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE j workflow_collection_jobs%ROWTYPE;e jsonb;m jsonb;f jsonb;n integer;total bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'producer batch claims are immutable' USING ERRCODE='23514';END IF;
 SELECT * INTO j FROM workflow_collection_jobs WHERE (tenant_id,partner_id,actor_id,id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.job_id);
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,actor_id,event_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.changed_event_id,NEW.id,'WorkflowCollectionBatch');
 IF e IS NULL OR (e-'operated_by') IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['tenant_id','partner_id','actor_id','changed_event_id']) OR j.id IS NULL OR j.state<>'reading' OR j.lease_until<=clock_timestamp() OR j.deadline_at<=clock_timestamp() OR j.workflow_id<>NEW.workflow_id OR j.definition->>'source_identity'<>NEW.source_identity OR j.manifest IS DISTINCT FROM NEW.manifest OR j.manifest_hash IS DISTINCT FROM NEW.manifest_hash OR freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,j.definition) IS NOT TRUE THEN RAISE EXCEPTION 'batch requires exact live job and journal binding' USING ERRCODE='23514';END IF;
 m:=NEW.manifest;
 IF ARRAY(SELECT jsonb_object_keys(m) ORDER BY 1) IS DISTINCT FROM ARRAY['batch_id','files','schema_version']::text[] OR m->>'schema_version'<>'1' OR (m->>'batch_id')::uuid IS DISTINCT FROM NEW.producer_batch_id OR jsonb_typeof(m->'files')<>'array' OR jsonb_array_length(m->'files') NOT BETWEEN 1 AND (j.definition->'source'->>'max_files')::integer THEN RAISE EXCEPTION 'invalid bounded producer manifest' USING ERRCODE='23514';END IF;
 total:=0;
 FOR f IN SELECT value FROM jsonb_array_elements(m->'files') LOOP
  IF ARRAY(SELECT jsonb_object_keys(f) ORDER BY 1) IS DISTINCT FROM ARRAY['name','sha256','size_bytes']::text[] OR f->>'name' !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR (right(f->>'name',11)='.ready.json' OR right(f->>'name',1)='.') OR f->>'sha256' !~ '^[0-9a-f]{64}$' OR jsonb_typeof(f->'size_bytes')<>'number' OR (f->>'size_bytes')::bigint NOT BETWEEN 0 AND (j.definition->'source'->>'max_file_bytes')::bigint THEN RAISE EXCEPTION 'invalid producer file claim' USING ERRCODE='23514';END IF;
  total:=total+(f->>'size_bytes')::bigint;
 END LOOP;
 SELECT count(DISTINCT value->>'name') INTO n FROM jsonb_array_elements(m->'files');
 IF n<>jsonb_array_length(m->'files') OR total>(j.definition->'source'->>'max_total_bytes')::bigint THEN RAISE EXCEPTION 'duplicate producer name or byte budget exceeded' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_collection_input_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e jsonb;j workflow_collection_jobs%ROWTYPE;f files%ROWTYPE;live boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'collection input history is immutable' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':workflow-collections',0));
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,actor_id,event_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.changed_event_id,NEW.id,'WorkflowCollectionInput');
 IF e IS NULL OR (e-'operated_by') IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['tenant_id','partner_id','actor_id','changed_event_id']) THEN RAISE EXCEPTION 'collection input requires its exact journal event' USING ERRCODE='23514';END IF;
 SELECT * INTO j FROM workflow_collection_jobs WHERE (tenant_id,partner_id,actor_id,id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.first_job_id);
 live:=j.state='reading' AND j.lease_until>clock_timestamp() AND j.deadline_at>clock_timestamp() AND NEW.capture_fence=j.fence AND NEW.capture_owner=j.lease_owner;
 IF j.id IS NULL OR j.workflow_id<>NEW.workflow_id OR j.definition->>'source_identity'<>NEW.source_identity OR NEW.input_identity<>encode(sha256(convert_to(NEW.source_identity||':'||NEW.source_name||':'||NEW.size_bytes::text||':'||NEW.sha256,'UTF8')),'hex') OR NEW.target_path<>rtrim(j.definition->'source'->>'target_directory','/')||'/'||NEW.sha256||'-'||NEW.source_name OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(j.manifest->'files') q WHERE (q->>'name',(q->>'size_bytes')::bigint,q->>'sha256')=(NEW.source_name,NEW.size_bytes,NEW.sha256)) THEN RAISE EXCEPTION 'collection input differs from exact producer batch or local target' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  IF NOT live OR NEW.state<>'pending' OR NEW.revision<>1 OR NEW.file_id IS NOT NULL OR NEW.run_id IS NOT NULL OR freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,j.definition) IS NOT TRUE THEN RAISE EXCEPTION 'input starts as an authorized fenced claim' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.id,NEW.first_job_id,NEW.workflow_id,NEW.source_identity,NEW.input_identity,NEW.source_name,NEW.size_bytes,NEW.sha256,NEW.target_path) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.id,OLD.first_job_id,OLD.workflow_id,OLD.source_identity,OLD.input_identity,OLD.source_name,OLD.size_bytes,OLD.sha256,OLD.target_path) OR NEW.revision<>OLD.revision+1 OR OLD.state='queued' THEN RAISE EXCEPTION 'input meaning and queued lineage are immutable' USING ERRCODE='23514';END IF;
  IF OLD.state='pending' THEN
   IF NOT live OR NEW.capture_fence<OLD.capture_fence OR NEW.state NOT IN ('pending','accepted') OR NEW.run_id IS NOT NULL OR (NEW.state='accepted' AND NEW.object_id<>OLD.object_id) OR freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,j.definition) IS NOT TRUE THEN RAISE EXCEPTION 'only live fenced collector can accept its exact input' USING ERRCODE='23514';END IF;
  ELSIF OLD.state='accepted' THEN
   IF NEW.state<>'queued' OR NEW.file_id IS DISTINCT FROM OLD.file_id OR NEW.object_id<>OLD.object_id OR NEW.capture_fence<>OLD.capture_fence OR NEW.capture_owner<>OLD.capture_owner OR NEW.run_id IS NULL OR j.state<>'captured' OR j.deadline_at<=clock_timestamp() OR freightctl_collection_definition_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,j.definition) IS NOT TRUE OR NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) OR NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.file_id,n.kind)=(NEW.tenant_id,NEW.partner_id,NEW.target_path,NEW.file_id,'file') AND NOT n.deleted AND (EXISTS(SELECT 1 FROM credentials credential WHERE (credential.tenant_id,credential.partner_id,credential.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND 'admin'=ANY(credential.permissions)) OR (n.owner_actor_id=NEW.actor_id AND (n.mode & 256)=256) OR (n.owner_actor_id<>NEW.actor_id AND (n.mode & 32)=32))) THEN RAISE EXCEPTION 'only current published exact input may queue downstream' USING ERRCODE='23514';END IF;
  ELSE RAISE EXCEPTION 'invalid input transition' USING ERRCODE='23514';END IF;
 END IF;
 IF NEW.state IN ('accepted','queued') THEN
  SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
  IF f.file_id IS NULL OR (f.size_bytes,f.sha256) IS DISTINCT FROM (NEW.size_bytes,NEW.sha256) OR NEW.file_id<>NEW.object_id OR NOT EXISTS(SELECT 1 FROM idempotency k WHERE (k.tenant_id,k.partner_id,k.request_key,k.file_id)=(NEW.tenant_id,NEW.partner_id,'collect-'||NEW.id::text,NEW.file_id)) THEN RAISE EXCEPTION 'input acceptance requires exact durable file and same-transaction retry receipt' USING ERRCODE='23514';END IF;
 END IF;
 RETURN NEW;
END $function$;
