-- Recurring agent jobs (E-AGENT). A schedule is a job template with an
-- interval: like a standing order at the post office ("collect from this
-- shelf every hour"). It turns into an ordinary job only when the agent
-- itself comes asking for work and the order is due, so nothing has to run
-- on the server to keep time, and a stopped agent does not pile up a backlog
-- of runs: there is at most one open run per schedule, and the next due time
-- counts from the moment a run is handed out.
--
-- A drain schedule (collect only) fires again at once when its last run
-- took a full max_files files and moved at least one of them out of the
-- folder (stored or replayed), so a folder of more files than one run takes
-- empties in consecutive runs instead of one per interval. Each immediate
-- rerun follows a run that made the folder smaller, so files that stay
-- (conflict, changed, refused) cannot make it spin: a full run that moved
-- nothing waits the interval.
--
-- A schedule fires only while its creator's credential is live; revoking
-- the agent cancels its schedules in the revocation's own transaction.
CREATE TABLE agent_job_schedules (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, schedule_id uuid NOT NULL, agent_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('collect','deliver')),
 folder text NOT NULL CHECK(folder ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
 remote_path text NOT NULL CHECK(remote_path ~ '^/' AND octet_length(remote_path)<=1024 AND remote_path !~ '[[:cntrl:]]'),
 max_files integer NOT NULL CHECK(max_files BETWEEN 1 AND 100),
 lease_seconds integer NOT NULL CHECK(lease_seconds BETWEEN 30 AND 900),
 max_attempts integer NOT NULL CHECK(max_attempts BETWEEN 1 AND 10),
 interval_seconds integer NOT NULL CHECK(interval_seconds BETWEEN 60 AND 86400),
 drain boolean NOT NULL,
 created_by uuid NOT NULL,
 created_at timestamptz NOT NULL,
 state text NOT NULL CHECK(state IN ('active','paused','cancelled')),
 operation text NOT NULL CHECK(operation IN ('create','pause','resume','cancel','fire')),
 next_due_at timestamptz NOT NULL,
 fired_job_id uuid,
 fires bigint NOT NULL CHECK(fires>=0),
 reason text NOT NULL DEFAULT '' CHECK(reason IN ('','cancelled','agent_revoked')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,schedule_id),
 FOREIGN KEY(tenant_id,partner_id,agent_id) REFERENCES agents(tenant_id,partner_id,agent_id),
 FOREIGN KEY(tenant_id,partner_id,created_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 -- The fire names its job before the job row exists; it must exist by commit.
 FOREIGN KEY(tenant_id,partner_id,fired_job_id) REFERENCES agent_jobs(tenant_id,partner_id,job_id) DEFERRABLE INITIALLY DEFERRED,
 CHECK(NOT drain OR kind='collect'),
 CHECK(kind<>'deliver' OR max_files=1),
 CHECK((state='cancelled')=(reason<>'')),
 CHECK((fires=0)=(fired_job_id IS NULL))
);
CREATE INDEX agent_job_schedules_due ON agent_job_schedules(tenant_id,partner_id,agent_id,next_due_at) WHERE state='active';
CREATE UNIQUE INDEX agent_job_schedules_event ON agent_job_schedules(tenant_id,partner_id,changed_event_id);

ALTER TABLE agent_job_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_job_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON agent_job_schedules USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
REVOKE ALL ON agent_job_schedules FROM PUBLIC;
CREATE POLICY agent_job_schedule_access ON agent_job_schedules AS RESTRICTIVE
 USING(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
GRANT SELECT,INSERT ON agent_job_schedules TO freightctl_runtime;
GRANT UPDATE(state,operation,next_due_at,fired_job_id,fires,reason,revision,changed_event_id) ON agent_job_schedules TO freightctl_runtime;

-- A fired job carries its schedule; manual jobs carry none.
ALTER TABLE agent_jobs ADD COLUMN schedule_id uuid;
ALTER TABLE agent_jobs ADD FOREIGN KEY(tenant_id,partner_id,schedule_id) REFERENCES agent_job_schedules(tenant_id,partner_id,schedule_id) DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION freightctl_agent_job_schedule_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;now timestamptz:=clock_timestamp();
 live boolean;manager boolean;creator boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'agent job schedules are not deleted' USING ERRCODE='23514';END IF;
 manager:=public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id);
 live:=EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>now));
 creator:=EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.created_by)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>now));
 IF TG_OP='UPDATE' THEN
  IF (NEW.tenant_id,NEW.partner_id,NEW.schedule_id,NEW.agent_id,NEW.kind,NEW.folder,NEW.remote_path,NEW.max_files,NEW.lease_seconds,NEW.max_attempts,NEW.interval_seconds,NEW.drain,NEW.created_by,NEW.created_at)
   IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.schedule_id,OLD.agent_id,OLD.kind,OLD.folder,OLD.remote_path,OLD.max_files,OLD.lease_seconds,OLD.max_attempts,OLD.interval_seconds,OLD.drain,OLD.created_by,OLD.created_at) THEN
   RAISE EXCEPTION 'an agent job schedule''s definition is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.state='cancelled' OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'a cancelled agent job schedule does not change' USING ERRCODE='23514';
  END IF;
 END IF;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,kind,resource_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,'AgentJobScheduleChanged',NEW.schedule_id,actor);
 p:=e.payload;
 IF p IS NULL OR p->>'schedule_id' IS DISTINCT FROM NEW.schedule_id::text OR p->>'agent_id' IS DISTINCT FROM NEW.agent_id::text
  OR p->>'kind' IS DISTINCT FROM NEW.kind OR p->>'folder' IS DISTINCT FROM NEW.folder OR p->>'remote_path' IS DISTINCT FROM NEW.remote_path
  OR p->>'max_files' IS DISTINCT FROM NEW.max_files::text OR p->>'lease_seconds' IS DISTINCT FROM NEW.lease_seconds::text
  OR p->>'max_attempts' IS DISTINCT FROM NEW.max_attempts::text OR p->>'interval_seconds' IS DISTINCT FROM NEW.interval_seconds::text
  OR p->>'drain' IS DISTINCT FROM NEW.drain::text OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation
  OR p->>'fired_job_id' IS DISTINCT FROM NEW.fired_job_id::text OR p->>'fires' IS DISTINCT FROM NEW.fires::text
  OR p->>'reason' IS DISTINCT FROM NEW.reason OR p->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'agent job schedule change requires its exact event' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.operation<>'create' OR NEW.state<>'active' OR NEW.revision<>1 OR NEW.fires<>0 OR NEW.reason<>''
   OR NOT manager OR actor IS DISTINCT FROM NEW.created_by OR NOT live
   OR NEW.created_at<now-interval '1 minute' OR NEW.created_at>now
   OR (SELECT count(*) FROM public.agent_job_schedules s WHERE (s.tenant_id,s.partner_id,s.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id) AND s.state<>'cancelled')>=32 THEN
   RAISE EXCEPTION 'an agent job schedule is created by an account manager for a live agent with fewer than 32 schedules' USING ERRCODE='42501';
  END IF;
  -- The first run is due at once.
  NEW.next_due_at:=now;
  RETURN NEW;
 END IF;
 CASE NEW.operation
 WHEN 'pause' THEN
  IF NOT manager OR OLD.state<>'active' OR NEW.state<>'paused' OR (NEW.fired_job_id,NEW.fires,NEW.reason) IS DISTINCT FROM (OLD.fired_job_id,OLD.fires,OLD.reason) THEN
   RAISE EXCEPTION 'invalid agent job schedule pause' USING ERRCODE='23514';
  END IF;
  NEW.next_due_at:=OLD.next_due_at;
 WHEN 'resume' THEN
  IF NOT manager OR OLD.state<>'paused' OR NEW.state<>'active' OR (NEW.fired_job_id,NEW.fires,NEW.reason) IS DISTINCT FROM (OLD.fired_job_id,OLD.fires,OLD.reason) THEN
   RAISE EXCEPTION 'invalid agent job schedule resume' USING ERRCODE='23514';
  END IF;
  NEW.next_due_at:=now;
 WHEN 'cancel' THEN
  IF NOT manager OR NEW.state<>'cancelled' OR (NEW.fired_job_id,NEW.fires) IS DISTINCT FROM (OLD.fired_job_id,OLD.fires) THEN
   RAISE EXCEPTION 'invalid agent job schedule cancellation' USING ERRCODE='23514';
  END IF;
  NEW.next_due_at:=OLD.next_due_at;
 WHEN 'fire' THEN
  -- Only the live agent itself, for an active schedule whose creator is
  -- still live, when due (or draining a full run), with no earlier run
  -- still open; it names a new job, which must exist by commit.
  IF actor IS DISTINCT FROM NEW.agent_id OR NOT live OR NOT creator OR OLD.state<>'active' OR NEW.state<>'active' OR NEW.reason<>''
   OR NEW.fires<>OLD.fires+1 OR NEW.fired_job_id IS NULL OR NEW.fired_job_id IS NOT DISTINCT FROM OLD.fired_job_id
   OR EXISTS(SELECT 1 FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.job_id)=(NEW.tenant_id,NEW.partner_id,NEW.fired_job_id))
   OR EXISTS(SELECT 1 FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.job_id)=(OLD.tenant_id,OLD.partner_id,OLD.fired_job_id) AND j.state IN ('queued','leased'))
   OR NOT (OLD.next_due_at<=now OR OLD.drain AND EXISTS(SELECT 1 FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.job_id)=(OLD.tenant_id,OLD.partner_id,OLD.fired_job_id)
     AND j.state='succeeded' AND jsonb_array_length(j.result->'files')=j.max_files
     AND EXISTS(SELECT 1 FROM jsonb_array_elements(j.result->'files') f WHERE f->>'outcome' IN ('stored','replayed')))) THEN
   RAISE EXCEPTION 'invalid agent job schedule fire' USING ERRCODE='23514';
  END IF;
  NEW.next_due_at:=now+make_interval(secs=>NEW.interval_seconds);
 ELSE
  RAISE EXCEPTION 'an agent job schedule is created once' USING ERRCODE='23514';
 END CASE;
 RETURN NEW;
END $$;
CREATE TRIGGER agent_job_schedule_guard BEFORE INSERT OR UPDATE OR DELETE ON agent_job_schedules FOR EACH ROW EXECUTE FUNCTION freightctl_agent_job_schedule_guard();

CREATE FUNCTION freightctl_agent_job_schedule_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.agent_job_schedules s WHERE (s.tenant_id,s.partner_id,s.changed_event_id,s.schedule_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.resource_id)) THEN
  RAISE EXCEPTION 'agent job schedule event requires its row' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER agent_job_schedule_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='AgentJobScheduleChanged') EXECUTE FUNCTION freightctl_agent_job_schedule_event_complete();

-- Jobs: the guard now also binds schedule_id, and admits a job inserted by
-- the agent itself only as the exact job its schedule just fired.
CREATE OR REPLACE FUNCTION freightctl_agent_job_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;now timestamptz:=clock_timestamp();
 live boolean;manager boolean;s public.agent_job_schedules;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'agent jobs are not deleted' USING ERRCODE='23514';END IF;
 manager:=public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id);
 live:=EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>now));
 IF TG_OP='UPDATE' THEN
  IF (NEW.tenant_id,NEW.partner_id,NEW.job_id,NEW.agent_id,NEW.kind,NEW.folder,NEW.remote_path,NEW.max_files,NEW.lease_seconds,NEW.max_attempts,NEW.created_by,NEW.created_at,NEW.schedule_id)
   IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.job_id,OLD.agent_id,OLD.kind,OLD.folder,OLD.remote_path,OLD.max_files,OLD.lease_seconds,OLD.max_attempts,OLD.created_by,OLD.created_at,OLD.schedule_id) THEN
   RAISE EXCEPTION 'an agent job''s definition is immutable' USING ERRCODE='23514';
  END IF;
  -- Renewal: only the deadline moves, by the agent holding a live lease.
  IF (NEW.state,NEW.operation,NEW.fence,NEW.attempt,NEW.result,NEW.result_sha256,NEW.error,NEW.revision,NEW.changed_event_id)
   IS NOT DISTINCT FROM (OLD.state,OLD.operation,OLD.fence,OLD.attempt,OLD.result,OLD.result_sha256,OLD.error,OLD.revision,OLD.changed_event_id) THEN
   IF actor IS DISTINCT FROM NEW.agent_id OR NOT live OR OLD.state<>'leased' OR OLD.lease_expires_at<=now THEN
    RAISE EXCEPTION 'only the agent holding a live lease renews it' USING ERRCODE='23514';
   END IF;
   NEW.lease_expires_at:=now+make_interval(secs=>NEW.lease_seconds);
   RETURN NEW;
  END IF;
  IF OLD.state NOT IN ('queued','leased') OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'a finished agent job does not change' USING ERRCODE='23514';
  END IF;
 END IF;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,kind,resource_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,'AgentJobChanged',NEW.job_id,actor);
 p:=e.payload;
 IF p IS NULL OR p->>'job_id' IS DISTINCT FROM NEW.job_id::text OR p->>'agent_id' IS DISTINCT FROM NEW.agent_id::text
  OR p->>'kind' IS DISTINCT FROM NEW.kind OR p->>'folder' IS DISTINCT FROM NEW.folder OR p->>'remote_path' IS DISTINCT FROM NEW.remote_path
  OR p->>'max_files' IS DISTINCT FROM NEW.max_files::text OR p->>'lease_seconds' IS DISTINCT FROM NEW.lease_seconds::text
  OR p->>'max_attempts' IS DISTINCT FROM NEW.max_attempts::text OR p->>'state' IS DISTINCT FROM NEW.state
  OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'fence' IS DISTINCT FROM NEW.fence::text
  OR p->>'attempt' IS DISTINCT FROM NEW.attempt::text OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR p->>'result_sha256' IS DISTINCT FROM NEW.result_sha256 OR p->>'error' IS DISTINCT FROM NEW.error
  OR p->>'schedule_id' IS DISTINCT FROM NEW.schedule_id::text THEN
  RAISE EXCEPTION 'agent job change requires its exact event' USING ERRCODE='23514';
 END IF;
 IF NEW.result IS NOT NULL AND encode(sha256(convert_to(NEW.result::text,'UTF8')),'hex')<>NEW.result_sha256 THEN
  RAISE EXCEPTION 'agent job result digest mismatch' USING ERRCODE='23514';
 END IF;
 NEW.lease_expires_at:=CASE WHEN NEW.state='leased' THEN now+make_interval(secs=>NEW.lease_seconds) END;
 IF TG_OP='INSERT' THEN
  IF NEW.operation<>'create' OR NEW.state<>'queued' OR NEW.fence<>0 OR NEW.attempt<>0 OR NEW.revision<>1 OR NEW.error<>'' OR NOT live
   OR NEW.created_at<now-interval '1 minute' OR NEW.created_at>now
   OR (SELECT count(*) FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id) AND j.state IN ('queued','leased'))>=256 THEN
   RAISE EXCEPTION 'an agent job is queued for a live agent with room in its queue' USING ERRCODE='42501';
  END IF;
  IF NEW.schedule_id IS NULL THEN
   IF NOT manager OR actor IS DISTINCT FROM NEW.created_by THEN
    RAISE EXCEPTION 'an agent job is queued by an account manager' USING ERRCODE='42501';
   END IF;
  ELSE
   SELECT * INTO s FROM public.agent_job_schedules x WHERE (x.tenant_id,x.partner_id,x.schedule_id)=(NEW.tenant_id,NEW.partner_id,NEW.schedule_id);
   IF s.schedule_id IS NULL OR actor IS DISTINCT FROM NEW.agent_id OR s.agent_id<>NEW.agent_id OR s.state<>'active' OR s.fired_job_id IS DISTINCT FROM NEW.job_id
    OR (NEW.kind,NEW.folder,NEW.remote_path,NEW.max_files,NEW.lease_seconds,NEW.max_attempts,NEW.created_by)
     IS DISTINCT FROM (s.kind,s.folder,s.remote_path,s.max_files,s.lease_seconds,s.max_attempts,s.created_by) THEN
    RAISE EXCEPTION 'a scheduled agent job is the exact job its schedule fired' USING ERRCODE='42501';
   END IF;
  END IF;
  RETURN NEW;
 END IF;
 CASE NEW.operation
 WHEN 'lease' THEN
  IF actor IS DISTINCT FROM NEW.agent_id OR NOT live OR NEW.state<>'leased' OR NEW.fence<>OLD.fence+1 OR NEW.attempt<>OLD.attempt+1
   OR NEW.error<>'' OR NOT (OLD.state='queued' OR OLD.lease_expires_at<=now)
   OR (SELECT count(*) FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
     AND j.job_id<>NEW.job_id AND j.state='leased' AND j.lease_expires_at>now)
    >=(SELECT a.max_jobs FROM public.agents a WHERE (a.tenant_id,a.partner_id,a.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)) THEN
   RAISE EXCEPTION 'invalid agent job lease' USING ERRCODE='23514';
  END IF;
 WHEN 'complete' THEN
  IF actor IS DISTINCT FROM NEW.agent_id OR NOT live OR OLD.state<>'leased' OR NEW.fence<>OLD.fence OR NEW.attempt<>OLD.attempt
   OR NEW.state NOT IN ('succeeded','failed') OR NEW.result IS NULL THEN
   RAISE EXCEPTION 'invalid agent job completion' USING ERRCODE='23514';
  END IF;
 WHEN 'cancel' THEN
  IF NOT manager OR NEW.state<>'cancelled' OR NEW.fence<>OLD.fence OR NEW.attempt<>OLD.attempt OR NEW.result IS NOT NULL
   OR NEW.error NOT IN ('cancelled','agent_revoked') THEN
   RAISE EXCEPTION 'invalid agent job cancellation' USING ERRCODE='23514';
  END IF;
 WHEN 'exhaust' THEN
  IF NOT (manager OR actor=NEW.agent_id) OR OLD.state<>'leased' OR OLD.lease_expires_at>now OR OLD.attempt<OLD.max_attempts
   OR NEW.state<>'failed' OR NEW.fence<>OLD.fence OR NEW.attempt<>OLD.attempt OR NEW.result IS NOT NULL OR NEW.error<>'attempts_exhausted' THEN
   RAISE EXCEPTION 'invalid agent job exhaustion' USING ERRCODE='23514';
  END IF;
 ELSE
  RAISE EXCEPTION 'an agent job is created once' USING ERRCODE='23514';
 END CASE;
 RETURN NEW;
END $$;

-- Manager command receipts (agent_commands) now also cover schedule commands.
CREATE OR REPLACE FUNCTION freightctl_agent_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'agent command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.resource_id)
  AND e.kind IN ('AgentEnrollmentChanged','AgentJobChanged','AgentJobScheduleChanged')) THEN
  RAISE EXCEPTION 'agent command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_agent_job_schedule_guard(),freightctl_agent_job_schedule_event_complete(),freightctl_agent_job_guard(),freightctl_agent_command_guard() FROM PUBLIC;
