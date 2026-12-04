-- Remote agent jobs (E-AGENT). A manager queues a job for one agent; the
-- agent leases it, does the work over ordinary HTTPS under its own account,
-- and reports the result.
--
-- Like a delivery slip with a numbered ticket: each time a courier picks up
-- the slip it gets a new ticket number (the fence) and a deadline (the
-- lease). The courier renews the deadline while it works. If it vanishes,
-- the deadline passes and the slip goes back on the counter; the next pickup
-- gets a higher number, so a late report carrying the old number is turned
-- away. After max_attempts pickups the slip is marked failed instead.
--
-- remote_path is as the agent sees it (relative to its account's root); the
-- folder names a local folder the agent host's operator allowed, never a
-- local path.
CREATE TABLE agent_jobs (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, job_id uuid NOT NULL, agent_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('collect','deliver')),
 folder text NOT NULL CHECK(folder ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
 remote_path text NOT NULL CHECK(remote_path ~ '^/' AND octet_length(remote_path)<=1024 AND remote_path !~ '[[:cntrl:]]'),
 max_files integer NOT NULL CHECK(max_files BETWEEN 1 AND 100),
 lease_seconds integer NOT NULL CHECK(lease_seconds BETWEEN 30 AND 900),
 max_attempts integer NOT NULL CHECK(max_attempts BETWEEN 1 AND 10),
 created_by uuid NOT NULL,
 created_at timestamptz NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
 operation text NOT NULL CHECK(operation IN ('create','lease','complete','cancel','exhaust')),
 fence bigint NOT NULL CHECK(fence>=0),
 attempt integer NOT NULL CHECK(attempt>=0 AND attempt<=max_attempts),
 lease_expires_at timestamptz,
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=65536),
 result_sha256 text CHECK(result_sha256 ~ '^[0-9a-f]{64}$'),
 error text NOT NULL DEFAULT '' CHECK(octet_length(error)<=256 AND error !~ '[[:cntrl:]]'),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,job_id),
 FOREIGN KEY(tenant_id,partner_id,agent_id) REFERENCES agents(tenant_id,partner_id,agent_id),
 FOREIGN KEY(tenant_id,partner_id,created_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='leased')=(lease_expires_at IS NOT NULL)),
 CHECK((result IS NULL)=(result_sha256 IS NULL)),
 CHECK((state IN ('succeeded','failed') AND operation='complete')=(result IS NOT NULL)),
 CHECK(state<>'queued' OR (fence=0)=(attempt=0))
);
CREATE INDEX agent_jobs_open ON agent_jobs(tenant_id,partner_id,agent_id,created_at,job_id) WHERE state IN ('queued','leased');
CREATE UNIQUE INDEX agent_jobs_event ON agent_jobs(tenant_id,partner_id,changed_event_id);

ALTER TABLE agent_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON agent_jobs USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
REVOKE ALL ON agent_jobs FROM PUBLIC;
-- The agent sees and changes only its own jobs; account managers see and
-- change all of them. The guard decides which change each may make.
CREATE POLICY agent_job_access ON agent_jobs AS RESTRICTIVE
 USING(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
GRANT SELECT,INSERT ON agent_jobs TO freightctl_runtime;
GRANT UPDATE(state,operation,fence,attempt,lease_expires_at,result,result_sha256,error,revision,changed_event_id) ON agent_jobs TO freightctl_runtime;

CREATE FUNCTION freightctl_agent_job_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;now timestamptz:=clock_timestamp();
 live boolean;manager boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'agent jobs are not deleted' USING ERRCODE='23514';END IF;
 manager:=public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id);
 live:=EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>now));
 IF TG_OP='UPDATE' THEN
  IF (NEW.tenant_id,NEW.partner_id,NEW.job_id,NEW.agent_id,NEW.kind,NEW.folder,NEW.remote_path,NEW.max_files,NEW.lease_seconds,NEW.max_attempts,NEW.created_by,NEW.created_at)
   IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.job_id,OLD.agent_id,OLD.kind,OLD.folder,OLD.remote_path,OLD.max_files,OLD.lease_seconds,OLD.max_attempts,OLD.created_by,OLD.created_at) THEN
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
  OR p->>'result_sha256' IS DISTINCT FROM NEW.result_sha256 OR p->>'error' IS DISTINCT FROM NEW.error THEN
  RAISE EXCEPTION 'agent job change requires its exact event' USING ERRCODE='23514';
 END IF;
 IF NEW.result IS NOT NULL AND encode(sha256(convert_to(NEW.result::text,'UTF8')),'hex')<>NEW.result_sha256 THEN
  RAISE EXCEPTION 'agent job result digest mismatch' USING ERRCODE='23514';
 END IF;
 NEW.lease_expires_at:=CASE WHEN NEW.state='leased' THEN now+make_interval(secs=>NEW.lease_seconds) END;
 IF TG_OP='INSERT' THEN
  IF NEW.operation<>'create' OR NEW.state<>'queued' OR NEW.fence<>0 OR NEW.attempt<>0 OR NEW.revision<>1 OR NEW.error<>''
   OR NOT manager OR actor IS DISTINCT FROM NEW.created_by OR NOT live
   OR NEW.created_at<now-interval '1 minute' OR NEW.created_at>now
   OR (SELECT count(*) FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id) AND j.state IN ('queued','leased'))>=256 THEN
   RAISE EXCEPTION 'an agent job is queued by an account manager for a live agent with room in its queue' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 CASE NEW.operation
 WHEN 'lease' THEN
  -- A queued job, or one whose lease ran out, picked up by its own live
  -- agent with a new ticket number, within the agent's concurrency.
  IF actor IS DISTINCT FROM NEW.agent_id OR NOT live OR NEW.state<>'leased' OR NEW.fence<>OLD.fence+1 OR NEW.attempt<>OLD.attempt+1
   OR NEW.error<>'' OR NOT (OLD.state='queued' OR OLD.lease_expires_at<=now)
   OR (SELECT count(*) FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
     AND j.job_id<>NEW.job_id AND j.state='leased' AND j.lease_expires_at>now)
    >=(SELECT a.max_jobs FROM public.agents a WHERE (a.tenant_id,a.partner_id,a.agent_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)) THEN
   RAISE EXCEPTION 'invalid agent job lease' USING ERRCODE='23514';
  END IF;
 WHEN 'complete' THEN
  -- Only the holder of the current ticket reports; the store matches the
  -- fence it was given. A lapsed lease nobody re-took still counts.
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
CREATE TRIGGER agent_job_guard BEFORE INSERT OR UPDATE OR DELETE ON agent_jobs FOR EACH ROW EXECUTE FUNCTION freightctl_agent_job_guard();

CREATE FUNCTION freightctl_agent_job_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.agent_jobs j WHERE (j.tenant_id,j.partner_id,j.changed_event_id,j.job_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.resource_id)) THEN
  RAISE EXCEPTION 'agent job event requires its row' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER agent_job_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='AgentJobChanged') EXECUTE FUNCTION freightctl_agent_job_event_complete();

-- Manager command receipts (agent_commands) now also cover job commands.
CREATE OR REPLACE FUNCTION freightctl_agent_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'agent command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.resource_id)
  AND e.kind IN ('AgentEnrollmentChanged','AgentJobChanged')) THEN
  RAISE EXCEPTION 'agent command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_agent_job_guard(),freightctl_agent_job_event_complete(),freightctl_agent_command_guard() FROM PUBLIC;
