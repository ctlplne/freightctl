-- Remote agents (E-AGENT). An agent is a freightctl process on another host
-- that works under its own ordinary account: the account's namespace root
-- and permissions confine everything it can do here, and account rotation
-- and revocation (016) change or end its identity.
--
-- Like a courier badge office: a manager prints a one-time pass (an
-- enrollment) for a named courier with a fixed aisle and duties; the courier
-- brings the pass once, with a badge it made itself (only the badge's
-- fingerprint is shown), and the office registers the courier under the
-- manager's authority. The courier then checks in at the desk (presence);
-- only the courier can write its own check-in line.
--
-- agent_enrollments: the pass. Bound to the issuing manager's exact current
-- credential and authority revision, so a pass dies with that credential.
-- Only the digest of the one-time code is stored.
CREATE TABLE agent_enrollments (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, enrollment_id uuid NOT NULL,
 agent_id uuid NOT NULL, manager_id uuid NOT NULL,
 credential_hash text NOT NULL CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 code_hash text NOT NULL CHECK(code_hash ~ '^[0-9a-f]{64}$' AND code_hash<>credential_hash),
 label text NOT NULL CHECK(label<>'' AND octet_length(label)<=128 AND label !~ '[[:cntrl:]]'),
 namespace_root text NOT NULL CHECK(namespace_root ~ '^/' AND octet_length(namespace_root)<=1024),
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 4 AND permissions <@ ARRAY['read','write','list','manage_paths']::text[]),
 max_jobs integer NOT NULL CHECK(max_jobs BETWEEN 1 AND 16),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>=created_at+interval '5 minutes' AND expires_at<=created_at+interval '24 hours'),
 agent_credential_hash text CHECK(agent_credential_hash ~ '^[0-9a-f]{64}$'),
 state text NOT NULL CHECK(state IN ('pending','claimed','withdrawn')),
 operation text NOT NULL CHECK(operation IN ('issue','claim','withdraw')),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 2),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,enrollment_id),
 FOREIGN KEY(tenant_id,partner_id,manager_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='claimed')=(agent_credential_hash IS NOT NULL)),
 CHECK((state='pending')=(revision=1))
);
CREATE UNIQUE INDEX agent_enrollments_code ON agent_enrollments(code_hash);
CREATE UNIQUE INDEX agent_enrollments_agent ON agent_enrollments(tenant_id,partner_id,agent_id);
CREATE UNIQUE INDEX agent_enrollments_event ON agent_enrollments(tenant_id,partner_id,changed_event_id);

-- agents: the registry. One immutable row per enrolled agent, written in the
-- claim's transaction together with the agent's account.
CREATE TABLE agents (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, agent_id uuid NOT NULL,
 enrollment_id uuid NOT NULL,
 label text NOT NULL CHECK(label<>'' AND octet_length(label)<=128 AND label !~ '[[:cntrl:]]'),
 max_jobs integer NOT NULL CHECK(max_jobs BETWEEN 1 AND 16),
 enrolled_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,agent_id),
 UNIQUE(tenant_id,partner_id,enrollment_id),
 FOREIGN KEY(tenant_id,partner_id,agent_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,enrollment_id) REFERENCES agent_enrollments(tenant_id,partner_id,enrollment_id),
 FOREIGN KEY(tenant_id,partner_id,enrolled_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

-- agent_presence: coordination, not a journal. The agent's latest check-in,
-- overwritten in place with a strictly increasing sequence. It carries the
-- digest of the credential the agent has prepared for its next rotation;
-- a manager rotates the account to exactly that digest.
CREATE TABLE agent_presence (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, agent_id uuid NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>=1),
 version text NOT NULL CHECK(version ~ '^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$'),
 platform text NOT NULL CHECK(platform ~ '^[a-z0-9]{1,16}/[a-z0-9]{1,16}$'),
 interval_seconds integer NOT NULL CHECK(interval_seconds BETWEEN 5 AND 300),
 running_jobs integer NOT NULL CHECK(running_jobs BETWEEN 0 AND 16),
 next_credential_hash text CHECK(next_credential_hash ~ '^[0-9a-f]{64}$'),
 last_error text NOT NULL CHECK(octet_length(last_error)<=256 AND last_error !~ '[[:cntrl:]]'),
 started_at timestamptz NOT NULL,
 reported_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,agent_id),
 FOREIGN KEY(tenant_id,partner_id,agent_id) REFERENCES agents(tenant_id,partner_id,agent_id)
);

CREATE TABLE agent_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 resource_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=16384),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['agent_enrollments','agents','agent_presence','agent_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- An enrollment is visible to its manager, to any account manager, and to a
-- request presenting its code's digest (the claim, before an actor exists).
CREATE POLICY agent_enrollment_reader ON agent_enrollments AS RESTRICTIVE FOR SELECT
 USING(manager_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id)
  OR code_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY agent_enrollment_insert ON agent_enrollments AS RESTRICTIVE FOR INSERT
 WITH CHECK(manager_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY agent_enrollment_update ON agent_enrollments AS RESTRICTIVE FOR UPDATE
 USING(manager_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(manager_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
-- The registry and presence are visible to the agent itself and to account
-- managers; only the agent writes its presence.
CREATE POLICY agent_reader ON agents AS RESTRICTIVE FOR SELECT
 USING(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY agent_insert ON agents AS RESTRICTIVE FOR INSERT WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY agent_presence_reader ON agent_presence AS RESTRICTIVE FOR SELECT
 USING(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY agent_presence_writer ON agent_presence AS RESTRICTIVE FOR INSERT
 WITH CHECK(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY agent_presence_update ON agent_presence AS RESTRICTIVE FOR UPDATE
 USING(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(agent_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY agent_command_identity ON agent_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON agent_enrollments,agents,agent_presence,agent_commands TO freightctl_runtime;
GRANT UPDATE(agent_credential_hash,state,operation,revision,changed_event_id) ON agent_enrollments TO freightctl_runtime;
GRANT UPDATE(sequence,version,platform,interval_seconds,running_jobs,next_credential_hash,last_error,started_at,reported_at) ON agent_presence TO freightctl_runtime;

-- An enrollment is issued by an account manager under its exact current
-- credential, for a root that exists and permissions the manager holds, and
-- changes once: claimed by the agent (while the manager's credential is
-- still current and before expiry) or withdrawn.
CREATE FUNCTION freightctl_agent_enrollment_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;m public.credentials;
BEGIN
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,kind,resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,'AgentEnrollmentChanged',NEW.enrollment_id)
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 p:=e.payload;
 IF p IS NULL OR p->>'enrollment_id' IS DISTINCT FROM NEW.enrollment_id::text OR p->>'agent_id' IS DISTINCT FROM NEW.agent_id::text
  OR p->>'manager_id' IS DISTINCT FROM NEW.manager_id::text OR p->>'label' IS DISTINCT FROM NEW.label
  OR p->>'namespace_root' IS DISTINCT FROM NEW.namespace_root OR p->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions)
  OR p->>'max_jobs' IS DISTINCT FROM NEW.max_jobs::text OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'code_sha256' IS DISTINCT FROM NEW.code_hash OR p->>'state' IS DISTINCT FROM NEW.state
  OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR p->>'agent_credential_sha256' IS DISTINCT FROM NEW.agent_credential_hash THEN
  RAISE EXCEPTION 'agent enrollment change requires its exact event' USING ERRCODE='23514';
 END IF;
 IF NEW.permissions<>ARRAY(SELECT DISTINCT unnest(NEW.permissions) ORDER BY 1) THEN
  RAISE EXCEPTION 'agent enrollment permissions must be sorted and distinct' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO m FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.manager_id,NEW.credential_hash,NEW.authority_revision)
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp());
  IF NEW.operation<>'issue' OR NEW.state<>'pending' OR NEW.revision<>1 OR m.actor_id IS NULL
   OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NOT (NEW.permissions<@m.permissions)
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id))
   OR (NEW.namespace_root<>'/' AND NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,NEW.namespace_root,'dir',false))) THEN
   RAISE EXCEPTION 'an agent enrollment binds a current account manager, its own permissions and an existing root' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.enrollment_id,NEW.agent_id,NEW.manager_id,NEW.credential_hash,NEW.authority_revision,NEW.code_hash,NEW.label,NEW.namespace_root,NEW.permissions,NEW.max_jobs,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.enrollment_id,OLD.agent_id,OLD.manager_id,OLD.credential_hash,OLD.authority_revision,OLD.code_hash,OLD.label,OLD.namespace_root,OLD.permissions,OLD.max_jobs,OLD.created_at,OLD.expires_at)
  OR OLD.state<>'pending' OR NEW.revision<>2 THEN
  RAISE EXCEPTION 'an agent enrollment is immutable and changes once' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='claim' AND NOT (NEW.state='claimed' AND OLD.expires_at>clock_timestamp()
   AND nullif(current_setting('freightctl.actor_id',true),'')::uuid=NEW.manager_id
   AND EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.manager_id,NEW.credential_hash,NEW.authority_revision)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))) THEN
  RAISE EXCEPTION 'invalid agent enrollment claim' USING ERRCODE='23514';
 ELSIF NEW.operation='withdraw' AND NEW.state<>'withdrawn' THEN
  RAISE EXCEPTION 'invalid agent enrollment withdrawal' USING ERRCODE='23514';
 ELSIF NEW.operation='issue' THEN
  RAISE EXCEPTION 'an agent enrollment is issued once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER agent_enrollment_guard BEFORE INSERT OR UPDATE ON agent_enrollments FOR EACH ROW EXECUTE FUNCTION freightctl_agent_enrollment_guard();

-- A registry row exists only for a claim in this transaction: the claim's
-- event, the enrollment now claimed with the agent's credential digest, and
-- the agent's account created with exactly the enrollment's policy and that
-- digest.
CREATE FUNCTION freightctl_agent_registry_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE n public.agent_enrollments;c public.credentials;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'the agent registry is append-only' USING ERRCODE='23514';END IF;
 SELECT * INTO n FROM public.agent_enrollments WHERE (tenant_id,partner_id,enrollment_id)=(NEW.tenant_id,NEW.partner_id,NEW.enrollment_id);
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id);
 IF n.state IS DISTINCT FROM 'claimed' OR n.agent_id<>NEW.agent_id OR n.changed_event_id<>NEW.enrolled_event_id OR n.label<>NEW.label OR n.max_jobs<>NEW.max_jobs
  OR c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR c.account_revision<>1 OR c.token_hash<>n.agent_credential_hash
  OR c.namespace_root<>n.namespace_root OR ARRAY(SELECT unnest(c.permissions) ORDER BY 1)<>n.permissions OR c.account_label<>n.label THEN
  RAISE EXCEPTION 'an agent is registered only by its claimed enrollment and new account' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER agent_registry_guard BEFORE INSERT OR UPDATE OR DELETE ON agents FOR EACH ROW EXECUTE FUNCTION freightctl_agent_registry_guard();

-- Presence: written only by the agent's own live account, one step at a
-- time, at database time; a proposed next credential must differ from the
-- current one.
CREATE FUNCTION freightctl_agent_presence_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c public.credentials;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'agent presence is not deleted' USING ERRCODE='23514';END IF;
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.agent_id)
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp());
 NEW.reported_at:=clock_timestamp();
 IF c.actor_id IS NULL OR NEW.next_credential_hash=c.token_hash OR NEW.started_at>NEW.reported_at
  OR (TG_OP='INSERT' AND NEW.sequence<>1) OR (TG_OP='UPDATE' AND (NEW.sequence<>OLD.sequence+1 OR NEW.reported_at<OLD.reported_at)) THEN
  RAISE EXCEPTION 'agent presence is written by the live agent, in order, at database time' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER agent_presence_guard BEFORE INSERT OR UPDATE OR DELETE ON agent_presence FOR EACH ROW EXECUTE FUNCTION freightctl_agent_presence_guard();

CREATE FUNCTION freightctl_agent_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'agent command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.resource_id)
  AND e.kind='AgentEnrollmentChanged') THEN
  RAISE EXCEPTION 'agent command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER agent_command_guard BEFORE INSERT OR UPDATE OR DELETE ON agent_commands FOR EACH ROW EXECUTE FUNCTION freightctl_agent_command_guard();

-- Every enrollment event lands with its row; a claim event also with the
-- registry row.
CREATE FUNCTION freightctl_agent_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.agent_enrollments n WHERE (n.tenant_id,n.partner_id,n.changed_event_id,n.enrollment_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.resource_id))
  OR (NEW.payload->>'operation'='claim' AND NOT EXISTS(SELECT 1 FROM public.agents a WHERE (a.tenant_id,a.partner_id,a.enrolled_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id))) THEN
  RAISE EXCEPTION 'agent enrollment event requires its row' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER agent_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='AgentEnrollmentChanged') EXECUTE FUNCTION freightctl_agent_event_complete();
REVOKE ALL ON FUNCTION freightctl_agent_enrollment_guard(),freightctl_agent_registry_guard(),freightctl_agent_presence_guard(),freightctl_agent_command_guard(),freightctl_agent_event_complete() FROM PUBLIC;
