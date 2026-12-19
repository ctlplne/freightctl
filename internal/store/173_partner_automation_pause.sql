-- Pause and drain (GOAL §15): before a cut-over or a rollback, an account
-- manager pauses the partner's automation, waits until the work already
-- under way has finished, and resumes afterwards. Think of a shop closing
-- its doors to new customers while those inside finish their shopping:
-- nobody new comes in (no schedule starts an occurrence, no agent schedule
-- queues a job), everyone inside is served (runs, deliveries, collections
-- and agent jobs already started go on), and the count of those still
-- inside says when it is safe to move. Uploads, manual runs and reads are
-- not paused. A pause is never edited or deleted, only resumed, each act
-- bound to its exact event; at most one pause of a partner is in force.
CREATE TABLE partner_automation_pauses (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, pause_id uuid NOT NULL,
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 500 AND reason !~ '[[:cntrl:]]'),
 paused_by uuid NOT NULL, paused_event_id uuid NOT NULL, paused_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resumed_by uuid, resumed_event_id uuid, resumed_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,pause_id),
 CHECK((resumed_by IS NULL)=(resumed_event_id IS NULL) AND (resumed_by IS NULL)=(resumed_at IS NULL)),
 FOREIGN KEY(tenant_id,partner_id) REFERENCES partners(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,paused_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,resumed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,paused_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,resumed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX partner_automation_pause_in_force ON partner_automation_pauses(tenant_id,partner_id) WHERE resumed_at IS NULL;
ALTER TABLE partner_automation_pauses ENABLE ROW LEVEL SECURITY;
ALTER TABLE partner_automation_pauses FORCE ROW LEVEL SECURITY;
-- Every account and worker of the partner reads it: schedules and agents
-- consult it before starting anything.
CREATE POLICY scope ON partner_automation_pauses USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
CREATE POLICY partner_automation_pause_insert ON partner_automation_pauses AS RESTRICTIVE FOR INSERT TO freightctl_runtime
 WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY partner_automation_pause_update ON partner_automation_pauses AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING(freightctl_account_manager(tenant_id,partner_id)) WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON partner_automation_pauses FROM PUBLIC;
GRANT SELECT,INSERT ON partner_automation_pauses TO freightctl_runtime;
GRANT UPDATE(resumed_by,resumed_event_id,resumed_at) ON partner_automation_pauses TO freightctl_runtime;

CREATE FUNCTION freightctl_partner_automation_pause_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE me uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'automation pauses are kept' USING ERRCODE='23514'; END IF;
 IF NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) THEN
  RAISE EXCEPTION 'automation is paused and resumed by account managers' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.paused_by IS DISTINCT FROM me OR NEW.resumed_at IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.paused_event_id,me,'PartnerAutomationPaused')
    AND e.resource_id::text=NEW.pause_id::text AND e.payload=jsonb_build_object('pause_id',NEW.pause_id::text,'reason',NEW.reason))
  THEN RAISE EXCEPTION 'a pause requires its exact event' USING ERRCODE='23514'; END IF;
  NEW.paused_at:=clock_timestamp();
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.pause_id,NEW.reason,NEW.paused_by,NEW.paused_event_id,NEW.paused_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.pause_id,OLD.reason,OLD.paused_by,OLD.paused_event_id,OLD.paused_at)
  OR OLD.resumed_at IS NOT NULL OR NEW.resumed_by IS DISTINCT FROM me
  OR NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.resumed_event_id,me,'PartnerAutomationResumed')
   AND e.resource_id::text=NEW.pause_id::text AND e.payload=jsonb_build_object('pause_id',NEW.pause_id::text))
 THEN RAISE EXCEPTION 'a pause is only resumed, once, with its exact event' USING ERRCODE='23514'; END IF;
 NEW.resumed_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER partner_automation_pause_guard BEFORE INSERT OR UPDATE OR DELETE ON partner_automation_pauses
 FOR EACH ROW EXECUTE FUNCTION freightctl_partner_automation_pause_guard();

CREATE FUNCTION freightctl_partner_automation_pause_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM partner_automation_pauses p WHERE (p.tenant_id,p.partner_id)=(NEW.tenant_id,NEW.partner_id)
  AND NEW.event_id IN (p.paused_event_id,p.resumed_event_id))
 THEN RAISE EXCEPTION 'a pause event requires its pause' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER partner_automation_pause_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('PartnerAutomationPaused','PartnerAutomationResumed')) EXECUTE FUNCTION freightctl_partner_automation_pause_event_complete();

-- Whether the partner's automation is paused: what schedules and agent
-- schedules ask before starting anything.
CREATE FUNCTION freightctl_partner_automation_paused(t uuid,p uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM public.partner_automation_pauses a WHERE (a.tenant_id,a.partner_id)=(t,p) AND a.resumed_at IS NULL)
$$;

-- The drain count must see every account's work in the partner while the
-- runtime itself stays restricted to its own. An isolated reader, inside
-- one SECURITY DEFINER function that returns counts and never rows, and
-- only to an account manager of the caller's own partner, is exempt from
-- the actor restriction: the same arrangement as the retention reader
-- (migration 087).
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_drain_reader') THEN
  BEGIN CREATE ROLE freightctl_drain_reader NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;END;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_drain_reader' AND
  (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
   EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))) THEN
  RAISE EXCEPTION 'drain reader must be an isolated non-login role';
 END IF;
END $$;
DO $$ DECLARE p record; BEGIN
 FOR p IN SELECT tablename,policyname,cmd,qual,with_check FROM pg_policies WHERE schemaname='public' AND permissive='RESTRICTIVE' AND qual IS NOT NULL
  AND tablename IN ('workflow_runs','delivery_intents','workflow_collection_jobs','agent_jobs')
 LOOP
  IF p.cmd IN ('ALL','UPDATE','INSERT') THEN
   EXECUTE format('ALTER POLICY %I ON %I USING ((%s) OR current_user=''freightctl_drain_reader'') WITH CHECK (%s)', p.policyname, p.tablename, p.qual, coalesce(p.with_check,p.qual));
  ELSE
   EXECUTE format('ALTER POLICY %I ON %I USING ((%s) OR current_user=''freightctl_drain_reader'')', p.policyname, p.tablename, p.qual);
  END IF;
 END LOOP;
END $$;

-- What is still under way in the caller's partner, by kind: work that will
-- finish on its own (in_flight) and work waiting for a person (attention).
CREATE FUNCTION freightctl_partner_drain(t uuid,p uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE runs record; sends record; collections record; jobs bigint;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid
  OR NOT public.freightctl_account_manager(t,p) THEN
  RAISE EXCEPTION 'the drain count is for account managers of the caller''s own partner' USING ERRCODE='42501';
 END IF;
 SELECT count(*) FILTER(WHERE state IN ('queued','running')) AS busy,count(*) FILTER(WHERE state='attention') AS waiting INTO runs
  FROM public.workflow_runs WHERE (tenant_id,partner_id)=(t,p);
 SELECT count(*) FILTER(WHERE state IN ('queued','staging','publishing','retry')) AS busy,count(*) FILTER(WHERE state IN ('ambiguous','blocked')) AS waiting INTO sends
  FROM public.delivery_intents WHERE (tenant_id,partner_id)=(t,p);
 SELECT count(*) FILTER(WHERE state IN ('queued','reading','retry')) AS busy,count(*) FILTER(WHERE state='attention') AS waiting INTO collections
  FROM public.workflow_collection_jobs WHERE (tenant_id,partner_id)=(t,p);
 SELECT count(*) INTO jobs FROM public.agent_jobs WHERE (tenant_id,partner_id)=(t,p) AND state IN ('queued','leased');
 RETURN jsonb_build_object(
  'in_flight',jsonb_build_object('workflow_runs',runs.busy,'deliveries',sends.busy,'collections',collections.busy,'agent_jobs',jobs),
  'attention',jsonb_build_object('workflow_runs',runs.waiting,'deliveries',sends.waiting,'collections',collections.waiting));
END $$;

CREATE FUNCTION freightctl_drain_reader_safe() RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_drain_reader')=1
 AND EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_partner_drain(uuid,uuid)'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_drain_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT EXISTS(SELECT 1 FROM information_schema.role_table_grants g WHERE g.grantee='freightctl_drain_reader' AND g.privilege_type<>'SELECT')
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND NOT EXISTS(SELECT 1 FROM information_schema.column_privileges g WHERE g.grantee='freightctl_drain_reader' AND g.privilege_type<>'SELECT'))
$$;

GRANT USAGE ON SCHEMA public TO freightctl_drain_reader;
GRANT SELECT ON workflow_runs,delivery_intents,workflow_collection_jobs,agent_jobs TO freightctl_drain_reader;
-- freightctl_account_manager reads credentials as the caller, so the reader
-- may see the columns it needs, never token_hash.
GRANT SELECT(tenant_id,partner_id,actor_id,revoked_at,permissions,namespace_root,expires_at) ON credentials TO freightctl_drain_reader;
GRANT EXECUTE ON FUNCTION freightctl_account_manager(uuid,uuid) TO freightctl_drain_reader;
GRANT CREATE ON SCHEMA public TO freightctl_drain_reader;
ALTER FUNCTION freightctl_partner_drain(uuid,uuid) OWNER TO freightctl_drain_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_drain_reader;
REVOKE ALL ON FUNCTION freightctl_partner_drain(uuid,uuid),freightctl_drain_reader_safe(),freightctl_partner_automation_pause_guard(),
 freightctl_partner_automation_pause_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_partner_drain(uuid,uuid),freightctl_drain_reader_safe(),freightctl_partner_automation_paused(uuid,uuid) TO freightctl_runtime;
