-- Account inactivity: a partner may stop accounts nobody has used for a
-- number of days, as dormant-account rules ask.
--
-- ELI5: every account gets a "last used" stamp, like the date on a library
-- card. Signing in renews it (at most once an hour, so a busy account does
-- not write on every request). A partner's account managers may set a rule:
-- "an account unused for N days stops working". Sign-in then refuses an
-- account whose newest stamp, or the moment the rule was turned on if that
-- is later, is N days old, until a manager reactivates it. Each
-- reactivation is its own event. Account managers themselves are never
-- stopped this way, so a partner cannot lock out the people who could
-- reactivate everyone else. Nothing is deleted, and the account's own
-- definition and revision do not change.
--
-- Use before this migration was never recorded, so an account without a
-- stamp counts from when the rule was turned on, never from earlier. New
-- accounts are stamped when they are made, so an account created after the
-- rule was turned on gets its full N days.

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_activity_writer') THEN
  BEGIN CREATE ROLE freightctl_activity_writer NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;END;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_activity_writer' AND
  (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
   EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))) THEN
  RAISE EXCEPTION 'activity writer must be an isolated non-login role';
 END IF;
END $$;

-- One rule per partner. inactive_days is NULL when the rule is off;
-- enabled_at is when it was last turned on and stays while it stays on.
CREATE TABLE account_inactivity_policies (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL,
 inactive_days integer CHECK(inactive_days BETWEEN 7 AND 3650),
 enabled_at timestamptz,
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id),
 CHECK((inactive_days IS NULL)=(enabled_at IS NULL)),
 FOREIGN KEY(tenant_id,partner_id) REFERENCES partners(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_inactivity_policies_event ON account_inactivity_policies(tenant_id,partner_id,changed_event_id);
ALTER TABLE account_inactivity_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_inactivity_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_inactivity_policies USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- Sign-in reads the rule before it knows who is signing in, so any
-- transaction of the partner may read it; only account managers write.
CREATE POLICY account_inactivity_insert ON account_inactivity_policies AS RESTRICTIVE FOR INSERT TO freightctl_runtime WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY account_inactivity_update ON account_inactivity_policies AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id)) WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON account_inactivity_policies FROM PUBLIC;
GRANT SELECT,INSERT ON account_inactivity_policies TO freightctl_runtime;
GRANT UPDATE(inactive_days,enabled_at,revision,changed_by,changed_event_id) ON account_inactivity_policies TO freightctl_runtime;

CREATE FUNCTION freightctl_account_inactivity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.partner_id,'AccountInactivityChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['inactive_days','revision']::text[]
  OR e->>'inactive_days' IS DISTINCT FROM NEW.inactive_days::text OR e->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'an inactivity rule change requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 THEN RAISE EXCEPTION 'an inactivity rule starts at revision 1' USING ERRCODE='23514';END IF;
 ELSIF (NEW.tenant_id,NEW.partner_id)<>(OLD.tenant_id,OLD.partner_id) OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'an inactivity rule advances one revision at a time' USING ERRCODE='23514';
 END IF;
 IF NEW.inactive_days IS NULL THEN
  NULL;
 ELSIF TG_OP='UPDATE' AND OLD.inactive_days IS NOT NULL THEN
  IF NEW.enabled_at IS DISTINCT FROM OLD.enabled_at THEN
   RAISE EXCEPTION 'a rule that stays on keeps the time it was turned on' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.enabled_at<now() OR NEW.enabled_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a rule turned on counts from the current time' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_inactivity_guard BEFORE INSERT OR UPDATE ON account_inactivity_policies FOR EACH ROW EXECUTE FUNCTION freightctl_account_inactivity_guard();
CREATE FUNCTION freightctl_account_inactivity_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'an inactivity rule is turned off, never deleted' USING ERRCODE='23514';END $$;
CREATE TRIGGER account_inactivity_kept BEFORE DELETE ON account_inactivity_policies FOR EACH ROW EXECUTE FUNCTION freightctl_account_inactivity_kept();

-- The newest use of each account. reactivated_* name the manager and event
-- of the latest reactivation, which also stamped the account as used.
CREATE TABLE account_activity (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 last_used_at timestamptz NOT NULL,
 reactivated_by uuid, reactivated_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,actor_id),
 CHECK((reactivated_by IS NULL)=(reactivated_event_id IS NULL)),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,partner_id,reactivated_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,reactivated_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_activity_reactivation ON account_activity(tenant_id,partner_id,reactivated_event_id) WHERE reactivated_event_id IS NOT NULL;
ALTER TABLE account_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_activity FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_activity USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- The runtime stamps only its own account's use, or reactivates as an
-- account manager. Sign-in reads stamps before it knows who is signing in.
CREATE POLICY account_activity_insert ON account_activity AS RESTRICTIVE FOR INSERT TO freightctl_runtime
 WITH CHECK (actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY account_activity_update ON account_activity AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING (actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK (actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
-- The first stamp of a new account is written by the trigger below as the
-- isolated activity writer, whatever transaction made the account: the
-- values come from the credential row itself, never from a caller.
CREATE POLICY account_activity_start ON account_activity FOR INSERT TO freightctl_activity_writer WITH CHECK (true);
REVOKE ALL ON account_activity FROM PUBLIC;
GRANT SELECT,INSERT ON account_activity TO freightctl_runtime;
GRANT UPDATE(last_used_at,reactivated_by,reactivated_event_id) ON account_activity TO freightctl_runtime;
GRANT USAGE ON SCHEMA public TO freightctl_activity_writer;
GRANT INSERT ON account_activity TO freightctl_activity_writer;

-- Whether an account may still be used under its partner's rule. Sign-in
-- asks this for every credential, judged against the credential row it
-- actually presents.
CREATE FUNCTION freightctl_account_in_use(t uuid,p uuid,a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT NOT EXISTS(SELECT 1 FROM public.account_inactivity_policies x JOIN public.credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(t,p,a)
  WHERE (x.tenant_id,x.partner_id)=(t,p) AND x.inactive_days IS NOT NULL
   AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
   AND GREATEST(x.enabled_at,(SELECT y.last_used_at FROM public.account_activity y WHERE (y.tenant_id,y.partner_id,y.actor_id)=(t,p,a)))
    <=clock_timestamp()-make_interval(days=>x.inactive_days))
$$;

CREATE FUNCTION freightctl_account_activity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE me uuid;e jsonb;prior_event uuid;prior_by uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 IF TG_OP='UPDATE' THEN
  prior_event:=OLD.reactivated_event_id;prior_by:=OLD.reactivated_by;
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id)<>(OLD.tenant_id,OLD.partner_id,OLD.actor_id) OR NEW.last_used_at<=OLD.last_used_at THEN
   RAISE EXCEPTION 'an account use stamp only moves forward' USING ERRCODE='23514';
  END IF;
 END IF;
 IF NEW.last_used_at<now() OR NEW.last_used_at>clock_timestamp() THEN
  RAISE EXCEPTION 'an account use is stamped with the current time' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' AND current_user='freightctl_activity_writer' THEN
  -- The first stamp of a new account, written from its credential row.
  IF NEW.reactivated_by IS NOT NULL OR NEW.reactivated_event_id IS NOT NULL THEN
   RAISE EXCEPTION 'a new account starts without a reactivation' USING ERRCODE='42501';
  END IF;
 ELSIF NEW.reactivated_event_id IS NOT DISTINCT FROM prior_event THEN
  -- An ordinary use: only the account's own, and only while it may still
  -- be used, so a stopped account cannot restart itself.
  IF NEW.reactivated_by IS DISTINCT FROM prior_by THEN
   RAISE EXCEPTION 'a reactivation names its event' USING ERRCODE='42501';
  END IF;
  IF NEW.actor_id IS DISTINCT FROM me THEN
   RAISE EXCEPTION 'only an account records its own use' USING ERRCODE='42501';
  END IF;
  IF NOT public.freightctl_account_in_use(NEW.tenant_id,NEW.partner_id,NEW.actor_id) THEN
   RAISE EXCEPTION 'a stopped account is restarted only by reactivation' USING ERRCODE='42501';
  END IF;
 ELSE
  SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.reactivated_event_id,me,NEW.actor_id,'AccountReactivated');
  IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.reactivated_by IS DISTINCT FROM me
   OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['account_id']::text[] OR e->>'account_id' IS DISTINCT FROM NEW.actor_id::text THEN
   RAISE EXCEPTION 'reactivation requires an account manager and exact event proof' USING ERRCODE='42501';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_activity_guard BEFORE INSERT OR UPDATE ON account_activity FOR EACH ROW EXECUTE FUNCTION freightctl_account_activity_guard();

CREATE FUNCTION freightctl_account_activity_start() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
BEGIN
 INSERT INTO public.account_activity(tenant_id,partner_id,actor_id,last_used_at) VALUES(NEW.tenant_id,NEW.partner_id,NEW.actor_id,clock_timestamp());
 RETURN NULL;
END $$;
GRANT CREATE ON SCHEMA public TO freightctl_activity_writer;
ALTER FUNCTION freightctl_account_activity_start() OWNER TO freightctl_activity_writer;
REVOKE CREATE ON SCHEMA public FROM freightctl_activity_writer;
CREATE TRIGGER account_activity_start AFTER INSERT ON credentials FOR EACH ROW EXECUTE FUNCTION freightctl_account_activity_start();

REVOKE ALL ON FUNCTION freightctl_account_inactivity_guard(),freightctl_account_inactivity_kept(),freightctl_account_activity_guard(),freightctl_account_activity_start(),freightctl_account_in_use(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_account_in_use(uuid,uuid,uuid) TO freightctl_runtime;
