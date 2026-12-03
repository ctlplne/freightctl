-- Local multi-factor authentication for account sign-in.
--
-- ELI5: the account credential is the house key; the authenticator app is a
-- second lock whose six-digit combination changes every 30 seconds. Once a
-- person turns the second lock on, PostgreSQL itself refuses to admit a new
-- browser session unless the same transaction just recorded a fresh,
-- never-used combination (or one single-use recovery code). The TOTP seed is
-- stored only sealed under a deployment key that never enters the database.

CREATE TABLE account_mfa (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 enrollment_id uuid NOT NULL,
 state text NOT NULL CHECK(state IN ('pending','active','disabled')),
 revision bigint NOT NULL CHECK(revision>=1),
 operation text NOT NULL CHECK(operation IN ('enroll','confirm','verify','recover','fail','disable','reset')),
 key_id text CHECK(key_id IS NULL OR key_id ~ '^[0-9a-f]{64}$'),
 sealed_seed bytea CHECK(sealed_seed IS NULL OR octet_length(sealed_seed)=48),
 recovery_digests text[] NOT NULL CHECK(cardinality(recovery_digests)<=10 AND array_position(recovery_digests,NULL) IS NULL),
 last_step bigint NOT NULL CHECK(last_step>=0),
 failures integer NOT NULL CHECK(failures BETWEEN 0 AND 5),
 locked_until timestamptz,
 changed_by uuid NOT NULL, changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='disabled')=(sealed_seed IS NULL) AND (state='disabled')=(key_id IS NULL)),
 CHECK(state<>'disabled' OR (cardinality(recovery_digests)=0 AND failures=0 AND locked_until IS NULL)),
 CHECK(locked_until IS NULL OR failures=5)
);
CREATE UNIQUE INDEX account_mfa_event ON account_mfa(tenant_id,partner_id,changed_event_id);

CREATE TABLE account_mfa_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 account_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=4096),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,account_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['account_mfa','account_mfa_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- Reading is tenant/partner scoped so session admission can ask "is MFA on
-- for this account?" before an actor is known; the sealed seed is useless
-- without the deployment key. Writing is the account itself, or a root
-- account manager resetting someone else.
CREATE POLICY mfa_insert_identity ON account_mfa AS RESTRICTIVE FOR INSERT
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY mfa_update_identity ON account_mfa AS RESTRICTIVE FOR UPDATE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY command_identity ON account_mfa_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON account_mfa,account_mfa_commands TO freightctl_runtime;
GRANT UPDATE(enrollment_id,state,revision,operation,key_id,sealed_seed,recovery_digests,last_step,failures,locked_until,changed_by,changed_event_id) ON account_mfa TO freightctl_runtime;

-- Every row change carries an exact AccountMFAChanged event by the writer,
-- and only these transitions exist:
--   enroll   self: new pending seed and ten recovery digests (not while active)
--   confirm  self: pending -> active with a newer step
--   verify   self: active, newer step, failures cleared
--   recover  self: active, exactly one recovery digest removed, failures cleared
--   fail     self: one more failure; the fifth locks for at most 15 minutes
--   disable  self: pending/active -> disabled after a code (checked in Go)
--   reset    root account manager, never for their own account: -> disabled
CREATE FUNCTION freightctl_account_mfa_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;me uuid;manager boolean;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.actor_id AND kind='AccountMFAChanged';
 p:=e.payload;
 IF p IS NULL OR NEW.changed_by IS DISTINCT FROM me OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['actor_id','changed_by','enrollment_id','failures','key_id','last_step','locked_until','operation','recovery_digests','revision','sealed_seed_sha256','state']::text[]
  OR p->>'actor_id' IS DISTINCT FROM NEW.actor_id::text OR p->>'changed_by' IS DISTINCT FROM NEW.changed_by::text OR p->>'enrollment_id' IS DISTINCT FROM NEW.enrollment_id::text
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR p->>'key_id' IS DISTINCT FROM NEW.key_id OR p->>'sealed_seed_sha256' IS DISTINCT FROM encode(sha256(NEW.sealed_seed),'hex')
  OR p->'recovery_digests' IS DISTINCT FROM to_jsonb(NEW.recovery_digests) OR p->>'last_step' IS DISTINCT FROM NEW.last_step::text
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR (p->>'locked_until')::timestamptz IS DISTINCT FROM NEW.locked_until THEN
  RAISE EXCEPTION 'account MFA change requires exact event proof' USING ERRCODE='23514';
 END IF;
 manager:=public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id);
 IF NEW.operation='reset' THEN
  IF NOT manager OR me=NEW.actor_id OR NEW.state<>'disabled' THEN RAISE EXCEPTION 'MFA reset needs a different root account manager' USING ERRCODE='42501';END IF;
 ELSIF me<>NEW.actor_id THEN
  RAISE EXCEPTION 'only the account itself changes its MFA' USING ERRCODE='42501';
 END IF;
 IF NEW.locked_until IS NOT NULL AND (NEW.operation<>'fail' OR NEW.locked_until<=clock_timestamp() OR NEW.locked_until>clock_timestamp()+interval '15 minutes') THEN
  RAISE EXCEPTION 'MFA lock is set only by the fifth failure, for at most 15 minutes' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'enroll' OR NEW.state<>'pending' OR NEW.last_step<>0 OR NEW.failures<>0 OR cardinality(NEW.recovery_digests)<>10 THEN
   RAISE EXCEPTION 'MFA starts as one pending enrollment' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.partner_id<>OLD.partner_id OR NEW.actor_id<>OLD.actor_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'MFA identity is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='enroll' THEN
  IF OLD.state='active' OR NEW.state<>'pending' OR NEW.enrollment_id=OLD.enrollment_id OR NEW.last_step<>0 OR NEW.failures<>0 OR cardinality(NEW.recovery_digests)<>10 THEN
   RAISE EXCEPTION 'a new enrollment needs MFA off and a new seed' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.operation IN ('disable','reset') THEN
  IF OLD.state='disabled' THEN RAISE EXCEPTION 'MFA is already off' USING ERRCODE='23514';END IF;
  IF NEW.enrollment_id<>OLD.enrollment_id OR NEW.last_step<OLD.last_step THEN RAISE EXCEPTION 'invalid MFA removal' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 -- confirm, verify, recover and fail keep the enrollment exactly.
 IF (NEW.enrollment_id,NEW.key_id,NEW.sealed_seed) IS DISTINCT FROM (OLD.enrollment_id,OLD.key_id,OLD.sealed_seed) OR NEW.last_step<OLD.last_step
  OR NOT (NEW.recovery_digests<@OLD.recovery_digests) THEN
  RAISE EXCEPTION 'MFA enrollment is immutable between enrollments' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='confirm' AND NOT (OLD.state='pending' AND NEW.state='active' AND NEW.last_step>OLD.last_step AND NEW.failures=0 AND NEW.recovery_digests=OLD.recovery_digests) THEN
  RAISE EXCEPTION 'invalid MFA confirmation' USING ERRCODE='23514';
 ELSIF NEW.operation='verify' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.last_step>OLD.last_step AND NEW.failures=0 AND NEW.recovery_digests=OLD.recovery_digests
  AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())) THEN
  RAISE EXCEPTION 'invalid MFA verification' USING ERRCODE='23514';
 ELSIF NEW.operation='recover' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.last_step=OLD.last_step AND NEW.failures=0
  AND cardinality(NEW.recovery_digests)=cardinality(OLD.recovery_digests)-1 AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())) THEN
  RAISE EXCEPTION 'invalid MFA recovery' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (NEW.state=OLD.state AND OLD.state IN ('pending','active') AND NEW.last_step=OLD.last_step AND NEW.recovery_digests=OLD.recovery_digests
  AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())
  AND NEW.failures=CASE WHEN OLD.failures>=5 THEN 1 ELSE OLD.failures+1 END AND (NEW.failures=5)=(NEW.locked_until IS NOT NULL)) THEN
  RAISE EXCEPTION 'invalid MFA failure count' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_mfa_guard BEFORE INSERT OR UPDATE ON account_mfa FOR EACH ROW EXECUTE FUNCTION freightctl_account_mfa_guard();
CREATE FUNCTION freightctl_account_mfa_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'MFA command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.account_id,'AccountMFAChanged')) THEN
  RAISE EXCEPTION 'MFA command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_mfa_command_guard BEFORE INSERT OR UPDATE OR DELETE ON account_mfa_commands FOR EACH ROW EXECUTE FUNCTION freightctl_account_mfa_command_guard();

-- Session admission. A browser session for an account with MFA on must name
-- the AccountMFAChanged verify/recover event this same sign-in just wrote
-- (under a minute old, and still the account's latest MFA change); each such
-- event admits one session.
ALTER TABLE browser_sessions ADD COLUMN mfa_event_id uuid;
ALTER TABLE browser_sessions ADD FOREIGN KEY(tenant_id,partner_id,mfa_event_id) REFERENCES events(tenant_id,partner_id,event_id);
CREATE UNIQUE INDEX browser_sessions_mfa_event ON browser_sessions(tenant_id,partner_id,mfa_event_id) WHERE mfa_event_id IS NOT NULL;
CREATE FUNCTION freightctl_browser_session_mfa_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p jsonb;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.mfa_event_id IS DISTINCT FROM OLD.mfa_event_id THEN RAISE EXCEPTION 'session MFA proof is immutable' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id);
 IF p->>'mfa_event_id' IS DISTINCT FROM NEW.mfa_event_id::text THEN RAISE EXCEPTION 'session MFA proof must match its event' USING ERRCODE='23514';END IF;
 IF EXISTS(SELECT 1 FROM public.account_mfa m WHERE (m.tenant_id,m.partner_id,m.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND m.state='active')
  AND NOT EXISTS(SELECT 1 FROM public.account_mfa m JOIN public.events e ON (e.tenant_id,e.partner_id,e.event_id)=(m.tenant_id,m.partner_id,m.changed_event_id)
   WHERE (m.tenant_id,m.partner_id,m.actor_id,m.changed_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.mfa_event_id)
   AND m.state='active' AND m.operation IN ('verify','recover') AND e.actor_id=NEW.actor_id AND e.happened_at>clock_timestamp()-interval '1 minute') THEN
  RAISE EXCEPTION 'multi-factor verification required for this account' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER browser_session_mfa_guard BEFORE INSERT OR UPDATE ON browser_sessions FOR EACH ROW EXECUTE FUNCTION freightctl_browser_session_mfa_guard();
REVOKE ALL ON FUNCTION freightctl_account_mfa_guard(),freightctl_account_mfa_command_guard(),freightctl_browser_session_mfa_guard() FROM PUBLIC;
