-- Passkeys and security keys: a second way to pass an account's active
-- two-step sign-in.
--
-- ELI5: the authenticator app's changing six digits are one second lock; a
-- passkey is another key to the same lock, cut by the person's own device,
-- which never hands its private half to anyone. freightctl keeps only the
-- public half. A passkey can be added only while two-step sign-in is on and
-- only from a browser session that itself passed the second step, so the
-- credential file alone can never add one. PostgreSQL admits a browser
-- session with a passkey only when the same sign-in has just recorded that
-- passkey's use against a fresh, single-use challenge, with its signature
-- counter moving forward.

CREATE TABLE account_passkeys (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 passkey_id uuid NOT NULL,
 credential_id bytea NOT NULL CHECK(octet_length(credential_id) BETWEEN 1 AND 1023),
 public_key bytea NOT NULL CHECK(octet_length(public_key) BETWEEN 1 AND 2048),
 algorithm integer NOT NULL CHECK(algorithm IN (-7,-8,-257)),
 aaguid bytea NOT NULL CHECK(octet_length(aaguid)=16),
 rp_id text NOT NULL CHECK(rp_id ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
 backup_eligible boolean NOT NULL,
 label text NOT NULL CHECK(char_length(label) BETWEEN 1 AND 64 AND label !~ '[[:cntrl:]]' AND label=btrim(label)),
 sign_count bigint NOT NULL CHECK(sign_count BETWEEN 0 AND 4294967295),
 state text NOT NULL CHECK(state IN ('active','removed')),
 revision bigint NOT NULL CHECK(revision>=1),
 operation text NOT NULL CHECK(operation IN ('register','use','remove')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 changed_by uuid NOT NULL, changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,passkey_id),
 UNIQUE(tenant_id,partner_id,credential_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='removed')=(operation='remove'))
);
CREATE UNIQUE INDEX account_passkeys_event ON account_passkeys(tenant_id,partner_id,changed_event_id);

-- One challenge per ceremony: issued to one account for one purpose, alive
-- five minutes, spent once. Only its SHA-256 is kept, and only until it
-- expires: an expired challenge proves nothing and may be cleared.
CREATE TABLE passkey_challenges (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 challenge_sha256 text NOT NULL CHECK(challenge_sha256 ~ '^[0-9a-f]{64}$'),
 purpose text NOT NULL CHECK(purpose IN ('register','sign_in')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 used_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,challenge_sha256),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
 CHECK(used_at IS NULL OR (used_at>=created_at AND used_at<expires_at))
);

-- Replay receipts for registering and removing, so a lost reply returns the
-- original answer instead of a refusal.
CREATE TABLE passkey_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 passkey_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=4096),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,passkey_id) REFERENCES account_passkeys(tenant_id,partner_id,passkey_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['account_passkeys','passkey_challenges','passkey_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- Reading is the account itself, or a root account manager who resets
-- two-step sign-in; writing is the account itself, and the manager only to
-- remove.
CREATE POLICY passkey_read ON account_passkeys AS RESTRICTIVE FOR SELECT
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY passkey_insert ON account_passkeys AS RESTRICTIVE FOR INSERT
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY passkey_update ON account_passkeys AS RESTRICTIVE FOR UPDATE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY challenge_identity ON passkey_challenges AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY command_identity ON passkey_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON account_passkeys,passkey_challenges,passkey_commands TO freightctl_runtime;
GRANT UPDATE(sign_count,state,revision,operation,changed_by,changed_event_id) ON account_passkeys TO freightctl_runtime;
GRANT UPDATE(used_at),DELETE ON passkey_challenges TO freightctl_runtime;

-- Every passkey change carries an exact AccountPasskeyChanged event by the
-- writer, and only these transitions exist:
--   register self, while two-step sign-in is active, from a live browser
--            session that was admitted with a second step, spending a
--            register challenge in this same transaction (the challenge
--            row's xmin is this transaction's ID)
--   use      self, active, the counter moving forward (or staying 0 when it
--            never counted), spending a sign-in challenge in this same
--            transaction
--   remove   self, or a root account manager for another account; or as
--            part of turning two-step sign-in off
CREATE FUNCTION freightctl_passkey_payload(r account_passkeys) RETURNS jsonb LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('passkey_id',r.passkey_id::text,'actor_id',r.actor_id::text,'credential_id_sha256',encode(sha256(r.credential_id),'hex'),
  'public_key_sha256',encode(sha256(r.public_key),'hex'),'algorithm',r.algorithm,'rp_id',r.rp_id,'label',r.label,'sign_count',r.sign_count,
  'state',r.state,'operation',r.operation,'revision',r.revision,'changed_by',r.changed_by::text)
$$;
CREATE FUNCTION freightctl_passkey_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE me uuid;mfa_on boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'passkeys are kept' USING ERRCODE='23514'; END IF;
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 -- Share-lock the account's two-step row, so turning it off waits for this
 -- change to commit (and then removes the passkey) or this change sees it
 -- already off.
 PERFORM 1 FROM public.account_mfa m WHERE (m.tenant_id,m.partner_id,m.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND m.state='active' FOR SHARE;
 mfa_on:=FOUND;
 IF NEW.changed_by IS DISTINCT FROM me OR NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
   AND e.actor_id=me AND e.resource_id=NEW.passkey_id AND e.kind='AccountPasskeyChanged' AND e.payload=public.freightctl_passkey_payload(NEW)) THEN
  RAISE EXCEPTION 'a passkey change requires its exact event' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF me<>NEW.actor_id OR NEW.operation<>'register' OR NEW.state<>'active' OR NEW.revision<>1 OR NOT mfa_on
   OR NOT EXISTS(SELECT 1 FROM public.browser_sessions b WHERE (b.tenant_id,b.partner_id,b.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
       AND b.secret_hash=nullif(current_setting('freightctl.browser_session_hash',true),'') AND b.state='active' AND b.expires_at>clock_timestamp() AND b.mfa_event_id IS NOT NULL)
   OR NOT EXISTS(SELECT 1 FROM public.passkey_challenges c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
       AND c.purpose='register' AND c.used_at IS NOT NULL AND c.xmin=pg_catalog.pg_current_xact_id()::xid) THEN
   RAISE EXCEPTION 'a passkey is registered by its own account, with two-step sign-in on, from a session that passed it, against a register challenge it just spent' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.passkey_id,NEW.credential_id,NEW.public_key,NEW.algorithm,NEW.aaguid,NEW.backup_eligible,NEW.label,NEW.created_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.passkey_id,OLD.credential_id,OLD.public_key,OLD.algorithm,OLD.aaguid,OLD.backup_eligible,OLD.label,OLD.created_at)
  OR NEW.rp_id IS DISTINCT FROM OLD.rp_id
  OR NEW.revision<>OLD.revision+1 OR OLD.state<>'active' THEN
  RAISE EXCEPTION 'a passkey is immutable, changes in order and ends at removal' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='use' THEN
  IF me<>NEW.actor_id OR NEW.state<>'active' OR NOT (NEW.sign_count>OLD.sign_count OR (NEW.sign_count=0 AND OLD.sign_count=0)) OR NOT mfa_on
   OR NOT EXISTS(SELECT 1 FROM public.passkey_challenges c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
       AND c.purpose='sign_in' AND c.used_at IS NOT NULL AND c.xmin=pg_catalog.pg_current_xact_id()::xid) THEN
   RAISE EXCEPTION 'a passkey is used by its own account, with two-step sign-in on, a forward counter and a sign-in challenge it just spent' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.operation='remove' THEN
  IF NEW.sign_count<>OLD.sign_count OR (me<>NEW.actor_id AND NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id)) THEN
   RAISE EXCEPTION 'a passkey is removed by its account or a root account manager' USING ERRCODE='42501';
  END IF;
 ELSE
  RAISE EXCEPTION 'a passkey is registered only once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_passkey_guard BEFORE INSERT OR UPDATE OR DELETE ON account_passkeys FOR EACH ROW EXECUTE FUNCTION freightctl_passkey_guard();

-- A challenge is written unspent, spent once before it expires, and cleared
-- only after it expired.
CREATE FUNCTION freightctl_passkey_challenge_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  IF OLD.expires_at>clock_timestamp() THEN RAISE EXCEPTION 'a live passkey challenge is kept until it expires' USING ERRCODE='23514'; END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.used_at IS NOT NULL OR NEW.created_at<clock_timestamp()-interval '5 seconds' THEN
   RAISE EXCEPTION 'a passkey challenge starts unspent' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.used_at IS NOT NULL OR NEW.used_at IS NULL OR clock_timestamp()>=OLD.expires_at
  OR (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.challenge_sha256,NEW.purpose,NEW.created_at,NEW.expires_at)
   IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.challenge_sha256,OLD.purpose,OLD.created_at,OLD.expires_at) THEN
  RAISE EXCEPTION 'a passkey challenge is spent once, before it expires' USING ERRCODE='23514';
 END IF;
 NEW.used_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER passkey_challenge_guard BEFORE INSERT OR UPDATE OR DELETE ON passkey_challenges FOR EACH ROW EXECUTE FUNCTION freightctl_passkey_challenge_guard();

CREATE FUNCTION freightctl_passkey_command_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'passkey command receipts are immutable' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.passkey_id,'AccountPasskeyChanged')) THEN
  RAISE EXCEPTION 'a passkey command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER passkey_command_guard BEFORE INSERT OR UPDATE OR DELETE ON passkey_commands FOR EACH ROW EXECUTE FUNCTION freightctl_passkey_command_guard();

-- Turning two-step sign-in off, by the account or a manager's reset, removes
-- its passkeys in the same transaction: none may outlive the lock they open.
CREATE FUNCTION freightctl_passkeys_follow_mfa() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NEW.state='disabled' AND EXISTS(SELECT 1 FROM public.account_passkeys p WHERE (p.tenant_id,p.partner_id,p.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND p.state='active') THEN
  RAISE EXCEPTION 'remove the account''s passkeys before turning two-step sign-in off' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER account_mfa_passkeys_follow AFTER UPDATE ON account_mfa DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.state='disabled') EXECUTE FUNCTION freightctl_passkeys_follow_mfa();

-- Session admission, widened: besides the verify or recover change of
-- migration 88, a session may name the AccountPasskeyChanged use event this
-- same sign-in just wrote (under a minute old, by this account, still that
-- passkey's latest change). Each such event admits one session.
CREATE OR REPLACE FUNCTION freightctl_browser_session_mfa_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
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
   AND m.state='active' AND m.operation IN ('verify','recover') AND e.actor_id=NEW.actor_id AND e.happened_at>clock_timestamp()-interval '1 minute')
  AND NOT EXISTS(SELECT 1 FROM public.account_passkeys k JOIN public.events e ON (e.tenant_id,e.partner_id,e.event_id)=(k.tenant_id,k.partner_id,k.changed_event_id)
   WHERE (k.tenant_id,k.partner_id,k.actor_id,k.changed_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.mfa_event_id)
   AND k.state='active' AND k.operation='use' AND e.actor_id=NEW.actor_id AND e.happened_at>clock_timestamp()-interval '1 minute') THEN
  RAISE EXCEPTION 'multi-factor verification required for this account' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION freightctl_passkey_payload(account_passkeys),freightctl_passkey_guard(),freightctl_passkey_challenge_guard(),freightctl_passkey_command_guard(),freightctl_passkeys_follow_mfa() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_passkey_payload(account_passkeys) TO freightctl_runtime;
